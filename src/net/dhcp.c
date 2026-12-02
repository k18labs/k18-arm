#include "internal.h"
#include "platform.h"

enum { DHCP_PORT_CLIENT=68,DHCP_PORT_SERVER=67,DHCP_COOKIE=0x63825363,
       DHCP_LEASE_MAX=604800 };
static uint64_t millis(uint32_t seconds) {
    if(seconds>DHCP_LEASE_MAX)seconds=DHCP_LEASE_MAX;
    return timer_ticks_from_ms((uint64_t)seconds*1000);
}
static bool emit_message(uint8_t message,bool selecting) {
    bool renew=net_ctx.dhcp_state==DHCP_RENEWING;
    bool rebind=net_ctx.dhcp_state==DHCP_REBINDING;
    uint8_t bootp[300]={0};bootp[0]=1;bootp[1]=1;bootp[2]=6;
    net_put32(bootp+4,net_ctx.xid);
    if(message==DHCP_REQUEST&&!selecting&&net_ctx.address)
        net_put32(bootp+12,net_ctx.address);
    if(rebind)net_put16(bootp+10,0x8000);
    memcpy(bootp+28,net_ctx.mac,6);net_put32(bootp+236,DHCP_COOKIE);
    size_t n=240;bootp[n++]=53;bootp[n++]=1;bootp[n++]=message;
    bootp[n++]=55;bootp[n++]=4;bootp[n++]=1;bootp[n++]=3;bootp[n++]=51;bootp[n++]=54;
    if(message==DHCP_REQUEST&&selecting) {
        bootp[n++]=50;bootp[n++]=4;net_put32(bootp+n,net_ctx.address);n+=4;
        bootp[n++]=54;bootp[n++]=4;net_put32(bootp+n,net_ctx.server_id);n+=4;
    }
    bootp[n++]=255;
    uint8_t packet[320];packet[0]=0;packet[1]=DHCP_PORT_CLIENT;packet[2]=0;packet[3]=DHCP_PORT_SERVER;
    net_put16(packet+4,(uint16_t)(8+n));packet[6]=packet[7]=0;memcpy(packet+8,bootp,n);
    uint8_t frame[FRAME_MAX];uint16_t id;net_poll_identification(&id);
    uint32_t source=message==DHCP_REQUEST&&!selecting?net_ctx.address:0;
    uint32_t destination=UINT32_MAX;const uint8_t *mac=NULL;
    if(renew) { destination=net_ctx.server_id;mac=net_ctx.server_mac; }
    size_t frame_len=net_build_ipv4_from(frame,mac,source,destination,IP_UDP,packet,8+n,id);
    return frame_len&&net_emit(frame,frame_len);
}
void net_dhcp_start(void) {
    net_ctx.dhcp_state=DHCP_SELECTING;net_ctx.dhcp_retries=0;
    net_ctx.have_server_mac=0;net_ctx.dhcp_deadline=net_now()+millis(1);(void)emit_message(DHCP_DISCOVER,false);
}
static bool read_options(const uint8_t *p,size_t len,uint8_t *type,uint32_t *server,
                         uint32_t *mask,uint32_t *router,uint32_t *lease,
                         uint32_t *t1,uint32_t *t2) {
    bool seen[256]={0},end=false;size_t i=0;
    while(i<len) {
        uint8_t code=p[i++];if(code==0)continue;if(code==255){end=true;break;}
        if(i>=len)return false;uint8_t n=p[i++];if(n>len-i||seen[code])return false;seen[code]=true;
        switch(code) {
        case 53:if(n!=1)return false;*type=p[i];break;
        case 54:if(n!=4)return false;*server=net_be32(p+i);break;
        case 1:if(n!=4)return false;*mask=net_be32(p+i);break;
        case 3:if(n<4||n%4)return false;*router=net_be32(p+i);break;
        case 51:if(n!=4)return false;*lease=net_be32(p+i);break;
        case 58:if(n!=4)return false;*t1=net_be32(p+i);break;
        case 59:if(n!=4)return false;*t2=net_be32(p+i);break;
        default:break;
        }
        i+=n;
    }
    return end&&seen[53];
}
static bool valid_server_identity(uint32_t src,uint32_t server,const uint8_t *mac,const uint8_t *b) {
    uint8_t any=0;for(unsigned i=0;i<6;i++)any|=mac[i];
    /* Relayed DHCP is deliberately unsupported: accept only a direct, on-link server. */
    return src&&src==server&&server&&any&&!(mac[0]&1)&&!net_be32(b+24);
}
static bool server_on_lease_subnet(uint32_t server,uint32_t offered,uint32_t mask) {
    return offered&&mask&&((server&mask)==(offered&mask));
}
static bool same_server_mac(const uint8_t *a,const uint8_t *b) {
    return memcmp(a,b,6)==0;
}
bool net_dhcp_input(uint32_t src,uint32_t dst,const uint8_t *eth_src,const uint8_t *udp,size_t len) {
    (void)dst;
    if(!eth_src||!udp||len<8+240||net_be16(udp)!=DHCP_PORT_SERVER||net_be16(udp+2)!=DHCP_PORT_CLIENT)return false;
    size_t ulen=net_be16(udp+4);if(ulen<8+240||ulen>len)return false;
    const uint8_t *b=udp+8;size_t blen=ulen-8;
    if(b[0]!=2||b[1]!=1||b[2]!=6||net_be32(b+4)!=net_ctx.xid||memcmp(b+28,net_ctx.mac,6)||
       net_be32(b+236)!=DHCP_COOKIE)return false;
    uint8_t type=0;uint32_t server=0,mask=0,router=0,lease=0,t1=0,t2=0;
    if(!read_options(b+240,blen-240,&type,&server,&mask,&router,&lease,&t1,&t2))return false;
    uint32_t offered=net_be32(b+16);if(!offered)offered=net_ctx.address;
    if(type==DHCP_OFFER&&net_ctx.dhcp_state==DHCP_SELECTING) {
        if(!valid_server_identity(src,server,eth_src,b)||!server_on_lease_subnet(server,offered,mask))return false;
        net_ctx.address=offered;net_ctx.server_id=server;memcpy(net_ctx.server_mac,eth_src,6);net_ctx.have_server_mac=1;
        net_ctx.dhcp_state=DHCP_REQUESTING;net_ctx.dhcp_retries=0;
        net_ctx.dhcp_deadline=net_now()+millis(1);return emit_message(DHCP_REQUEST,true);
    }
    bool selecting=net_ctx.dhcp_state==DHCP_REQUESTING;
    bool renewing=net_ctx.dhcp_state==DHCP_RENEWING;
    bool rebinding=net_ctx.dhcp_state==DHCP_REBINDING;
    if((type!=DHCP_ACK&&type!=DHCP_NAK)||(!selecting&&!renewing&&!rebinding))return false;
    /* ACK/NAK changes no lease state until its server identity and L2 path validate. */
    uint32_t lease_mask=mask?mask:net_ctx.mask;
    if(!valid_server_identity(src,server,eth_src,b))return false;
    if(!rebinding) {
        if(server!=net_ctx.server_id||!net_ctx.have_server_mac||!same_server_mac(eth_src,net_ctx.server_mac))return false;
    } else if(server==net_ctx.server_id) {
        if(!net_ctx.have_server_mac||!same_server_mac(eth_src,net_ctx.server_mac))return false;
    }
    if(type==DHCP_NAK) {
        /* A NAK normally has yiaddr=0 and omits subnet options; identity is enough. */
        if(rebinding&&server!=net_ctx.server_id&&!server_on_lease_subnet(server,net_ctx.address,net_ctx.mask))return false;
        net_ctx.address=net_ctx.mask=net_ctx.gateway=net_ctx.server_id=0;
        net_ctx.lease_expiry=net_ctx.lease_t1=net_ctx.lease_t2=0;net_dhcp_start();return true;
    }
    if(!server_on_lease_subnet(server,offered,lease_mask))return false;
    uint32_t accepted_lease=lease?lease:60;
    if(accepted_lease>DHCP_LEASE_MAX)accepted_lease=DHCP_LEASE_MAX;
    uint32_t default_t1=accepted_lease/2,default_t2=(uint32_t)(((uint64_t)accepted_lease*7)/8);
    if(!default_t1)default_t1=1;if(!default_t2)default_t2=2;
    if(!t1)t1=default_t1;if(!t2)t2=default_t2;
    if(t1>=t2||t2>=accepted_lease)return false;
    if(mask)net_ctx.mask=mask;if(router)net_ctx.gateway=router;
    net_ctx.address=offered;net_ctx.server_id=server;memcpy(net_ctx.server_mac,eth_src,6);net_ctx.have_server_mac=1;
    net_ctx.lease_seconds=accepted_lease;
    uint64_t now=net_now();net_ctx.dhcp_state=DHCP_BOUND;net_ctx.dhcp_retries=0;
    net_ctx.lease_t1=now+millis(t1);net_ctx.lease_t2=now+millis(t2);
    net_ctx.lease_expiry=now+millis(net_ctx.lease_seconds);net_ctx.dhcp_deadline=net_ctx.lease_t1;return true;
}
void net_dhcp_poll(void) {
    uint64_t now=net_now();
    if(net_ctx.dhcp_state==DHCP_BOUND) {
        if(now>=net_ctx.lease_expiry)goto expired;
        if(now<net_ctx.lease_t1)return;
        if(!net_ctx.have_server_mac)goto expired;
        net_ctx.dhcp_state=now>=net_ctx.lease_t2?DHCP_REBINDING:DHCP_RENEWING;
        net_ctx.dhcp_retries=0;net_ctx.dhcp_deadline=now+millis(1);
        (void)emit_message(DHCP_REQUEST,false);return;
    }
    if(net_ctx.dhcp_state==DHCP_RENEWING&&now>=net_ctx.lease_t2) {
        net_ctx.dhcp_state=DHCP_REBINDING;net_ctx.dhcp_retries=0;net_ctx.dhcp_deadline=now+millis(1);
        (void)emit_message(DHCP_REQUEST,false);return;
    }
    if(net_ctx.dhcp_state==DHCP_RENEWING||net_ctx.dhcp_state==DHCP_REBINDING) {
        if(now>=net_ctx.lease_expiry)goto expired;
        if(now<net_ctx.dhcp_deadline)return;
        (void)emit_message(DHCP_REQUEST,false);net_ctx.dhcp_retries++;
        uint32_t wait=1u<<(net_ctx.dhcp_retries<5?net_ctx.dhcp_retries:5);
        uint64_t next=now+millis(wait),limit=net_ctx.dhcp_state==DHCP_RENEWING?net_ctx.lease_t2:net_ctx.lease_expiry;
        net_ctx.dhcp_deadline=next<limit?next:limit;return;
    }
    if(net_ctx.dhcp_state!=DHCP_SELECTING&&net_ctx.dhcp_state!=DHCP_REQUESTING)return;
    if(now<net_ctx.dhcp_deadline)return;
    if(net_ctx.dhcp_retries>=RETRY_MAX) {
        if(net_ctx.address){net_ctx.address=net_ctx.mask=net_ctx.gateway=net_ctx.server_id=0;net_dhcp_start();}
        else {net_ctx.dhcp_retries=0;net_ctx.dhcp_deadline=now+millis(8);(void)emit_message(DHCP_DISCOVER,false);}
        return;
    }
    uint8_t m=net_ctx.dhcp_state==DHCP_SELECTING?DHCP_DISCOVER:DHCP_REQUEST;
    (void)emit_message(m,m==DHCP_REQUEST&&net_ctx.server_id!=0);
    net_ctx.dhcp_retries++;
    uint32_t wait=1u<<(net_ctx.dhcp_retries<5?net_ctx.dhcp_retries:5);
    net_ctx.dhcp_deadline=now+millis(wait);return;
expired:
    net_ctx.address=net_ctx.mask=net_ctx.gateway=net_ctx.server_id=0;
    net_ctx.lease_expiry=net_ctx.lease_t1=net_ctx.lease_t2=0;net_dhcp_start();
}

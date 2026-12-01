#include "internal.h"
#include "platform.h"

static void close_conn(struct net_conn *c) { memset(c,0,sizeof(*c)); }
void net_tcp_reset(void) { memset(net_ctx.conn,0,sizeof(net_ctx.conn)); }
static struct net_conn *lookup(uint32_t ip,uint16_t port) {
    for(unsigned i=0;i<NET_TCP_SLOTS;i++) {
        struct net_conn *c=&net_ctx.conn[i];
        if(c->state!=TCP_CLOSED&&c->peer_ip==ip&&c->peer_port==port)return c;
    }
    return NULL;
}
static bool emit_segment(struct net_conn *c,uint8_t flags,const uint8_t *data,size_t len,bool track) {
    if(len>NET_TCP_MSS||len>FRAME_MAX-ETH_LEN-IP_LEN-20)return false;
    uint8_t segment[20+NET_TCP_MSS]={0};
    net_put16(segment,(uint16_t)80);net_put16(segment+2,c->peer_port);
    net_put32(segment+4,c->send_next);net_put32(segment+8,c->recv_next);
    segment[12]=0x50;segment[13]=flags;
    uint16_t window=(uint16_t)(NET_TCP_RX_BYTES-c->rx_len);net_put16(segment+14,window);
    if(len)memcpy(segment+20,data,len);
    net_put16(segment+16,net_tcp_checksum(net_ctx.address,c->peer_ip,segment,20+len));
    uint8_t frame[FRAME_MAX];uint16_t id;net_poll_identification(&id);
    size_t frame_len=net_build_ipv4(frame,c->peer_mac,c->peer_ip,IP_TCP,segment,20+len,id);
    if(!frame_len||!net_emit(frame,frame_len))return false;
    if(track) {
        memcpy(c->pending,frame,frame_len);c->pending_len=(uint16_t)frame_len;
        c->send_next+=(uint32_t)len+((flags&(TCP_SYN|TCP_FIN))?1u:0u);
        c->deadline=net_now()+timer_ticks_from_ms(1000);c->retries=0;
    }
    return true;
}
static bool tcp_options_valid(const uint8_t *p,size_t len,uint16_t *mss) {
    bool saw_mss=false;*mss=536;
    size_t i=0;
    while(i<len) {
        uint8_t kind=p[i++];if(kind==0)return true;if(kind==1)continue;
        if(i>=len)return false;uint8_t n=p[i++];if(n<2||n-2>len-i)return false;
        if((kind==2&&n!=4)||(kind==3&&n!=3)||(kind==4&&n!=2)||(kind==8&&n!=10))return false;
        if(kind==2){if(saw_mss)return false;saw_mss=true;*mss=net_be16(p+i);if(!*mss)return false;if(*mss>NET_TCP_MSS)*mss=NET_TCP_MSS;}
        i+=n-2;
    }
    return true;
}
static void send_ack(struct net_conn *c) { (void)emit_segment(c,TCP_ACK,NULL,0,false); }
static void accept_syn(const uint8_t *eth,uint32_t peer_ip,uint16_t peer_port,
                       uint32_t seq,uint16_t window,uint16_t mss) {
    struct net_conn *c=NULL;
    for(unsigned i=0;i<NET_TCP_SLOTS;i++)if(net_ctx.conn[i].state==TCP_CLOSED){c=&net_ctx.conn[i];break;}
    if(!c)return;
    memset(c,0,sizeof(*c));c->state=TCP_SYN_RCVD;c->peer_ip=peer_ip;c->peer_port=peer_port;
    c->peer_window=window;c->peer_mss=mss;memcpy(c->peer_mac,eth+6,6);c->recv_next=seq+1;
    c->send_next=net_ctx.initial_sequence;c->send_una=c->send_next;
    c->idle_deadline=net_now()+timer_ticks_from_ms(60000);
    net_ctx.initial_sequence+=0x10001u;
    if(!emit_segment(c,TCP_SYN|TCP_ACK,NULL,0,true))close_conn(c);
}
void net_tcp_input(const uint8_t *eth,const uint8_t *ip,size_t ip_len) {
    if(ip_len<IP_LEN)return;size_t ihl=(ip[0]&15u)*4u;
    size_t total=net_be16(ip+2);if(ihl<IP_LEN||ihl>total||total>ip_len||total-ihl<20)return;
    const uint8_t *t=ip+ihl;size_t seglen=total-ihl,thlen=(t[12]>>4)*4u;
    uint16_t peer_mss;
    if(thlen<20||thlen>seglen||(t[12]&0x0e)||!tcp_options_valid(t+20,thlen-20,&peer_mss))return;
    uint32_t peer_ip=net_be32(ip+12),seq=net_be32(t+4),ack=net_be32(t+8);
    uint16_t peer_port=net_be16(t),local_port=net_be16(t+2),window=net_be16(t+14);
    uint8_t flags=t[13];size_t payload_len=seglen-thlen;const uint8_t *payload=t+thlen;
    if(local_port!=80||!peer_port)return;
    struct net_conn *c=lookup(peer_ip,peer_port);
    if(!c) {
        if((flags&TCP_SYN)&&!(flags&(TCP_ACK|TCP_RST|TCP_FIN))&&net_ctx.address)
            accept_syn(eth,peer_ip,peer_port,seq,window,peer_mss);
        return;
    }
    if(flags&TCP_RST) {
        if(seq==c->recv_next)close_conn(c);
        return;
    }
    if((flags&TCP_SYN)&&c->state==TCP_SYN_RCVD&&seq+1==c->recv_next) {
        if(c->pending_len)(void)net_emit(c->pending,c->pending_len);
        return;
    }
    if(c->state==TCP_SYN_RCVD&&(seq!=c->recv_next||!(flags&TCP_ACK)))return;
    if(c->state!=TCP_SYN_RCVD&&(!(flags&TCP_ACK)||seq!=c->recv_next)) {
        if(flags&TCP_ACK)send_ack(c);
        return;
    }
    if(flags&TCP_ACK) {
        int32_t delta=(int32_t)(ack-c->send_una);
        int32_t outstanding=(int32_t)(c->send_next-c->send_una);
        if(delta<0||delta>outstanding)return;
        if(delta>0) {
            c->send_una=ack;
            if(ack==c->send_next)c->pending_len=0;
            if(c->state==TCP_SYN_RCVD&&ack==c->send_next)c->state=TCP_ESTABLISHED;
        }
        c->peer_window=window;
    }
    c->idle_deadline=net_now()+timer_ticks_from_ms(60000);
    if(c->state==TCP_SYN_RCVD)return;
    if(payload_len) {
        size_t free_bytes=NET_TCP_RX_BYTES-c->rx_len;
        if(seq!=c->recv_next||payload_len>free_bytes){send_ack(c);return;}
        size_t tail=(c->rx_head+c->rx_len)%NET_TCP_RX_BYTES;
        size_t first=NET_TCP_RX_BYTES-tail;if(first>payload_len)first=payload_len;
        memcpy(c->rx+tail,payload,first);if(first<payload_len)memcpy(c->rx,payload+first,payload_len-first);
        c->rx_len+=(uint16_t)payload_len;c->recv_next+=(uint32_t)payload_len;
    }
    if(flags&TCP_FIN) {
        if(seq+payload_len==c->recv_next){c->recv_next++;c->state=TCP_FIN_WAIT;
            c->idle_deadline=net_now()+timer_ticks_from_ms(60000);}
        send_ack(c);
    } else if(payload_len)send_ack(c);
}
bool net_tcp_write_impl(unsigned slot,const uint8_t *bytes,size_t len) {
    if(slot>=NET_TCP_SLOTS||(!bytes&&len)||!len||len>NET_TCP_MSS)return false;
    struct net_conn *c=&net_ctx.conn[slot];
    if(c->state!=TCP_ESTABLISHED||c->pending_len||len>c->peer_window||len>c->peer_mss)return false;
    c->idle_deadline=net_now()+timer_ticks_from_ms(60000);
    return emit_segment(c,TCP_ACK|TCP_PSH,bytes,len,true);
}
size_t net_tcp_read_impl(unsigned slot,uint8_t *bytes,size_t capacity) {
    if(slot>=NET_TCP_SLOTS||(!bytes&&capacity))return 0;
    struct net_conn *c=&net_ctx.conn[slot];size_t n=c->rx_len;if(n>capacity)n=capacity;
    size_t first=NET_TCP_RX_BYTES-c->rx_head;if(first>n)first=n;
    if(n)memcpy(bytes,c->rx+c->rx_head,first);if(first<n)memcpy(bytes+first,c->rx,n-first);
    c->rx_head=(uint16_t)((c->rx_head+n)%NET_TCP_RX_BYTES);c->rx_len-=(uint16_t)n;
    if(n&&c->state!=TCP_CLOSED)send_ack(c);
    return n;
}
void net_tcp_poll(void) {
    uint64_t now=net_now();
    for(unsigned i=0;i<NET_TCP_SLOTS;i++) {
        struct net_conn *c=&net_ctx.conn[i];if(c->state==TCP_CLOSED)continue;
        if(now>=c->idle_deadline){close_conn(c);continue;}
        if(!c->pending_len||now<c->deadline)continue;
        if(c->retries>=RETRY_MAX){close_conn(c);continue;}
        (void)net_emit(c->pending,c->pending_len);c->retries++;
        uint64_t delay=timer_ticks_from_ms(1000u<<(c->retries<5?c->retries:5));
        c->deadline=now+delay;
    }
}

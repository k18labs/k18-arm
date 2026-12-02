#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "net.h"
#include "net_ipv6.h"
#include "virtio.h"

static const uint8_t local_mac[6]={0x52,0x54,0,0x12,0x34,0x56};
static const uint8_t peer_mac[6]={0x02,0xaa,0xbb,0xcc,0xdd,0xee};
static const uint8_t local_ip6[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1};
static const uint8_t peer_ip6[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,2};
static const uint8_t other_ip6[16]={0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,3};
static const uint8_t cookie_key[32]={0x82,0x11,0x9a,0x44,0x65,0x2e,0x17,0x90,0x31,0xa5,0xdc,0x72,0x1b,0x06,0x4f,0xe8,
    0x5a,0xc3,0x20,0x9d,0x77,0x14,0xb6,0x03,0xe1,0x48,0x2c,0x95,0x6f,0xd0,0x39,0xab};
enum { DHCP_OFFER=2,DHCP_ACK=5,TCP_FIN=1,TCP_SYN=2,TCP_RST=4,TCP_PSH=8,TCP_ACK=0x10,TEST_FRAME_MAX=1518 };
static uint8_t sent[1600];static size_t sent_len;static uint64_t now_ms;
bool virtio_net_mac(uint8_t mac[6]) { memcpy(mac,local_mac,6);return true; }
bool virtio_tx(const struct frame *f) { if(!f||f->len>sizeof(sent))return false;memcpy(sent,f->data,f->len);sent_len=f->len;return true; }
bool virtio_rx(struct frame *f) { (void)f;return false; }
uint64_t timer_now(void) { return now_ms; }
uint64_t timer_frequency(void) { return 1000; }
uint64_t timer_ticks_from_ms(uint64_t ms) { return ms; }

static uint32_t ip4(unsigned a,unsigned b,unsigned c,unsigned d) { return a<<24|b<<16|c<<8|d; }
static void ethernet(uint8_t *p,const uint8_t *dst,const uint8_t *src,uint16_t type) {
    memcpy(p,dst,6);memcpy(p+6,src,6);p[12]=(uint8_t)(type>>8);p[13]=(uint8_t)type;
}
static size_t ipv4(uint8_t *frame,const uint8_t *dst_mac,const uint8_t *src_mac,
                   uint32_t src,uint32_t dst,uint8_t proto,const uint8_t *payload,size_t n,uint16_t frag) {
    ethernet(frame,dst_mac,src_mac,0x0800);uint8_t *h=frame+14;memset(h,0,20);
    h[0]=0x45;h[2]=(uint8_t)((20+n)>>8);h[3]=(uint8_t)(20+n);h[4]=0x11;
    h[6]=(uint8_t)(frag>>8);h[7]=(uint8_t)frag;h[8]=64;h[9]=proto;
    h[12]=(uint8_t)(src>>24);h[13]=(uint8_t)(src>>16);h[14]=(uint8_t)(src>>8);h[15]=(uint8_t)src;
    h[16]=(uint8_t)(dst>>24);h[17]=(uint8_t)(dst>>16);h[18]=(uint8_t)(dst>>8);h[19]=(uint8_t)dst;
    uint16_t sum=net_checksum(h,20);h[10]=(uint8_t)(sum>>8);h[11]=(uint8_t)sum;
    memcpy(h+20,payload,n);return 34+n;
}
static size_t udp(uint8_t *p,uint16_t sp,uint16_t dp,const uint8_t *data,size_t n) {
    p[0]=(uint8_t)(sp>>8);p[1]=(uint8_t)sp;p[2]=(uint8_t)(dp>>8);p[3]=(uint8_t)dp;
    p[4]=(uint8_t)((8+n)>>8);p[5]=(uint8_t)(8+n);p[6]=p[7]=0;memcpy(p+8,data,n);return 8+n;
}
static void reset(void) { memset(sent,0,sizeof(sent));sent_len=0;now_ms=0;assert(net_init(local_mac,0x12345678,0x10203040,cookie_key)); }
static void test_net_init_requires_nonzero_cookie_key(void) {
    uint8_t zero_key[32]={0};
    assert(!net_init(local_mac,0x12345678,0x10203040,NULL));
    assert(!net_init(local_mac,0x12345678,0x10203040,zero_key));
    reset();
}
static size_t dhcp_reply(uint8_t *f,uint8_t type);
static size_t tcp_packet(uint8_t *f,uint32_t seq,uint32_t ack,uint8_t flags,const uint8_t *data,size_t n);
static size_t tcp_packet_from(uint8_t *f,uint16_t source_port,uint32_t seq,uint32_t ack,uint8_t flags,const uint8_t *data,size_t n);
static size_t tcp6_packet(uint8_t *frame,const uint8_t source[16],uint16_t source_port,
                          uint32_t seq,uint32_t ack,uint8_t flags,const uint8_t *data,size_t len) {
    uint8_t segment[128]={0};size_t header=(flags&TCP_SYN)?24:20;
    assert(len<=sizeof(segment)-header);segment[0]=(uint8_t)(source_port>>8);segment[1]=(uint8_t)source_port;
    segment[2]=0;segment[3]=80;segment[4]=(uint8_t)(seq>>24);segment[5]=(uint8_t)(seq>>16);
    segment[6]=(uint8_t)(seq>>8);segment[7]=(uint8_t)seq;segment[8]=(uint8_t)(ack>>24);
    segment[9]=(uint8_t)(ack>>16);segment[10]=(uint8_t)(ack>>8);segment[11]=(uint8_t)ack;
    segment[12]=(uint8_t)((header/4)<<4);segment[13]=flags;segment[14]=0x10;
    if(flags&TCP_SYN){segment[20]=2;segment[21]=4;segment[22]=4;segment[23]=0xb0;}
    if(len)memcpy(segment+header,data,len);
    uint16_t check=k18_ipv6_checksum(source,local_ip6,K18_IPV6_TCP,segment,header+len);
    segment[16]=(uint8_t)(check>>8);segment[17]=(uint8_t)check;
    memset(frame,0,14+40+header+len);memcpy(frame,local_mac,6);memcpy(frame+6,peer_mac,6);
    frame[12]=0x86;frame[13]=0xdd;uint8_t *ip=frame+14;ip[0]=0x60;
    ip[4]=(uint8_t)((header+len)>>8);ip[5]=(uint8_t)(header+len);ip[6]=K18_IPV6_TCP;ip[7]=64;
    memcpy(ip+8,source,16);memcpy(ip+24,local_ip6,16);memcpy(ip+40,segment,header+len);
    return 14+40+header+len;
}
static size_t tcp6_ns(uint8_t *frame) {
    memset(frame,0,86);frame[0]=0x33;frame[1]=0x33;frame[2]=0xff;
    frame[3]=local_ip6[13];frame[4]=local_ip6[14];frame[5]=local_ip6[15];
    memcpy(frame+6,peer_mac,6);frame[12]=0x86;frame[13]=0xdd;
    uint8_t *ip=frame+14;ip[0]=0x60;ip[5]=32;ip[6]=58;ip[7]=255;
    memcpy(ip+8,peer_ip6,16);ip[24]=0xff;ip[25]=2;ip[35]=1;ip[36]=0xff;
    ip[37]=local_ip6[13];ip[38]=local_ip6[14];ip[39]=local_ip6[15];
    uint8_t *icmp=ip+40;icmp[0]=135;memcpy(icmp+8,local_ip6,16);
    icmp[24]=1;icmp[25]=1;memcpy(icmp+26,peer_mac,6);
    uint16_t check=k18_ipv6_checksum(ip+8,ip+24,58,icmp,32);
    icmp[2]=(uint8_t)(check>>8);icmp[3]=(uint8_t)check;return 86;
}
static bool dhcp_option(const uint8_t *packet,size_t packet_len,uint8_t code,uint8_t *out,size_t cap,size_t *out_len) {
    if(packet_len<14+20+8+240)return false;const uint8_t *b=packet+42;size_t n=packet_len-42,i=240;
    while(i<n){uint8_t c=b[i++];if(c==255)return false;if(!c)continue;if(i>=n)return false;uint8_t l=b[i++];if(l>n-i)return false;
        if(c==code){if(l>cap)return false;memcpy(out,b+i,l);*out_len=l;return true;}i+=l;}
    return false;
}
static void acquire_lease(void) {
    uint8_t f[400];size_t n=dhcp_reply(f,DHCP_OFFER);net_input(f,n);
    n=dhcp_reply(f,DHCP_ACK);net_input(f,n);
}

static void test_checksum_vectors(void) {
    uint8_t ip[20]={0x45,0,0,20,0,1,0,0,64,17,0,0,192,0,2,1,192,0,2,2};
    uint16_t c=net_checksum(ip,sizeof(ip));ip[10]=(uint8_t)(c>>8);ip[11]=(uint8_t)c;
    assert(c==0xf6d4);assert(net_checksum(ip,sizeof(ip))==0);
    uint8_t tcp[20]={0};tcp[12]=0x50;
    uint16_t tc=net_tcp_checksum(ip4(192,0,2,1),ip4(192,0,2,2),tcp,sizeof(tcp));
    tcp[16]=(uint8_t)(tc>>8);tcp[17]=(uint8_t)tc;
    assert(net_tcp_checksum(ip4(192,0,2,1),ip4(192,0,2,2),tcp,sizeof(tcp))==0);
}
static void test_arp_request_reply(void) {
    reset();uint8_t f[400];size_t n=dhcp_reply(f,2);net_input(f,n);n=dhcp_reply(f,5);net_input(f,n);
    memset(f,0,sizeof(f));memset(f,0xff,6);ethernet(f,f,peer_mac,0x0806);
    uint8_t *a=f+14;a[1]=1;a[2]=8;a[4]=6;a[5]=4;a[7]=1;memcpy(a+8,peer_mac,6);
    /* Use network-order wire fields, not host-order stores. */
    a[14]=192;a[15]=0;a[16]=2;a[17]=1;a[24]=192;a[25]=0;a[26]=2;a[27]=55;
    sent_len=0;net_input(f,42);assert(sent_len==42);assert(sent[12]==8&&sent[13]==6);
    assert(sent[20]==0&&sent[21]==2&&sent[28]==192&&sent[31]==55&&sent[41]==1);
}
static size_t dhcp_reply(uint8_t *f,uint8_t type) {
    uint8_t b[300]={0};b[0]=2;b[1]=1;b[2]=6;
    b[4]=0x12;b[5]=0x34;b[6]=0x56;b[7]=0x78;
    b[16]=192;b[17]=0;b[18]=2;b[19]=55;memcpy(b+28,local_mac,6);
    b[236]=99;b[237]=130;b[238]=83;b[239]=99;
    size_t n=240;b[n++]=53;b[n++]=1;b[n++]=type;b[n++]=54;b[n++]=4;b[n++]=192;b[n++]=0;b[n++]=2;b[n++]=1;
    b[n++]=1;b[n++]=4;b[n++]=255;b[n++]=255;b[n++]=255;b[n++]=0;
    b[n++]=3;b[n++]=4;b[n++]=192;b[n++]=0;b[n++]=2;b[n++]=1;
    b[n++]=51;b[n++]=4;b[n++]=0;b[n++]=0;b[n++]=0;b[n++]=60;b[n++]=255;
    uint8_t u[320];size_t un=udp(u,67,68,b,n);
    return ipv4(f,(uint8_t[6]){255,255,255,255,255,255},peer_mac,ip4(192,0,2,1),ip4(255,255,255,255),17,u,un,0);
}
static void test_dhcp_offer_request_ack(void) {
    reset();assert(sent_len>42&&sent[12]==8&&sent[13]==0); /* DISCOVER */
    assert(sent[26]==0&&sent[27]==0&&sent[28]==0&&sent[29]==0);
    uint8_t f[400];size_t n=dhcp_reply(f,2);f[46]^=1;sent_len=0;net_input(f,n);
    assert(sent_len==0);uint32_t before_lease;assert(!net_address(&before_lease,NULL,NULL));
    n=dhcp_reply(f,2);net_input(f,n);
    assert(sent_len>42); /* REQUEST */
    assert(sent[26]==0&&sent[27]==0&&sent[28]==0&&sent[29]==0);
    const uint8_t *bootp=sent+42;assert(bootp[12]==0&&bootp[13]==0&&bootp[14]==0&&bootp[15]==0);
    uint8_t opt[4];size_t optlen=0;assert(dhcp_option(sent,sent_len,53,opt,sizeof(opt),&optlen)&&optlen==1&&opt[0]==3);
    assert(dhcp_option(sent,sent_len,50,opt,sizeof(opt),&optlen)&&optlen==4&&memcmp(opt,(uint8_t[]){192,0,2,55},4)==0);
    assert(dhcp_option(sent,sent_len,54,opt,sizeof(opt),&optlen)&&optlen==4&&memcmp(opt,(uint8_t[]){192,0,2,1},4)==0);
    n=dhcp_reply(f,5);sent_len=0;net_input(f,n);
    uint32_t address=0,mask=0,gateway=0;
    assert(net_address(&address,&mask,&gateway));
    assert(address==ip4(192,0,2,55)&&mask==ip4(255,255,255,0)&&gateway==ip4(192,0,2,1));
    now_ms=30000;net_poll();assert(sent_len>42);
    bootp=sent+42;assert(bootp[12]==192&&bootp[13]==0&&bootp[14]==2&&bootp[15]==55); /* lease renewal */
    assert(!memcmp(sent,peer_mac,6)); /* T1 is unicast to the DHCP server MAC */
    assert(sent[30]==192&&sent[31]==0&&sent[32]==2&&sent[33]==1); /* IPv4 destination */
    assert(sent[26]==192&&sent[27]==0&&sent[28]==2&&sent[29]==55);
    assert(dhcp_option(sent,sent_len,53,opt,sizeof(opt),&optlen)&&opt[0]==3);
    assert(!dhcp_option(sent,sent_len,50,opt,sizeof(opt),&optlen));
    assert(!dhcp_option(sent,sent_len,54,opt,sizeof(opt),&optlen));
}
static void set_dhcp_reply_server(uint8_t *f,uint32_t ip,const uint8_t mac[6]) {
    memcpy(f+6,mac,6);f[26]=(uint8_t)(ip>>24);f[27]=(uint8_t)(ip>>16);f[28]=(uint8_t)(ip>>8);f[29]=(uint8_t)ip;
    uint8_t *b=f+42;size_t i=240;
    while(i<300&&b[i]!=255) { uint8_t code=b[i++];if(!code)continue;uint8_t n=b[i++];
        if(code==54&&n==4){b[i]=(uint8_t)(ip>>24);b[i+1]=(uint8_t)(ip>>16);b[i+2]=(uint8_t)(ip>>8);b[i+3]=(uint8_t)ip;return;}i+=n; }
    assert(!"missing DHCP server identifier");
}
static void make_minimal_nak(uint8_t *f) {
    uint8_t *b=f+42;b[16]=b[17]=b[18]=b[19]=0;
    size_t i=240;b[i++]=53;b[i++]=1;b[i++]=6;b[i++]=54;b[i++]=4;
    b[i++]=192;b[i++]=0;b[i++]=2;b[i++]=1;b[i]=255;
}
static void test_dhcp_server_validation_and_timers(void) {
    uint8_t f[400],other_mac[6]={0x02,1,2,3,4,5};uint32_t address=0;
    reset();size_t n=dhcp_reply(f,DHCP_OFFER);net_input(f,n);
    n=dhcp_reply(f,DHCP_ACK);set_dhcp_reply_server(f,ip4(192,0,2,1),other_mac);f[58]=192;f[59]=0;f[60]=2;f[61]=77;net_input(f,n);
    assert(!net_address(&address,NULL,NULL)); /* matching server ID/IP but wrong L2 identity */
    n=dhcp_reply(f,DHCP_ACK);set_dhcp_reply_server(f,ip4(192,0,2,9),other_mac);net_input(f,n);
    assert(!net_address(&address,NULL,NULL)); /* rogue ACK cannot bind */
    n=dhcp_reply(f,DHCP_ACK);net_input(f,n);assert(net_address(&address,NULL,NULL));
    now_ms=30000;sent_len=0;net_poll();assert(!memcmp(sent,peer_mac,6));
    n=dhcp_reply(f,6);set_dhcp_reply_server(f,ip4(192,0,2,9),other_mac);net_input(f,n);
    assert(net_address(&address,NULL,NULL)&&address==ip4(192,0,2,55)); /* rogue NAK cannot clear a renewing lease */
    n=dhcp_reply(f,DHCP_ACK);set_dhcp_reply_server(f,ip4(192,0,2,1),other_mac);f[58]=192;f[59]=0;f[60]=2;f[61]=77;net_input(f,n);
    assert(net_address(&address,NULL,NULL)&&address==ip4(192,0,2,55)); /* selected IP/ID with the wrong MAC is rejected */
    n=dhcp_reply(f,DHCP_ACK);set_dhcp_reply_server(f,ip4(192,0,2,9),other_mac);f[58]=192;f[59]=0;f[60]=2;f[61]=77;net_input(f,n);
    assert(net_address(&address,NULL,NULL)&&address==ip4(192,0,2,55)); /* rogue ACK cannot replace the lease */
    n=dhcp_reply(f,DHCP_ACK);sent_len=0;net_input(f,n);assert(net_address(&address,NULL,NULL)); /* selected-server renewal ACK */
    now_ms=60000;sent_len=0;net_poll();assert(sent_len>42); /* next T1 after renewed lease */
    assert(!memcmp(sent,peer_mac,6));

    reset();n=dhcp_reply(f,DHCP_OFFER);net_input(f,n);n=dhcp_reply(f,DHCP_ACK);net_input(f,n);
    now_ms=30000;net_poll();
    n=dhcp_reply(f,6);make_minimal_nak(f);sent_len=0;net_input(f,n);assert(sent_len>42);assert(!net_address(&address,NULL,NULL)); /* zero-yiaddr, no-mask selected-server NAK accepted */

    reset();n=dhcp_reply(f,DHCP_OFFER);net_input(f,n);n=dhcp_reply(f,DHCP_ACK);net_input(f,n);
    now_ms=52000;sent_len=0;net_poll();assert(sent_len>42);
    for(unsigned i=0;i<6;i++)assert(sent[i]==255); /* T2 rebinding L2 broadcast */
    assert(sent[30]==255&&sent[31]==255&&sent[32]==255&&sent[33]==255); /* T2 IPv4 broadcast */
    const uint8_t *bootp=sent+42;assert(bootp[12]==192&&bootp[15]==55&&bootp[10]==0x80&&bootp[11]==0);
    uint8_t opt[4];size_t optlen=0;
    assert(!dhcp_option(sent,sent_len,50,opt,sizeof(opt),&optlen));
    assert(!dhcp_option(sent,sent_len,54,opt,sizeof(opt),&optlen));
    n=dhcp_reply(f,DHCP_ACK);set_dhcp_reply_server(f,ip4(192,0,2,9),other_mac);net_input(f,n);
    assert(net_address(&address,NULL,NULL)); /* valid alternate on-link server ACK during rebinding */
}
static size_t tcp_packet(uint8_t *f,uint32_t seq,uint32_t ack,uint8_t flags,const uint8_t *data,size_t n) {
    return tcp_packet_from(f,12345,seq,ack,flags,data,n);
}
static size_t tcp_packet_from(uint8_t *f,uint16_t source_port,uint32_t seq,uint32_t ack,uint8_t flags,const uint8_t *data,size_t n) {
    uint8_t t[64]={0};t[0]=(uint8_t)(source_port>>8);t[1]=(uint8_t)source_port;t[2]=0;t[3]=80;
    t[4]=(uint8_t)(seq>>24);t[5]=(uint8_t)(seq>>16);t[6]=(uint8_t)(seq>>8);t[7]=(uint8_t)seq;
    t[8]=(uint8_t)(ack>>24);t[9]=(uint8_t)(ack>>16);t[10]=(uint8_t)(ack>>8);t[11]=(uint8_t)ack;
    t[12]=0x50;t[13]=flags;t[14]=0x10;t[15]=0;t[16]=t[17]=0;
    if(n)memcpy(t+20,data,n);
    uint16_t c=net_tcp_checksum(ip4(192,0,2,99),ip4(192,0,2,55),t,20+n);t[16]=(uint8_t)(c>>8);t[17]=(uint8_t)c;
    return ipv4(f,local_mac,peer_mac,ip4(192,0,2,99),ip4(192,0,2,55),6,t,20+n,0);
}
static size_t tcp_packet_to(uint8_t *f,uint16_t source_port,uint16_t dest_port,uint32_t seq,uint32_t ack,uint8_t flags) {
    size_t n=tcp_packet_from(f,source_port,seq,ack,flags,NULL,0);uint8_t *t=f+34;
    t[2]=(uint8_t)(dest_port>>8);t[3]=(uint8_t)dest_port;t[16]=t[17]=0;
    uint16_t c=net_tcp_checksum(ip4(192,0,2,99),ip4(192,0,2,55),t,20);
    t[16]=(uint8_t)(c>>8);t[17]=(uint8_t)c;return n;
}
static size_t tcp_packet_port(uint8_t *f,uint16_t source_port,uint32_t seq) {
    return tcp_packet_from(f,source_port,seq,0,TCP_SYN,NULL,0);
}
static size_t tcp_syn_with_mss(uint8_t *frame,uint16_t source_port,uint32_t seq,uint16_t mss) {
    size_t n=tcp_packet_port(frame,source_port,seq);uint8_t *ip=frame+14,*tcp=frame+34;
    tcp[12]=0x60;tcp[20]=2;tcp[21]=4;tcp[22]=(uint8_t)(mss>>8);tcp[23]=(uint8_t)mss;
    uint16_t total=(uint16_t)(((uint16_t)ip[2]<<8)|ip[3]);total=(uint16_t)(total+4);
    ip[2]=(uint8_t)(total>>8);ip[3]=(uint8_t)total;
    ip[10]=ip[11]=0;uint16_t ip_sum=net_checksum(ip,20);ip[10]=(uint8_t)(ip_sum>>8);ip[11]=(uint8_t)ip_sum;
    tcp[16]=tcp[17]=0;uint16_t tcp_sum=net_tcp_checksum(ip4(192,0,2,99),ip4(192,0,2,55),tcp,24);
    tcp[16]=(uint8_t)(tcp_sum>>8);tcp[17]=(uint8_t)tcp_sum;return n+4;
}
static uint32_t tcp_sequence(const uint8_t *frame) {
    return (uint32_t)frame[38]<<24|(uint32_t)frame[39]<<16|(uint32_t)frame[40]<<8|frame[41];
}
static size_t tcp_packet_window(uint8_t *frame,uint32_t seq,uint32_t ack,uint16_t window) {
    size_t n=tcp_packet(frame,seq,ack,TCP_ACK,NULL,0);uint8_t *tcp=frame+34;
    tcp[14]=(uint8_t)(window>>8);tcp[15]=(uint8_t)window;tcp[16]=tcp[17]=0;
    uint16_t sum=net_tcp_checksum(ip4(192,0,2,99),ip4(192,0,2,55),tcp,n-34);
    tcp[16]=(uint8_t)(sum>>8);tcp[17]=(uint8_t)sum;return n;
}
static void test_tcp_syn_cookie_is_stateless_and_bound_to_tuple(void) {
    reset();acquire_lease();uint8_t f[96],reply[96];
    size_t n=tcp_packet(f,100,0,TCP_SYN,NULL,0);net_input(f,n);
    assert(sent_len>=54&&sent[47]==(TCP_SYN|TCP_ACK));
    assert(net_connection_count()==0); /* Half-open peers consume no connection slot. */
    uint32_t cookie=tcp_sequence(sent);
    n=tcp_packet_from(reply,12345,101,cookie+1,TCP_ACK,NULL,0);
    net_input(reply,n);assert(net_connection_count()==1);
    uint32_t first_generation;bool connected,peer_closed;
    assert(net_tcp_slot_info(0,&first_generation,&connected,&peer_closed));
    assert(first_generation&&connected&&!peer_closed);

    reset();acquire_lease();n=tcp_packet(f,100,0,TCP_SYN,NULL,0);net_input(f,n);cookie=tcp_sequence(sent);
    n=tcp_packet_from(reply,12346,101,cookie+1,TCP_ACK,NULL,0);
    net_input(reply,n);assert(net_connection_count()==0); /* Cookie is bound to peer port. */
    n=tcp_packet_from(reply,12345,101,cookie+2,TCP_ACK,NULL,0);
    net_input(reply,n);assert(net_connection_count()==0); /* Invalid ACK cannot allocate a slot. */

    reset();acquire_lease();n=tcp_packet(f,100,0,TCP_SYN,NULL,0);net_input(f,n);
    cookie=tcp_sequence(sent);
    n=tcp_packet_from(reply,12345,101,cookie+1,TCP_ACK,NULL,0);
    net_input(reply,n);uint32_t second_generation;
    assert(net_tcp_slot_info(0,&second_generation,&connected,&peer_closed));
    assert(connected&&second_generation!=first_generation);

    reset();acquire_lease();n=tcp_packet(f,100,0,TCP_SYN,NULL,0);net_input(f,n);cookie=tcp_sequence(sent);
    now_ms=180000;n=tcp_packet_from(reply,12345,101,cookie+1,TCP_ACK,NULL,0);
    net_input(reply,n);assert(net_connection_count()==0); /* Cookie is time-limited. */
}
static void test_tcp_syn_cookie_preserves_peer_mss_and_advertises_ours(void) {
    reset();acquire_lease();uint8_t f[96],ack[96];
    size_t n=tcp_syn_with_mss(f,12345,300,600);net_input(f,n);
    assert(net_connection_count()==0&&sent[46]==0x60);
    assert(!memcmp(sent+54,(uint8_t[]){2,4,4,176},4)); /* server MSS=1200 */
    uint32_t cookie=tcp_sequence(sent);assert((cookie&7u)==4u); /* peer MSS 600 rounds down to 576 */
    n=tcp_packet_from(ack,12345,301,cookie+1,TCP_ACK,NULL,0);net_input(ack,n);
    assert(net_connection_count()==1);
    uint8_t response[577]={0};assert(net_tcp_write(0,response,sizeof(response)));
    assert(tcp_sequence(sent)==cookie+1+576&&sent_len==14+20+20+1);
}
static void test_tcp_tls_listener_port(void) {
    reset();acquire_lease();uint8_t frame[96];
    size_t n=tcp_packet_to(frame,12345,443,100,0,TCP_SYN);sent_len=0;net_input(frame,n);
    assert(sent_len>=58&&sent[34]==1&&sent[35]==0xbb);
    uint32_t server=tcp_sequence(sent);
    n=tcp_packet_to(frame,12345,443,101,server+1,TCP_ACK);net_input(frame,n);
    uint32_t generation;bool connected,peer_closed;uint16_t local_port;
    assert(net_tcp_slot_info(0,&generation,&connected,&peer_closed));
    assert(generation&&connected&&!peer_closed&&net_tcp_local_port(0,&local_port)&&local_port==443);
}
static void test_tcp_handshake_data_write_and_retransmit(void) {
    reset();acquire_lease();size_t n;
    uint8_t syn[80];n=tcp_packet(syn,100,0,2,NULL,0);sent_len=0;net_input(syn,n);
    assert(net_connection_count()==0&&sent_len>=58&&sent[47]==0x12);
    assert(net_checksum(sent+14,20)==0);
    uint32_t server_seq=(uint32_t)sent[38]<<24|(uint32_t)sent[39]<<16|(uint32_t)sent[40]<<8|sent[41];
    n=tcp_packet(syn,101,server_seq+1,0x10,NULL,0);net_input(syn,n);
    assert(net_connection_count()==1);
    uint32_t acknowledged=99;size_t pending=99;
    assert(net_tcp_tx_progress(0,&acknowledged)&&acknowledged==0);
    assert(net_tcp_tx_pending(0,&pending)&&pending==0);
    const uint8_t body[]="GET / HTTP/1.0\r\n\r\n";n=tcp_packet(syn,102,server_seq+1,0x18,body,sizeof(body)-1);net_input(syn,n);
    uint8_t got[64];assert(net_tcp_read(0,got,sizeof(got))==0); /* out-of-order payload not queued */
    n=tcp_packet(syn,101,server_seq+1,0x18,body,sizeof(body)-1);net_input(syn,n);
    assert(net_tcp_read(0,got,sizeof(got))==sizeof(body)-1);assert(!memcmp(got,body,sizeof(body)-1));
    assert(net_tcp_write(0,(const uint8_t *)"ok",2));assert(sent_len>=56);
    assert(net_tcp_tx_pending(0,&pending)&&pending==2);
    assert(net_tcp_write(0,(const uint8_t *)"busy",4));
    assert(net_tcp_tx_pending(0,&pending)&&pending==6);
    size_t saved_len=sent_len;uint8_t saved[1600];memcpy(saved,sent,saved_len);
    assert(net_checksum(sent+14,20)==0);
    assert(net_tcp_checksum(ip4(192,0,2,55),ip4(192,0,2,99),sent+34,sent_len-34)==0);
    now_ms=1001;net_poll();assert(sent_len==saved_len&&tcp_sequence(sent)==tcp_sequence(saved)); /* timed retransmission */
    n=tcp_packet(syn,(uint32_t)(101+sizeof(body)-1),server_seq+3,0x10,NULL,0);net_input(syn,n);
    assert(net_tcp_tx_progress(0,&acknowledged)&&acknowledged==2);
    assert(net_tcp_tx_pending(0,&pending)&&pending==4);
    assert(net_tcp_write(0,(const uint8_t *)"next",4));
    now_ms=62000;net_poll();assert(net_connection_count()==0); /* bounded idle slot lifetime */
}
static void test_tcp_stream_write_uses_peer_window(void) {
    reset();acquire_lease();uint8_t f[1600],payload[4800];memset(payload,0x5a,sizeof(payload));
    size_t n=tcp_syn_with_mss(f,12345,100,1200);net_input(f,n);uint32_t server=tcp_sequence(sent);
    n=tcp_packet(f,101,server+1,TCP_ACK,NULL,0);net_input(f,n);
    assert(net_tcp_write(0,payload,sizeof(payload)));
    /* The advertised 4096-byte window carries three segments; the fourth waits. */
    assert(tcp_sequence(sent)==server+1+2400);
    assert(sent_len==14+20+20+1200);
    /* Cumulative ACK advances the window and allows queued stream data to continue. */
    n=tcp_packet_window(f,101,server+1+1200,0);net_input(f,n);
    assert(tcp_sequence(sent)==server+1+2400); /* a shrunken window blocks the fourth segment */
    n=tcp_packet_window(f,101,server+1+1200,4096);net_input(f,n);
    assert(tcp_sequence(sent)==server+1+3600);
    assert(sent_len==14+20+20+1200);
}
static void test_tcp_close_fin_time_wait_lifecycle(void) {
    reset();acquire_lease();uint8_t f[96];size_t n=tcp_packet(f,100,0,TCP_SYN,NULL,0);
    net_input(f,n);uint32_t server=tcp_sequence(sent);
    n=tcp_packet(f,101,server+1,TCP_ACK,NULL,0);net_input(f,n);
    assert(net_tcp_close(0));assert((sent[47]&(TCP_ACK|TCP_FIN))==(TCP_ACK|TCP_FIN));
    uint32_t fin_seq=tcp_sequence(sent);
    n=tcp_packet(f,101,fin_seq+1,TCP_ACK,NULL,0);net_input(f,n);
    n=tcp_packet(f,101,fin_seq+1,TCP_ACK|TCP_FIN,NULL,0);net_input(f,n);
    assert(net_connection_count()==1); /* TIME_WAIT retains the tuple for duplicate FINs. */
    now_ms+=120000;net_poll();assert(net_connection_count()==0);
}
static void test_tcp_abort_sends_reset_and_releases_slot(void) {
    reset();acquire_lease();uint8_t f[96];
    size_t n=tcp_packet(f,100,0,TCP_SYN,NULL,0);net_input(f,n);uint32_t server=tcp_sequence(sent);
    n=tcp_packet(f,101,server+1,TCP_ACK,NULL,0);net_input(f,n);
    assert(net_connection_count()==1);
    sent_len=0;assert(net_tcp_abort(0));
    assert(sent_len==14+20+20&&sent[47]==(TCP_RST|TCP_ACK));
    assert(net_connection_count()==0&&!net_tcp_abort(0));
}
static void test_tcp_zero_window_stalls_and_resumes_stream(void) {
    reset();acquire_lease();uint8_t f[1600],payload[32]={0};
    size_t n=tcp_packet(f,100,0,TCP_SYN,NULL,0);net_input(f,n);uint32_t server=tcp_sequence(sent);
    n=tcp_packet_window(f,101,server+1,0);net_input(f,n);size_t ack_len=sent_len;
    assert(net_tcp_write(0,payload,sizeof(payload)));assert(sent_len==ack_len);
    n=tcp_packet_window(f,101,server+1,64);net_input(f,n);
    assert(sent_len==14+20+20+sizeof(payload));assert(tcp_sequence(sent)==server+1);
}
static void test_tcp_partial_ack_retransmits_only_unacked_suffix(void) {
    reset();acquire_lease();uint8_t f[1600],payload[1200];memset(payload,0x37,sizeof(payload));
    size_t n=tcp_syn_with_mss(f,12345,100,1200);net_input(f,n);uint32_t server=tcp_sequence(sent);
    n=tcp_packet(f,101,server+1,TCP_ACK,NULL,0);net_input(f,n);
    assert(net_tcp_write(0,payload,sizeof(payload)));
    n=tcp_packet(f,101,server+1+500,TCP_ACK,NULL,0);net_input(f,n);
    now_ms=1001;net_poll();assert(tcp_sequence(sent)==server+1+500);
    assert(sent_len==14+20+20+700&&sent[54]==0x37);
}
static void test_tcp_peer_fin_drains_response_then_closes(void) {
    reset();acquire_lease();uint8_t f[1600];size_t n=tcp_packet(f,100,0,TCP_SYN,NULL,0);
    net_input(f,n);uint32_t server=tcp_sequence(sent);
    n=tcp_packet(f,101,server+1,TCP_ACK,NULL,0);net_input(f,n);
    n=tcp_packet(f,101,server+1,TCP_ACK|TCP_FIN,NULL,0);net_input(f,n);
    assert(net_tcp_write(0,(const uint8_t *)"ok",2));uint32_t data_seq=tcp_sequence(sent);
    assert(net_tcp_close(0));assert((sent[47]&TCP_FIN)==0); /* queued data drains first */
    n=tcp_packet(f,102,data_seq+2,TCP_ACK,NULL,0);net_input(f,n);
    assert((sent[47]&(TCP_ACK|TCP_FIN))==(TCP_ACK|TCP_FIN));
    uint32_t fin_seq=tcp_sequence(sent);
    n=tcp_packet(f,102,fin_seq+1,TCP_ACK,NULL,0);net_input(f,n);
    assert(net_connection_count()==0); /* LAST_ACK closes directly after its ACK */
}
static void test_ipv4_bad_checksum_fragment_and_truncation(void) {
    reset();acquire_lease();uint8_t f[1600];size_t n=tcp_packet(f,100,0,TCP_SYN,NULL,0);
    f[24]^=1;net_input(f,n);assert(net_connection_count()==0);f[24]^=1;
    f[20]=0x20;f[21]=0;f[24]=f[25]=0;uint16_t c=net_checksum(f+14,20);f[24]=(uint8_t)(c>>8);f[25]=(uint8_t)c;
    net_input(f,n);assert(net_connection_count()==0);
    n=tcp_packet(f,100,0,TCP_SYN,NULL,0);net_input(f,n-1);assert(net_connection_count()==0);
    f[50]^=1;net_input(f,n);assert(net_connection_count()==0); /* TCP checksum */
    uint8_t over[TEST_FRAME_MAX+1]={0};net_input(over,sizeof(over));assert(net_connection_count()==0);
    n=tcp_packet(f,100,0,TCP_SYN,NULL,0);sent_len=0;net_input(f,n);
    assert(net_connection_count()==0&&sent_len>=58&&sent[47]==(TCP_SYN|TCP_ACK));
}
static void test_tcp_pool_is_bounded(void) {
    reset();acquire_lease();uint8_t f[96],cookies[NET_TCP_SLOTS][4];
    for(unsigned i=0;i<NET_TCP_SLOTS+2;i++) {
        size_t n=tcp_packet_port(f,(uint16_t)(10000+i),100+i);net_input(f,n);
        assert(net_connection_count()==0&&sent_len>=58);
        memcpy(cookies[i%NET_TCP_SLOTS],sent+38,4);
    }
    /* Only the final four authenticated ACKs allocate connection state. */
    for(unsigned i=2;i<NET_TCP_SLOTS+2;i++) {
        uint32_t cookie=(uint32_t)cookies[i%NET_TCP_SLOTS][0]<<24|
            (uint32_t)cookies[i%NET_TCP_SLOTS][1]<<16|
            (uint32_t)cookies[i%NET_TCP_SLOTS][2]<<8|cookies[i%NET_TCP_SLOTS][3];
        size_t n=tcp_packet_from(f,(uint16_t)(10000+i),101+i,cookie+1,TCP_ACK,NULL,0);
        net_input(f,n);
    }
    assert(net_connection_count()==NET_TCP_SLOTS);
    size_t n=tcp_packet_port(f,20000,200);net_input(f,n);assert(net_connection_count()==NET_TCP_SLOTS);
    now_ms=61000;net_poll();assert(net_connection_count()==0);
}
static void test_ipv6_config_neighbor_and_cookie_bound_tcp_stream(void) {
    reset();uint8_t configured[16];
    assert(!net_set_ipv6_address(NULL));
    uint8_t zero[16]={0},multicast[16]={0xff};
    assert(!net_set_ipv6_address(zero)&&!net_set_ipv6_address(multicast));
    assert(net_set_ipv6_address(local_ip6));assert(net_ipv6_address(configured));
    assert(!memcmp(configured,local_ip6,16));

    uint8_t frame[1600];size_t n=tcp6_ns(frame);sent_len=0;net_input(frame,n);
    assert(sent_len==86&&sent[12]==0x86&&sent[13]==0xdd&&sent[54]==136);
    assert(net_connection_count()==0);

    n=tcp6_packet(frame,peer_ip6,12345,100,0,TCP_SYN,NULL,0);sent_len=0;net_input(frame,n);
    assert(net_connection_count()==0&&sent_len==14+40+24);
    assert(sent[12]==0x86&&sent[13]==0xdd&&sent[54+13]==(TCP_SYN|TCP_ACK));
    struct k18_ipv6_packet response;
    assert(k18_ipv6_parse(sent+14,sent_len-14,&response));
    assert(!memcmp(response.source,local_ip6,16)&&!memcmp(response.destination,peer_ip6,16));
    const uint8_t *synack=response.payload;uint32_t cookie=(uint32_t)synack[4]<<24|
        (uint32_t)synack[5]<<16|(uint32_t)synack[6]<<8|synack[7];
    assert(!k18_ipv6_checksum(response.source,response.destination,K18_IPV6_TCP,
                              response.payload,response.payload_size));

    /* An ACK with another IPv6 source cannot replay this cookie. */
    n=tcp6_packet(frame,other_ip6,12345,101,cookie+1,TCP_ACK,NULL,0);sent_len=0;net_input(frame,n);
    assert(net_connection_count()==0);
    n=tcp6_packet(frame,peer_ip6,12345,101,cookie+1,TCP_ACK,NULL,0);net_input(frame,n);
    assert(net_connection_count()==1);

    n=tcp6_packet(frame,peer_ip6,12345,101,cookie+1,TCP_ACK|TCP_PSH,
                   (const uint8_t *)"GET / HTTP/1.0\r\n\r\n",18);sent_len=0;net_input(frame,n);
    assert(sent_len>=14+40+20);
    uint8_t received[64]={0};size_t count=net_tcp_read(0,received,sizeof(received));
    assert(count==18&&!memcmp(received,"GET / HTTP/1.0\r\n\r\n",18));
    assert(net_tcp_write(0,(const uint8_t *)"ok",2));
    assert(sent[12]==0x86&&sent[13]==0xdd&&sent_len==14+40+20+2);
    assert(sent[14+40+13]==(TCP_ACK|TCP_PSH)&&sent[14+40+20]=='o');
    assert(!k18_ipv6_checksum(sent+14+8,sent+14+24,K18_IPV6_TCP,
                              sent+14+40,sent_len-14-40));
    uint32_t response_seq=(uint32_t)sent[14+40+4]<<24|
        (uint32_t)sent[14+40+5]<<16|(uint32_t)sent[14+40+6]<<8|sent[14+40+7];
    n=tcp6_packet(frame,peer_ip6,12345,119,response_seq+2,TCP_ACK,NULL,0);net_input(frame,n);
    assert(net_tcp_close(0));assert((sent[14+40+13]&(TCP_ACK|TCP_FIN))==(TCP_ACK|TCP_FIN));
}
static void test_ipv6_malformed_and_fragmented_frames_fail_closed(void) {
    reset();assert(net_set_ipv6_address(local_ip6));uint8_t frame[1600];
    size_t n=tcp6_packet(frame,peer_ip6,12345,100,0,TCP_SYN,NULL,0);
    frame[14+40+16]^=1;sent_len=0;net_input(frame,n);
    assert(!sent_len&&net_connection_count()==0);

    n=tcp6_packet(frame,peer_ip6,12345,100,0,TCP_SYN,NULL,0);
    frame[14+6]=44;sent_len=0;net_input(frame,n); /* fragment/extension chain */
    assert(!sent_len&&net_connection_count()==0);

    n=tcp6_packet(frame,peer_ip6,12345,100,0,TCP_SYN,NULL,0);
    frame[14+24+15]^=1;sent_len=0;net_input(frame,n); /* wrong configured destination */
    assert(!sent_len&&net_connection_count()==0);

    n=tcp6_packet(frame,peer_ip6,12345,100,0,TCP_SYN,NULL,0);
    frame[6]|=1;sent_len=0;net_input(frame,n); /* multicast Ethernet source */
    assert(!sent_len&&net_connection_count()==0);

    n=tcp6_packet(frame,peer_ip6,12345,100,0,TCP_SYN,NULL,0);
    sent_len=0;net_input(frame,n-1);assert(!sent_len&&net_connection_count()==0);

    n=tcp6_ns(frame);frame[14+40+2]^=1;sent_len=0;net_input(frame,n);
    assert(!sent_len&&net_connection_count()==0);
}
int main(void) {
    test_net_init_requires_nonzero_cookie_key();test_checksum_vectors();test_arp_request_reply();
    test_dhcp_offer_request_ack();test_dhcp_server_validation_and_timers();
    test_tcp_syn_cookie_is_stateless_and_bound_to_tuple();test_tcp_syn_cookie_preserves_peer_mss_and_advertises_ours();
    test_tcp_tls_listener_port();
    test_tcp_handshake_data_write_and_retransmit();
    test_tcp_stream_write_uses_peer_window();
    test_tcp_close_fin_time_wait_lifecycle();
    test_tcp_abort_sends_reset_and_releases_slot();
    test_tcp_zero_window_stalls_and_resumes_stream();
    test_tcp_partial_ack_retransmits_only_unacked_suffix();
    test_tcp_peer_fin_drains_response_then_closes();
    test_ipv4_bad_checksum_fragment_and_truncation();test_tcp_pool_is_bounded();
    test_ipv6_config_neighbor_and_cookie_bound_tcp_stream();
    test_ipv6_malformed_and_fragmented_frames_fail_closed();
    puts("Ethernet, DHCP, IPv4/IPv6, TCP, checksum tests passed");return 0;
}

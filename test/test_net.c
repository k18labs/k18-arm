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
static uint8_t sent[1600];static size_t sent_len;static uint64_t now_ms;static uint32_t tcp_test_server_next;
static uint32_t tcp_tx_seq[64];static uint8_t tcp_tx_flags[64];static size_t tcp_tx_count;
bool virtio_net_mac(uint8_t mac[6]) { memcpy(mac,local_mac,6);return true; }
bool virtio_tx(const struct frame *f) {
    if(!f||f->len>sizeof(sent))return false;memcpy(sent,f->data,f->len);sent_len=f->len;
    if(f->len>=54&&f->data[12]==8&&f->data[13]==0&&f->data[23]==6&&tcp_tx_count<64) {
        const uint8_t *tcp=f->data+34;
        tcp_tx_seq[tcp_tx_count]=(uint32_t)tcp[4]<<24|(uint32_t)tcp[5]<<16|(uint32_t)tcp[6]<<8|tcp[7];
        tcp_tx_flags[tcp_tx_count++]=tcp[13];
    }
    return true;
}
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
static void reset(void) { memset(sent,0,sizeof(sent));sent_len=0;now_ms=0;tcp_test_server_next=0;tcp_tx_count=0;assert(net_init(local_mac,0x12345678,0x10203040,cookie_key)); }
static void clear_tcp_tx_log(void) { tcp_tx_count=0; }
static void test_net_init_requires_nonzero_cookie_key(void) {
    uint8_t zero_key[32]={0};
    assert(!net_init(local_mac,0x12345678,0x10203040,NULL));
    assert(!net_init(local_mac,0x12345678,0x10203040,zero_key));
    reset();
}
static size_t dhcp_reply(uint8_t *f,uint8_t type);
static size_t tcp_packet(uint8_t *f,uint32_t seq,uint32_t ack,uint8_t flags,const uint8_t *data,size_t n);
static size_t tcp_packet_from(uint8_t *f,uint16_t source_port,uint32_t seq,uint32_t ack,uint8_t flags,const uint8_t *data,size_t n);
static size_t tcp_packet_options(uint8_t *f,uint16_t source_port,uint16_t dest_port,
                                 uint32_t seq,uint32_t ack,uint8_t flags,
                                 const uint8_t *options,size_t options_len,
                                 const uint8_t *data,size_t n) {
    assert(options_len<=40&&!(options_len&3));
    size_t header_len=20+options_len;uint8_t t[TEST_FRAME_MAX]={0};
    assert(header_len<=60&&n<=sizeof(t)-header_len);
    t[0]=(uint8_t)(source_port>>8);t[1]=(uint8_t)source_port;
    t[2]=(uint8_t)(dest_port>>8);t[3]=(uint8_t)dest_port;
    t[4]=(uint8_t)(seq>>24);t[5]=(uint8_t)(seq>>16);t[6]=(uint8_t)(seq>>8);t[7]=(uint8_t)seq;
    t[8]=(uint8_t)(ack>>24);t[9]=(uint8_t)(ack>>16);t[10]=(uint8_t)(ack>>8);t[11]=(uint8_t)ack;
    t[12]=(uint8_t)((header_len/4)<<4);t[13]=flags;t[14]=0x10;
    if(options_len)memcpy(t+20,options,options_len);
    if(n)memcpy(t+header_len,data,n);
    uint16_t c=net_tcp_checksum(ip4(192,0,2,99),ip4(192,0,2,55),t,header_len+n);
    t[16]=(uint8_t)(c>>8);t[17]=(uint8_t)c;
    return ipv4(f,local_mac,peer_mac,ip4(192,0,2,99),ip4(192,0,2,55),6,t,header_len+n,0);
}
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
    return tcp_packet_options(f,source_port,80,seq,ack,flags,NULL,0,data,n);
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
static size_t tcp_syn_with_mss_sack(uint8_t *frame,uint16_t source_port,uint32_t seq,uint16_t mss) {
    const uint8_t options[]={2,4,(uint8_t)(mss>>8),(uint8_t)mss,4,2,1,1};
    return tcp_packet_options(frame,source_port,80,seq,0,TCP_SYN,options,sizeof(options),NULL,0);
}
static size_t tcp_syn_with_scale_timestamp(uint8_t *frame,uint16_t source_port,uint32_t seq,
                                           uint16_t mss,uint8_t scale,uint32_t tsval) {
    uint8_t options[20]={2,4,(uint8_t)(mss>>8),(uint8_t)mss,4,2,3,3,scale,1,
                         8,10,(uint8_t)(tsval>>24),(uint8_t)(tsval>>16),(uint8_t)(tsval>>8),(uint8_t)tsval,
                         0,0,0,0};
    return tcp_packet_options(frame,source_port,80,seq,0,TCP_SYN,options,sizeof(options),NULL,0);
}
static size_t tcp_ack_with_options(uint8_t *frame,uint32_t seq,uint32_t ack,uint16_t window,
                                   const uint8_t *options,size_t options_len) {
    size_t n=tcp_packet_options(frame,12345,80,seq,ack,TCP_ACK,options,options_len,NULL,0);
    uint8_t *tcp=frame+34;tcp[14]=(uint8_t)(window>>8);tcp[15]=(uint8_t)window;
    tcp[16]=tcp[17]=0;uint16_t sum=net_tcp_checksum(ip4(192,0,2,99),ip4(192,0,2,55),tcp,n-34);
    tcp[16]=(uint8_t)(sum>>8);tcp[17]=(uint8_t)sum;return n;
}
static uint32_t tcp_option_u32(const uint8_t *frame,uint8_t kind,unsigned field) {
    const uint8_t *tcp=frame+34;size_t header=(tcp[12]>>4)*4u;
    for(size_t i=20;i<header;) {
        uint8_t option=tcp[i++];if(option==0)break;if(option==1)continue;
        if(i>=header)return 0;uint8_t n=tcp[i++];if(n<2||n-2>header-i)return 0;
        if(option==kind&&n==10) { const uint8_t *p=tcp+i+field;
            return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3]; }
        i+=n-2;
    }
    return 0;
}
static uint8_t tcp_option_byte(const uint8_t *frame,uint8_t kind,unsigned offset) {
    const uint8_t *tcp=frame+34;size_t header=(tcp[12]>>4)*4u;
    for(size_t i=20;i<header;) {
        uint8_t option=tcp[i++];if(option==0)break;if(option==1)continue;
        if(i>=header)return 0;uint8_t n=tcp[i++];if(n<2||n-2>header-i)return 0;
        if(option==kind&&offset<n-2)return tcp[i+offset];i+=n-2;
    }
    return 0;
}
static uint32_t tcp_sequence(const uint8_t *frame) {
    return (uint32_t)frame[38]<<24|(uint32_t)frame[39]<<16|(uint32_t)frame[40]<<8|frame[41];
}
static size_t get_sack_blocks(const uint8_t *frame,uint32_t *left,uint32_t *right,size_t capacity) {
    if(sent_len<54)return 0;const uint8_t *tcp=frame+34;size_t header_len=(tcp[12]>>4)*4u;
    if(header_len<20||header_len>60)return 0;size_t i=20,count=0;
    while(i<header_len) {
        uint8_t kind=tcp[i++];if(!kind)break;if(kind==1)continue;
        if(i>=header_len)return 0;uint8_t length=tcp[i++];if(length<2||length-2>header_len-i)return 0;
        if(kind==5) {
            if(length<10||(length-2)%8)return 0;
            for(size_t at=i;at+8<=i+length-2;at+=8) {
                if(count<capacity) {
                    left[count]=(uint32_t)tcp[at]<<24|(uint32_t)tcp[at+1]<<16|
                                (uint32_t)tcp[at+2]<<8|tcp[at+3];
                    right[count]=(uint32_t)tcp[at+4]<<24|(uint32_t)tcp[at+5]<<16|
                                 (uint32_t)tcp[at+6]<<8|tcp[at+7];
                }
                ++count;
            }
        }
        i+=length-2;
    }
    return count;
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
    const uint8_t body[]="GET / HTTP/1.0\r\n\r\n";n=tcp_packet(syn,102,server_seq+1,0x18,body+1,sizeof(body)-2);net_input(syn,n);
    uint8_t got[64];assert(net_tcp_read(0,got,sizeof(got))==0); /* out-of-order payload not queued */
    n=tcp_packet(syn,101,server_seq+1,0x18,body,sizeof(body)-1);net_input(syn,n);
    assert(net_tcp_read(0,got,sizeof(got))==sizeof(body)-1);assert(!memcmp(got,body,sizeof(body)-1));
    assert(net_tcp_write(0,(const uint8_t *)"ok",2));assert(sent_len>=56);
    assert(net_tcp_tx_pending(0,&pending)&&pending==2);
    assert(net_tcp_write(0,(const uint8_t *)"busy",4));
    assert(net_tcp_tx_pending(0,&pending)&&pending==6);
    assert(net_checksum(sent+14,20)==0);
    assert(net_tcp_checksum(ip4(192,0,2,55),ip4(192,0,2,99),sent+34,sent_len-34)==0);
    now_ms=1001;net_poll();assert(sent_len==14+20+20+2&&tcp_sequence(sent)==server_seq+1); /* oldest timed retransmission */
    n=tcp_packet(syn,(uint32_t)(101+sizeof(body)-1),server_seq+3,0x10,NULL,0);net_input(syn,n);
    assert(net_tcp_tx_progress(0,&acknowledged)&&acknowledged==2);
    assert(net_tcp_tx_pending(0,&pending)&&pending==4);
    assert(net_tcp_write(0,(const uint8_t *)"next",4));
    now_ms=62000;net_poll();assert(net_connection_count()==0); /* bounded idle slot lifetime */
}
static uint32_t accept_tcp_sack_connection(uint8_t *frame,uint16_t port) {
    size_t n=tcp_syn_with_mss_sack(frame,port,100,1200);net_input(frame,n);
    assert(net_connection_count()==0&&sent[46]==0x70);
    assert(!memcmp(sent+54,(const uint8_t[]){2,4,4,176,4,2,1,1},8));
    uint32_t server=tcp_sequence(sent);
    /* Cookie option state is authenticated; flipping SACK negotiation must fail. */
    n=tcp_packet_from(frame,port,101,(server^0x80u)+1,TCP_ACK,NULL,0);net_input(frame,n);
    assert(net_connection_count()==0);
    n=tcp_packet_from(frame,port,101,server+1,TCP_ACK,NULL,0);net_input(frame,n);
    assert(net_connection_count()==1);tcp_test_server_next=server+1;return 101;
}
static uint32_t tcp_ack_number(const uint8_t *frame) {
    return (uint32_t)frame[42]<<24|(uint32_t)frame[43]<<16|(uint32_t)frame[44]<<8|frame[45];
}
static void test_tcp_out_of_order_reassembly_and_sack_merge(void) {
    reset();acquire_lease();uint8_t frame[TEST_FRAME_MAX],received[16];
    uint32_t expected=accept_tcp_sack_connection(frame,12345);uint32_t left[4],right[4];
    size_t n=tcp_packet(frame,expected+4,tcp_test_server_next,TCP_ACK|TCP_PSH,(const uint8_t *)"E",1);net_input(frame,n);
    assert(net_tcp_read(0,received,sizeof(received))==0&&tcp_ack_number(sent)==expected);
    assert(get_sack_blocks(sent,left,right,4)==1&&left[0]==expected+4&&right[0]==expected+5);
    n=tcp_packet(frame,expected+2,tcp_test_server_next,TCP_ACK|TCP_PSH,(const uint8_t *)"C",1);net_input(frame,n);
    assert(net_tcp_read(0,received,sizeof(received))==0&&tcp_ack_number(sent)==expected);
    assert(get_sack_blocks(sent,left,right,4)==2);
    assert(left[0]==expected+2&&right[0]==expected+3&&left[1]==expected+4&&right[1]==expected+5);
    n=tcp_packet(frame,expected+3,tcp_test_server_next,TCP_ACK|TCP_PSH,(const uint8_t *)"D",1);net_input(frame,n);
    assert(net_tcp_read(0,received,sizeof(received))==0&&tcp_ack_number(sent)==expected);
    assert(get_sack_blocks(sent,left,right,4)==1&&left[0]==expected+2&&right[0]==expected+5);
    n=tcp_packet(frame,expected,tcp_test_server_next,TCP_ACK|TCP_PSH,(const uint8_t *)"AB",2);net_input(frame,n);
    assert(tcp_ack_number(sent)==expected+5&&get_sack_blocks(sent,left,right,4)==0);
    assert(net_tcp_read(0,received,sizeof(received))==5&&!memcmp(received,"ABCDE",5));
}
static void test_tcp_duplicate_conflicting_overlap_and_first_arrival(void) {
    reset();acquire_lease();uint8_t frame[TEST_FRAME_MAX],received[16];
    uint32_t expected=accept_tcp_sack_connection(frame,12345);uint32_t left[4],right[4];
    size_t n=tcp_packet(frame,expected+3,tcp_test_server_next,TCP_ACK|TCP_PSH,(const uint8_t *)"DE",2);net_input(frame,n);
    assert(get_sack_blocks(sent,left,right,4)==1&&left[0]==expected+3&&right[0]==expected+5);
    n=tcp_packet(frame,expected+3,tcp_test_server_next,TCP_ACK|TCP_PSH,(const uint8_t *)"DE",2);net_input(frame,n);
    assert(get_sack_blocks(sent,left,right,4)==1&&left[0]==expected+3&&right[0]==expected+5);
    n=tcp_packet(frame,expected+4,tcp_test_server_next,TCP_ACK|TCP_PSH,(const uint8_t *)"XY",2);net_input(frame,n);
    assert(tcp_ack_number(sent)==expected&&get_sack_blocks(sent,left,right,4)==1);
    n=tcp_packet(frame,expected+2,tcp_test_server_next,TCP_ACK|TCP_PSH,(const uint8_t *)"CD",2);net_input(frame,n);
    assert(get_sack_blocks(sent,left,right,4)==1&&left[0]==expected+2&&right[0]==expected+5);
    n=tcp_packet(frame,expected,tcp_test_server_next,TCP_ACK|TCP_PSH,(const uint8_t *)"AB",2);net_input(frame,n);
    assert(tcp_ack_number(sent)==expected+5);
    assert(net_tcp_read(0,received,sizeof(received))==5&&!memcmp(received,"ABCDE",5));
}
static void test_tcp_out_of_order_fin_consumed_after_gap_fill(void) {
    reset();acquire_lease();uint8_t frame[TEST_FRAME_MAX],received[8];
    uint32_t expected=accept_tcp_sack_connection(frame,12345);
    size_t n=tcp_packet(frame,expected+2,tcp_test_server_next,TCP_ACK|TCP_FIN,NULL,0);net_input(frame,n);
    assert(tcp_ack_number(sent)==expected&&net_connection_count()==1);
    n=tcp_packet(frame,expected,tcp_test_server_next,TCP_ACK|TCP_PSH,(const uint8_t *)"AB",2);net_input(frame,n);
    assert(tcp_ack_number(sent)==expected+3&&net_connection_count()==1);
    assert(net_tcp_read(0,received,sizeof(received))==2&&!memcmp(received,"AB",2));
    /* Peer half-close remains readable and the local side can still respond. */
    assert(net_tcp_write(0,(const uint8_t *)"ok",2));
}
static void test_tcp_reassembly_window_and_storage_exhaustion(void) {
    reset();acquire_lease();uint8_t frame[TEST_FRAME_MAX],received[NET_TCP_RX_BYTES];
    uint8_t body[NET_TCP_RX_BYTES];for(size_t i=0;i<sizeof(body);i++)body[i]=(uint8_t)(i*29u+7u);
    uint32_t expected=accept_tcp_sack_connection(frame,12345);uint32_t left[4],right[4];
    size_t n=tcp_packet(frame,expected+1,tcp_test_server_next,TCP_ACK|TCP_PSH,body+1,sizeof(body)-1);net_input(frame,n);
    assert(tcp_ack_number(sent)==expected&&net_tcp_read(0,received,sizeof(received))==0);
    assert(get_sack_blocks(sent,left,right,4)==1&&left[0]==expected+1&&right[0]==expected+NET_TCP_RX_BYTES);
    assert(sent[48]==(uint8_t)(NET_TCP_RX_BYTES>>8)&&sent[49]==(uint8_t)NET_TCP_RX_BYTES);
    n=tcp_packet(frame,expected+NET_TCP_RX_BYTES,tcp_test_server_next,TCP_ACK|TCP_PSH,(const uint8_t *)"!",1);net_input(frame,n);
    assert(tcp_ack_number(sent)==expected&&get_sack_blocks(sent,left,right,4)==1);
    n=tcp_packet(frame,expected,tcp_test_server_next,TCP_ACK|TCP_PSH,body,1);net_input(frame,n);
    assert(tcp_ack_number(sent)==expected+NET_TCP_RX_BYTES&&get_sack_blocks(sent,left,right,4)==0);
    assert(sent[48]==0&&sent[49]==0);
    assert(net_tcp_read(0,received,sizeof(received))==sizeof(body)&&!memcmp(received,body,sizeof(body)));
}
static void test_tcp_window_scale_is_cookie_bound_and_applied(void) {
    reset();acquire_lease();uint8_t frame[TEST_FRAME_MAX],ack_options[12];
    size_t n=tcp_syn_with_scale_timestamp(frame,12345,100,1200,7,0x12345670);net_input(frame,n);
    assert(net_connection_count()==0&&tcp_option_byte(sent,3,0)==0);
    assert(tcp_option_u32(sent,8,0)==0x10203047); /* SYNACK timestamp carries authenticated peer shift. */
    uint32_t server=tcp_sequence(sent);
    /* A modified echoed timestamp cannot authenticate a different scale. */
    const uint8_t wrong[]={8,10,0,0,0,99,0,0,0,6,1,1};
    n=tcp_ack_with_options(frame,101,server+1,10,wrong,sizeof(wrong));net_input(frame,n);
    assert(net_connection_count()==0);
    ack_options[0]=8;ack_options[1]=10;ack_options[2]=0;ack_options[3]=0;ack_options[4]=0;ack_options[5]=99;
    ack_options[6]=0x10;ack_options[7]=0x20;ack_options[8]=0x30;ack_options[9]=0x47;ack_options[10]=1;ack_options[11]=1;
    n=tcp_ack_with_options(frame,101,server+1,10,ack_options,sizeof(ack_options));net_input(frame,n);
    assert(net_connection_count()==1&&tcp_option_byte(sent,3,0)==0);
    uint8_t response[1200]={0};clear_tcp_tx_log();
    assert(net_tcp_write(0,response,sizeof(response))&&tcp_tx_count==1);
    assert(tcp_tx_seq[0]==server+1&&tcp_option_u32(sent,8,0)==0);
    assert(tcp_option_u32(sent,8,4)==99); /* outgoing timestamp echoes the accepted peer TSval */
}
static void test_tcp_fast_retransmit_after_three_duplicate_acks(void) {
    reset();acquire_lease();uint8_t frame[TEST_FRAME_MAX],payload[4800]={0};
    size_t n=tcp_syn_with_mss(frame,12345,100,1200);net_input(frame,n);uint32_t server=tcp_sequence(sent),base=server+1;
    n=tcp_packet_window(frame,101,base,65535);net_input(frame,n);
    clear_tcp_tx_log();
    assert(net_tcp_write(0,payload,sizeof(payload)));assert(tcp_tx_count==4);
    clear_tcp_tx_log();
    for(unsigned i=0;i<2;i++) { n=tcp_packet_window(frame,101,base,65535);net_input(frame,n); }
    assert(tcp_tx_count==0);
    n=tcp_packet_window(frame,101,base,65535);net_input(frame,n);
    assert(tcp_tx_count==1&&tcp_tx_seq[0]==base&&sent_len==14+20+20+1200);
    n=tcp_packet_window(frame,101,base+1200,65535);net_input(frame,n);
    assert(tcp_tx_count==2); /* ACK progress leaves fast recovery and admits queued data. */
}
static void test_tcp_single_duplicate_ack_recovers_small_flight(void) {
    reset();acquire_lease();uint8_t frame[TEST_FRAME_MAX],payload[2400]={0};
    size_t n=tcp_syn_with_mss(frame,12345,100,1200);net_input(frame,n);
    uint32_t server=tcp_sequence(sent),base=server+1;
    n=tcp_packet_window(frame,101,base,65535);net_input(frame,n);
    clear_tcp_tx_log();assert(net_tcp_write(0,payload,sizeof(payload))&&tcp_tx_count==2);
    clear_tcp_tx_log();
    n=tcp_packet_window(frame,101,base,65535);net_input(frame,n);
    assert(tcp_tx_count==1&&tcp_tx_seq[0]==base&&sent_len==14+20+20+1200);
}
static void test_tcp_timeout_retransmits_oldest_and_backs_off_flight(void) {
    reset();acquire_lease();uint8_t frame[TEST_FRAME_MAX],payload[4800]={0};
    size_t n=tcp_syn_with_mss(frame,12345,100,1200);net_input(frame,n);
    uint32_t server=tcp_sequence(sent),base=server+1;
    n=tcp_packet_window(frame,101,base,65535);net_input(frame,n);
    clear_tcp_tx_log();assert(net_tcp_write(0,payload,sizeof(payload))&&tcp_tx_count==4);
    clear_tcp_tx_log();now_ms=1001;net_poll();
    assert(tcp_tx_count==1&&tcp_tx_seq[0]==base&&sent_len==14+20+20+1200);
    clear_tcp_tx_log();net_poll();assert(tcp_tx_count==0); /* one timeout causes one retransmission */
}
static void test_tcp_sack_scoreboard_retransmits_proven_hole(void) {
    reset();acquire_lease();uint8_t frame[TEST_FRAME_MAX],payload[4800]={0},options[12];
    uint32_t base=accept_tcp_sack_connection(frame,12345)+0;uint32_t server_next=tcp_test_server_next;
    size_t n=tcp_packet_window(frame,base,server_next,65535);net_input(frame,n);
    clear_tcp_tx_log();
    assert(net_tcp_write(0,payload,sizeof(payload))&&tcp_tx_count==4);clear_tcp_tx_log();
    const uint8_t bad[]={5,10,0,0,0,0,0,0,0,1,1,1};
    n=tcp_ack_with_options(frame,base,server_next,65535,bad,sizeof(bad));net_input(frame,n);
    assert(tcp_tx_count==0); /* SACK ranges beyond the current flight are ignored. */
    options[0]=5;options[1]=10;options[2]=(uint8_t)((server_next+1200)>>24);
    options[3]=(uint8_t)((server_next+1200)>>16);options[4]=(uint8_t)((server_next+1200)>>8);options[5]=(uint8_t)(server_next+1200);
    options[6]=(uint8_t)((server_next+4800)>>24);options[7]=(uint8_t)((server_next+4800)>>16);
    options[8]=(uint8_t)((server_next+4800)>>8);options[9]=(uint8_t)(server_next+4800);options[10]=1;options[11]=1;
    n=tcp_ack_with_options(frame,base,server_next,65535,options,sizeof(options));net_input(frame,n);
    assert(tcp_tx_count==1&&tcp_tx_seq[0]==server_next&&sent_len==14+20+20+1200);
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
    test_tcp_out_of_order_reassembly_and_sack_merge();
    test_tcp_duplicate_conflicting_overlap_and_first_arrival();
    test_tcp_out_of_order_fin_consumed_after_gap_fill();
    test_tcp_reassembly_window_and_storage_exhaustion();
    test_tcp_window_scale_is_cookie_bound_and_applied();
    test_tcp_fast_retransmit_after_three_duplicate_acks();
    test_tcp_single_duplicate_ack_recovers_small_flight();
    test_tcp_timeout_retransmits_oldest_and_backs_off_flight();
    test_tcp_sack_scoreboard_retransmits_proven_hole();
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

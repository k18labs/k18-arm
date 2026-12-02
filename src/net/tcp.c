#include "internal.h"
#include "crypto.h"
#include "platform.h"
#include "net_ipv6.h"

static void close_conn(struct net_conn *c) { memset(c,0,sizeof(*c)); }
static uint32_t connection_generation;
static uint32_t next_connection_generation(void) {
    if (++connection_generation == 0) ++connection_generation;
    return connection_generation;
}
void net_tcp_reset(void) { memset(net_ctx.conn,0,sizeof(net_ctx.conn)); }
static struct net_conn *lookup(bool ipv6,uint32_t ip,const uint8_t ip6[16],uint16_t port) {
    for(unsigned i=0;i<NET_TCP_SLOTS;i++) {
        struct net_conn *c=&net_ctx.conn[i];
        if(c->state!=TCP_CLOSED&&c->is_ipv6==ipv6&&c->peer_port==port&&
           (ipv6?!memcmp(c->peer_ip6,ip6,16):c->peer_ip==ip))return c;
    }
    return NULL;
}
static bool emit_segment_fields(struct net_conn *tracked,uint32_t peer_ip,uint16_t peer_port,
                                uint16_t local_port,
                                const uint8_t peer_mac[6],uint32_t send_next,uint32_t recv_next,
                                uint16_t rx_len,uint8_t flags,const uint8_t *data,size_t len) {
    if(len>NET_TCP_MSS||len>FRAME_MAX-ETH_LEN-IP_LEN-20)return false;
    size_t header_len=(flags&TCP_SYN)?24:20;
    uint8_t segment[24+NET_TCP_MSS]={0};
    net_put16(segment,local_port);net_put16(segment+2,peer_port);
    net_put32(segment+4,send_next);net_put32(segment+8,recv_next);
    segment[12]=(uint8_t)((header_len/4)<<4);segment[13]=flags;
    uint16_t window=(uint16_t)(NET_TCP_RX_BYTES-rx_len);net_put16(segment+14,window);
    if(flags&TCP_SYN) { segment[20]=2;segment[21]=4;net_put16(segment+22,NET_TCP_MSS); }
    if(len)memcpy(segment+header_len,data,len);
    net_put16(segment+16,net_tcp_checksum(net_ctx.address,peer_ip,segment,header_len+len));
    uint8_t frame[FRAME_MAX];uint16_t id;net_poll_identification(&id);
    size_t frame_len=net_build_ipv4(frame,peer_mac,peer_ip,IP_TCP,segment,header_len+len,id);
    if(!frame_len||!net_emit(frame,frame_len))return false;
    if(tracked)tracked->send_next+=(uint32_t)len+((flags&(TCP_SYN|TCP_FIN))?1u:0u);
    return true;
}
static bool emit_segment_fields6(struct net_conn *tracked,const uint8_t peer_ip[16],
                                 uint16_t peer_port,uint16_t local_port,const uint8_t peer_mac[6],
                                 uint32_t send_next,uint32_t recv_next,uint16_t rx_len,
                                 uint8_t flags,const uint8_t *data,size_t len) {
    if(!net_ctx.ipv6_enabled||!peer_ip||len>NET_TCP_MSS||
       len>FRAME_MAX-ETH_LEN-K18_IPV6_HEADER_SIZE-20)return false;
    size_t header_len=(flags&TCP_SYN)?24:20;
    uint8_t segment[24+NET_TCP_MSS]={0};
    net_put16(segment,local_port);net_put16(segment+2,peer_port);
    net_put32(segment+4,send_next);net_put32(segment+8,recv_next);
    segment[12]=(uint8_t)((header_len/4)<<4);segment[13]=flags;
    net_put16(segment+14,(uint16_t)(NET_TCP_RX_BYTES-rx_len));
    if(flags&TCP_SYN){segment[20]=2;segment[21]=4;net_put16(segment+22,NET_TCP_MSS);}
    if(len)memcpy(segment+header_len,data,len);
    net_put16(segment+16,k18_ipv6_checksum(net_ctx.ipv6_address,peer_ip,
                                           K18_IPV6_TCP,segment,header_len+len));
    uint8_t frame[FRAME_MAX]={0};
    memcpy(frame,peer_mac,6);memcpy(frame+6,net_ctx.mac,6);net_put16(frame+12,K18_IPV6_ETHERTYPE);
    uint8_t *ip=frame+ETH_LEN;ip[0]=0x60;
    net_put16(ip+4,(uint16_t)(header_len+len));ip[6]=K18_IPV6_TCP;ip[7]=64;
    memcpy(ip+8,net_ctx.ipv6_address,16);memcpy(ip+24,peer_ip,16);
    memcpy(ip+K18_IPV6_HEADER_SIZE,segment,header_len+len);
    if(!net_emit(frame,ETH_LEN+K18_IPV6_HEADER_SIZE+header_len+len))return false;
    if(tracked)tracked->send_next+=(uint32_t)len+((flags&(TCP_SYN|TCP_FIN))?1u:0u);
    return true;
}
static bool emit_segment(struct net_conn *c,uint8_t flags,const uint8_t *data,size_t len,bool track) {
    if(c->is_ipv6)
        return emit_segment_fields6(track?c:NULL,c->peer_ip6,c->peer_port,c->local_port,c->peer_mac,
                                    c->send_next,c->recv_next,c->rx_len,flags,data,len);
    return emit_segment_fields(track?c:NULL,c->peer_ip,c->peer_port,c->local_port,c->peer_mac,
                              c->send_next,c->recv_next,c->rx_len,flags,data,len);
}
static struct net_tx_segment *tx_at(struct net_conn *c,unsigned offset) {
    return &c->tx[(c->tx_head+offset)%NET_TCP_TX_SLOTS];
}
static bool transmit_tx(struct net_conn *c,struct net_tx_segment *s,bool retry) {
    bool sent=c->is_ipv6?
        emit_segment_fields6(NULL,c->peer_ip6,c->peer_port,c->local_port,c->peer_mac,s->seq,c->recv_next,
                             c->rx_len,TCP_ACK|TCP_PSH,s->data,s->len):
        emit_segment_fields(NULL,c->peer_ip,c->peer_port,c->local_port,c->peer_mac,s->seq,c->recv_next,
                            c->rx_len,TCP_ACK|TCP_PSH,s->data,s->len);
    if(!sent)return false;
    s->sent=1;
    if(retry)s->retries++;
    s->deadline=net_now()+timer_ticks_from_ms(1000u<<(s->retries<5?s->retries:5));
    return true;
}
static void tx_pump(struct net_conn *c) {
    for(unsigned i=0;i<c->tx_count;i++) {
        struct net_tx_segment *s=tx_at(c,i);
        if(s->sent)continue;
        uint32_t end=c->send_next+s->len;
        if((int32_t)(end-(c->send_una+c->peer_window))>0)break;
        s->seq=c->send_next;
        if(!transmit_tx(c,s,false))break;
        c->send_next=end;
    }
    if(c->close_requested&&!c->tx_count&&!c->fin_sent) {
        uint8_t old=c->state;
        if(emit_segment(c,TCP_ACK|TCP_FIN,NULL,0,true)) {
            c->fin_sent=1;c->deadline=net_now()+timer_ticks_from_ms(1000);
            c->state=old==TCP_CLOSE_WAIT?TCP_LAST_ACK:TCP_FIN_WAIT1;
        }
    }
}
static void tx_ack(struct net_conn *c,uint32_t ack) {
    while(c->tx_count) {
        struct net_tx_segment *s=tx_at(c,0);
        if(!s->sent||(int32_t)(ack-(s->seq+s->len))<0) {
            if(s->sent&&(int32_t)(ack-s->seq)>0) {
                uint32_t trim=ack-s->seq;if(trim>s->len)trim=s->len;
                for(uint32_t k=0;k<s->len-trim;k++)s->data[k]=s->data[k+trim];
                s->len=(uint16_t)(s->len-trim);s->seq+=trim;
            }
            break;
        }
        memset(s,0,sizeof(*s));c->tx_head=(uint8_t)((c->tx_head+1)%NET_TCP_TX_SLOTS);c->tx_count--;
    }
    tx_pump(c);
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

static const uint16_t cookie_mss[8]={1,64,256,536,576,896,1024,NET_TCP_MSS};
static uint8_t cookie_mss_index(uint16_t mss) {
    uint8_t index=0;
    for(uint8_t i=1;i<8;i++)if(cookie_mss[i]<=mss)index=i;
    return index;
}
static uint64_t cookie_epoch(void) {
    uint64_t period=timer_ticks_from_ms(60000);
    return period?net_now()/period:0;
}
static bool cookie_value(uint32_t peer_ip,uint16_t peer_port,uint16_t local_port,uint32_t client_isn,
                         uint64_t epoch,uint8_t mss_index,uint32_t *cookie) {
    static const uint8_t domain[4]={'K','1','8','C'};
    uint8_t input[33],digest[32];
    memcpy(input,domain,sizeof(domain));
    net_put32(input+4,net_ctx.address);net_put32(input+8,peer_ip);
    net_put16(input+12,local_port);net_put16(input+14,peer_port);
    net_put32(input+16,client_isn);net_put32(input+20,net_ctx.initial_sequence);
    for(unsigned i=0;i<8;i++)input[24+i]=(uint8_t)(epoch>>(56-8*i));
    input[32]=mss_index;
    bool ok=arm_hmac_sha256(digest,net_ctx.cookie_key,sizeof(net_ctx.cookie_key),input,sizeof(input));
    if(ok) {
        uint32_t authenticator=(uint32_t)digest[0]<<16|(uint32_t)digest[1]<<8|digest[2];
        *cookie=(authenticator<<8)|((uint32_t)(epoch&31u)<<3)|mss_index;
    }
    volatile uint8_t *wipe=input;for(size_t i=0;i<sizeof(input);i++)wipe[i]=0;
    wipe=digest;for(size_t i=0;i<sizeof(digest);i++)wipe[i]=0;
    return ok;
}
static bool cookie_validate(uint32_t peer_ip,uint16_t peer_port,uint16_t local_port,uint32_t client_isn,
                            uint32_t value,uint16_t *peer_mss) {
    uint64_t current=cookie_epoch();uint8_t encoded_epoch=(uint8_t)((value>>3)&31u);
    uint8_t index=(uint8_t)(value&7u);uint32_t expected;
    for(uint64_t age=0;age<=2&&age<=current;age++) {
        uint64_t epoch=current-age;
        if((epoch&31u)!=encoded_epoch)continue;
        if(cookie_value(peer_ip,peer_port,local_port,client_isn,epoch,index,&expected)&&
           (expected>>8)==(value>>8)) {
            *peer_mss=cookie_mss[index];return true;
        }
    }
    return false;
}
static bool cookie_value6(const uint8_t peer_ip[16],uint16_t peer_port,uint16_t local_port,
                          uint32_t client_isn,uint64_t epoch,uint8_t mss_index,
                          uint32_t *cookie) {
    static const uint8_t domain[4]={'K','1','8','6'};
    uint8_t input[57],digest[32];
    memcpy(input,domain,4);memcpy(input+4,net_ctx.ipv6_address,16);
    memcpy(input+20,peer_ip,16);net_put16(input+36,local_port);net_put16(input+38,peer_port);
    net_put32(input+40,client_isn);net_put32(input+44,net_ctx.initial_sequence);
    for(unsigned i=0;i<8;i++)input[48+i]=(uint8_t)(epoch>>(56-8*i));
    input[56]=mss_index;
    bool ok=arm_hmac_sha256(digest,net_ctx.cookie_key,sizeof(net_ctx.cookie_key),input,sizeof(input));
    if(ok){uint32_t authenticator=(uint32_t)digest[0]<<16|(uint32_t)digest[1]<<8|digest[2];
        *cookie=(authenticator<<8)|((uint32_t)(epoch&31u)<<3)|mss_index;}
    volatile uint8_t *wipe=input;for(size_t i=0;i<sizeof(input);i++)wipe[i]=0;
    wipe=digest;for(size_t i=0;i<sizeof(digest);i++)wipe[i]=0;
    return ok;
}
static bool cookie_validate6(const uint8_t peer_ip[16],uint16_t peer_port,uint16_t local_port,
                             uint32_t client_isn,uint32_t value,uint16_t *peer_mss) {
    uint64_t current=cookie_epoch();uint8_t encoded_epoch=(uint8_t)((value>>3)&31u);
    uint8_t index=(uint8_t)(value&7u);uint32_t expected;
    for(uint64_t age=0;age<=2&&age<=current;age++) {
        uint64_t epoch=current-age;
        if((epoch&31u)!=encoded_epoch)continue;
        if(cookie_value6(peer_ip,peer_port,local_port,client_isn,epoch,index,&expected)&&
           (expected>>8)==(value>>8)){*peer_mss=cookie_mss[index];return true;}
    }
    return false;
}
static bool send_syn_cookie(const uint8_t *eth,uint32_t peer_ip,uint16_t peer_port,
                            uint16_t local_port,uint32_t client_isn,uint16_t mss) {
    uint32_t cookie;uint8_t index=cookie_mss_index(mss);
    if(!cookie_value(peer_ip,peer_port,local_port,client_isn,cookie_epoch(),index,&cookie))return false;
    return emit_segment_fields(NULL,peer_ip,peer_port,local_port,eth+6,cookie,client_isn+1,0,
                               TCP_SYN|TCP_ACK,NULL,0);
}
static bool send_syn_cookie6(const uint8_t *eth,const uint8_t peer_ip[16],
                             uint16_t peer_port,uint16_t local_port,uint32_t client_isn,uint16_t mss) {
    uint32_t cookie;uint8_t index=cookie_mss_index(mss);
    if(!cookie_value6(peer_ip,peer_port,local_port,client_isn,cookie_epoch(),index,&cookie))return false;
    return emit_segment_fields6(NULL,peer_ip,peer_port,local_port,eth+6,cookie,client_isn+1,0,
                                TCP_SYN|TCP_ACK,NULL,0);
}
static struct net_conn *accept_cookie_ack(const uint8_t *eth,uint32_t peer_ip,uint16_t peer_port,uint16_t local_port,
                                          uint32_t seq,uint32_t ack,uint16_t window) {
    if(!ack)return NULL;
    uint16_t mss;
    if(!cookie_validate(peer_ip,peer_port,local_port,seq-1,ack-1,&mss))return NULL;
    struct net_conn *c=NULL;
    for(unsigned i=0;i<NET_TCP_SLOTS;i++)if(net_ctx.conn[i].state==TCP_CLOSED){c=&net_ctx.conn[i];break;}
    if(!c)return NULL;
    memset(c,0,sizeof(*c));c->generation=next_connection_generation();c->state=TCP_ESTABLISHED;c->peer_ip=peer_ip;c->peer_port=peer_port;c->local_port=local_port;
    c->peer_window=window;c->peer_mss=mss;memcpy(c->peer_mac,eth+6,6);c->recv_next=seq;
    c->send_next=ack;c->send_una=ack;
    c->idle_deadline=net_now()+timer_ticks_from_ms(60000);
    return c;
}
static struct net_conn *accept_cookie_ack6(const uint8_t *eth,const uint8_t peer_ip[16],
                                           uint16_t peer_port,uint16_t local_port,uint32_t seq,uint32_t ack,
                                           uint16_t window) {
    if(!ack)return NULL;uint16_t mss;
    if(!cookie_validate6(peer_ip,peer_port,local_port,seq-1,ack-1,&mss))return NULL;
    struct net_conn *c=NULL;
    for(unsigned i=0;i<NET_TCP_SLOTS;i++)if(net_ctx.conn[i].state==TCP_CLOSED){c=&net_ctx.conn[i];break;}
    if(!c)return NULL;memset(c,0,sizeof(*c));c->generation=next_connection_generation();c->state=TCP_ESTABLISHED;c->is_ipv6=1;
    memcpy(c->peer_ip6,peer_ip,16);c->peer_port=peer_port;c->local_port=local_port;c->peer_window=window;c->peer_mss=mss;
    memcpy(c->peer_mac,eth+6,6);c->recv_next=seq;c->send_next=ack;c->send_una=ack;
    c->idle_deadline=net_now()+timer_ticks_from_ms(60000);return c;
}
static void tcp_input_common(const uint8_t *eth,bool ipv6,uint32_t peer_ip,
                             const uint8_t peer_ip6[16],const uint8_t *t,size_t seglen) {
    if(!eth||!t||seglen<20)return;size_t thlen=(t[12]>>4)*4u;
    uint16_t peer_mss;
    if(thlen<20||thlen>seglen||(t[12]&0x0e)||!tcp_options_valid(t+20,thlen-20,&peer_mss))return;
    uint32_t seq=net_be32(t+4),ack=net_be32(t+8);
    uint16_t peer_port=net_be16(t),local_port=net_be16(t+2),window=net_be16(t+14);
    uint8_t flags=t[13];size_t payload_len=seglen-thlen;const uint8_t *payload=t+thlen;
    if((local_port!=80&&local_port!=443)||!peer_port)return;
    struct net_conn *c=lookup(ipv6,peer_ip,peer_ip6,peer_port);
    if(!c) {
        if((flags&TCP_SYN)&&!(flags&(TCP_ACK|TCP_RST|TCP_FIN))&&
           (ipv6?net_ctx.ipv6_enabled:net_ctx.address!=0)) {
            if(ipv6)(void)send_syn_cookie6(eth,peer_ip6,peer_port,local_port,seq,peer_mss);
            else (void)send_syn_cookie(eth,peer_ip,peer_port,local_port,seq,peer_mss);
            return;
        }
        if((flags&TCP_ACK)&&!(flags&(TCP_SYN|TCP_RST|TCP_FIN))&&
           (ipv6?net_ctx.ipv6_enabled:net_ctx.address!=0))
            c=ipv6?accept_cookie_ack6(eth,peer_ip6,peer_port,local_port,seq,ack,window):
                   accept_cookie_ack(eth,peer_ip,peer_port,local_port,seq,ack,window);
        if(!c)return;
    }
    if(flags&TCP_RST) {
        if(seq==c->recv_next)close_conn(c);
        return;
    }
    if(flags&TCP_SYN) { send_ack(c);return; }
    if(c->state==TCP_TIME_WAIT&&(flags&TCP_FIN)&&seq+payload_len+1==c->recv_next) {
        c->timewait_deadline=net_now()+timer_ticks_from_ms(120000);send_ack(c);return;
    }
    if(!(flags&TCP_ACK)||seq!=c->recv_next) {
        if(flags&TCP_ACK)send_ack(c);
        return;
    }
    if(flags&TCP_ACK) {
        int32_t delta=(int32_t)(ack-c->send_una);
        int32_t outstanding=(int32_t)(c->send_next-c->send_una);
        if(delta<0||delta>outstanding)return;
        c->peer_window=window;
        if(delta>0) {
            c->tx_acknowledged+=(uint32_t)delta;
            c->send_una=ack;tx_ack(c,ack);
            if(c->fin_sent&&ack==c->send_next) {
                c->fin_acked=1;
                if(c->state==TCP_FIN_WAIT1)c->state=TCP_FIN_WAIT2;
                else if(c->state==TCP_LAST_ACK)close_conn(c);
                else if(c->state==TCP_CLOSING) {
                    c->state=TCP_TIME_WAIT;c->timewait_deadline=net_now()+timer_ticks_from_ms(120000);
                }
            }
        }
        tx_pump(c);
    }
    c->idle_deadline=net_now()+timer_ticks_from_ms(60000);
    if(payload_len) {
        size_t free_bytes=NET_TCP_RX_BYTES-c->rx_len;
        if(seq!=c->recv_next||payload_len>free_bytes){send_ack(c);return;}
        size_t tail=(c->rx_head+c->rx_len)%NET_TCP_RX_BYTES;
        size_t first=NET_TCP_RX_BYTES-tail;if(first>payload_len)first=payload_len;
        memcpy(c->rx+tail,payload,first);if(first<payload_len)memcpy(c->rx,payload+first,payload_len-first);
        c->rx_len+=(uint16_t)payload_len;c->recv_next+=(uint32_t)payload_len;
    }
    if(flags&TCP_FIN) {
        if(seq+payload_len==c->recv_next){
            c->recv_next++;
            if(c->state==TCP_ESTABLISHED)c->state=TCP_CLOSE_WAIT;
            else if(c->state==TCP_FIN_WAIT1)c->state=c->fin_acked?TCP_TIME_WAIT:TCP_CLOSING;
            else if(c->state==TCP_FIN_WAIT2)c->state=TCP_TIME_WAIT;
            if(c->state==TCP_TIME_WAIT)c->timewait_deadline=net_now()+timer_ticks_from_ms(120000);
        }
        send_ack(c);
    } else if(payload_len)send_ack(c);
}
void net_tcp_input(const uint8_t *eth,const uint8_t *ip,size_t ip_len) {
    if(!ip||ip_len<IP_LEN)return;size_t ihl=(ip[0]&15u)*4u;
    size_t total=net_be16(ip+2);if(ihl<IP_LEN||ihl>total||total>ip_len||total-ihl<20)return;
    tcp_input_common(eth,false,net_be32(ip+12),NULL,ip+ihl,total-ihl);
}
void net_tcp_input_ipv6(const uint8_t *eth,const uint8_t *source,
                        const uint8_t *destination,const uint8_t *segment,size_t segment_len) {
    if(!source||!destination||!segment||!net_ctx.ipv6_enabled)return;
    uint8_t diff=0;for(unsigned i=0;i<16;i++)diff|=destination[i]^net_ctx.ipv6_address[i];
    if(diff)return;
    tcp_input_common(eth,true,0,source,segment,segment_len);
}
bool net_tcp_write_impl(unsigned slot,const uint8_t *bytes,size_t len) {
    if(slot>=NET_TCP_SLOTS||(!bytes&&len)||!len||len>(size_t)NET_TCP_TX_SLOTS*NET_TCP_MSS)return false;
    struct net_conn *c=&net_ctx.conn[slot];
    if((c->state!=TCP_ESTABLISHED&&c->state!=TCP_CLOSE_WAIT)||c->close_requested)return false;
    size_t mss=c->peer_mss;if(mss>NET_TCP_MSS)mss=NET_TCP_MSS;
    size_t needed=(len+mss-1)/mss;if(!mss||needed>NET_TCP_TX_SLOTS-c->tx_count)return false;
    size_t offset=0;
    while(offset<len) {
        struct net_tx_segment *s=tx_at(c,c->tx_count++);memset(s,0,sizeof(*s));
        s->len=(uint16_t)((len-offset)>mss?mss:(len-offset));memcpy(s->data,bytes+offset,s->len);offset+=s->len;
    }
    c->idle_deadline=net_now()+timer_ticks_from_ms(60000);
    tx_pump(c);return true;
}
bool net_tcp_close_impl(unsigned slot) {
    if(slot>=NET_TCP_SLOTS)return false;struct net_conn *c=&net_ctx.conn[slot];
    if(c->state!=TCP_ESTABLISHED&&c->state!=TCP_CLOSE_WAIT)return false;
    c->close_requested=1;tx_pump(c);return true;
}
bool net_tcp_abort_impl(unsigned slot) {
    if(slot>=NET_TCP_SLOTS)return false;struct net_conn *c=&net_ctx.conn[slot];
    if(c->state==TCP_CLOSED)return false;
    (void)emit_segment(c,TCP_RST|TCP_ACK,NULL,0,false);
    close_conn(c);return true;
}
bool net_tcp_tx_progress_impl(unsigned slot,uint32_t *acknowledged) {
    if(slot>=NET_TCP_SLOTS||!acknowledged)return false;
    const struct net_conn *c=&net_ctx.conn[slot];
    if(c->state==TCP_CLOSED)return false;
    *acknowledged=c->tx_acknowledged;return true;
}
bool net_tcp_tx_pending_impl(unsigned slot,size_t *bytes) {
    if(slot>=NET_TCP_SLOTS||!bytes)return false;
    const struct net_conn *c=&net_ctx.conn[slot];
    if(c->state==TCP_CLOSED)return false;
    size_t pending=(uint32_t)(c->send_next-c->send_una);
    for(unsigned i=0;i<c->tx_count;i++) {
        const struct net_tx_segment *segment=&c->tx[(c->tx_head+i)%NET_TCP_TX_SLOTS];
        if(!segment->sent)pending+=segment->len;
    }
    *bytes=pending;return true;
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
        if(c->state==TCP_TIME_WAIT){if(now>=c->timewait_deadline)close_conn(c);continue;}
        if(now>=c->idle_deadline){close_conn(c);continue;}
        tx_pump(c);
        bool failed=false;
        for(unsigned j=0;j<c->tx_count;j++) {
            struct net_tx_segment *s=tx_at(c,j);if(!s->sent||now<s->deadline)continue;
            if(s->retries>=RETRY_MAX){failed=true;break;}(void)transmit_tx(c,s,true);
        }
        if(failed){close_conn(c);continue;}
        if(c->fin_sent&&!c->fin_acked&&now>=c->deadline) {
            if(c->fin_retries>=RETRY_MAX){close_conn(c);continue;}
            c->fin_retries++;
            if(c->is_ipv6)
                (void)emit_segment_fields6(NULL,c->peer_ip6,c->peer_port,c->local_port,c->peer_mac,
                    c->send_next-1,c->recv_next,c->rx_len,TCP_ACK|TCP_FIN,NULL,0);
            else
                (void)emit_segment_fields(NULL,c->peer_ip,c->peer_port,c->local_port,c->peer_mac,
                    c->send_next-1,c->recv_next,c->rx_len,TCP_ACK|TCP_FIN,NULL,0);
            c->deadline=now+timer_ticks_from_ms(1000u<<(c->fin_retries<5?c->fin_retries:5));
        }
    }
}

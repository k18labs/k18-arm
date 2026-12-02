#include "internal.h"
#include "crypto.h"
#include "platform.h"
#include "net_ipv6.h"

struct tcp_options {
    uint16_t mss;
    uint8_t sack_permitted,window_scale,has_window_scale,has_timestamp,sack_count;
    uint32_t tsval,tsecr;
    const uint8_t *sack_blocks;
};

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

static bool rx_present(const struct net_conn *c,size_t index) {
    return (c->rx_present[index>>3]&(uint8_t)(1u<<(index&7u)))!=0;
}
static void rx_mark_present(struct net_conn *c,size_t index) {
    c->rx_present[index>>3]|=(uint8_t)(1u<<(index&7u));
}
static void rx_clear_present(struct net_conn *c,size_t index) {
    c->rx_present[index>>3]&=(uint8_t)~(1u<<(index&7u));
}
static size_t rx_index(const struct net_conn *c,size_t offset) {
    return (c->rx_head+offset)%NET_TCP_RX_BYTES;
}
static size_t sack_options(const struct net_conn *c,uint8_t out[40]) {
    if(!c||!c->sack_permitted)return 0;
    uint32_t left[4],right[4],recent_left=0,recent_right=0;
    size_t count=0,offset=c->rx_len;bool recent_found=false;
    while(offset<NET_TCP_RX_BYTES) {
        while(offset<NET_TCP_RX_BYTES&&!rx_present(c,rx_index(c,offset)))++offset;
        if(offset==NET_TCP_RX_BYTES)break;
        size_t start=offset;
        while(offset<NET_TCP_RX_BYTES&&rx_present(c,rx_index(c,offset)))++offset;
        uint32_t block_left=c->rx_read_seq+(uint32_t)start;
        uint32_t block_right=c->rx_read_seq+(uint32_t)offset;
        if(c->sack_recent_valid&&
           (uint32_t)(c->sack_recent_seq-block_left)<block_right-block_left) {
            recent_left=block_left;recent_right=block_right;recent_found=true;
            if(count>3)count=3;
        } else if(count<(recent_found?2u:3u)) {
            left[count]=block_left;right[count]=block_right;++count;
        }
    }
    if(!count&&!recent_found)return 0;
    out[0]=5;out[1]=(uint8_t)(2+8*(count+(recent_found?1u:0u)));
    size_t at=2;
    if(recent_found) {
        net_put32(out+at,recent_left);net_put32(out+at+4,recent_right);at+=8;
    }
    for(size_t i=0;i<count;++i) {
        net_put32(out+at,left[i]);net_put32(out+at+4,right[i]);at+=8;
    }
    while(at&3u)out[at++]=1;
    return at;
}

static bool emit_segment_fields(struct net_conn *tracked,const struct net_conn *option_conn,
                                bool syn_sack,bool syn_scale,bool syn_timestamp,
                                uint32_t syn_tsval,uint32_t syn_tsecr,
                                uint32_t peer_ip,uint16_t peer_port,
                                uint16_t local_port,
                                const uint8_t peer_mac[6],uint32_t send_next,uint32_t recv_next,
                                uint16_t rx_len,uint8_t flags,const uint8_t *data,size_t len) {
    uint8_t options[40];size_t options_len=0;
    size_t header_len=20;
    if(flags&TCP_SYN) {
        options_len=4;
        if(syn_sack)options_len+=2;
        if(syn_scale)options_len+=3;
        if(syn_timestamp)options_len+=10;
        while(options_len&3u)++options_len;
        header_len+=options_len;
    }
    else if(!(flags&(TCP_SYN|TCP_RST))&&(flags&TCP_ACK)) {
        if(option_conn&&option_conn->timestamps) {
            options[options_len++]=8;options[options_len++]=10;
            net_put32(options+options_len,(uint32_t)net_now());options_len+=4;
            net_put32(options+options_len,option_conn->peer_ts_recent);options_len+=4;
            options[options_len++]=1;options[options_len++]=1;
        }
        size_t sack_len=sack_options(option_conn,options+options_len);
        options_len+=sack_len;header_len+=options_len;
    }
    if(len>NET_TCP_MSS||header_len>FRAME_MAX-ETH_LEN-IP_LEN||
       len>FRAME_MAX-ETH_LEN-IP_LEN-header_len)return false;
    uint8_t segment[60+NET_TCP_MSS]={0};
    net_put16(segment,local_port);net_put16(segment+2,peer_port);
    net_put32(segment+4,send_next);net_put32(segment+8,recv_next);
    segment[12]=(uint8_t)((header_len/4)<<4);segment[13]=flags;
    uint16_t window=(uint16_t)(NET_TCP_RX_BYTES-rx_len);net_put16(segment+14,window);
    if(flags&TCP_SYN) {
        size_t at=20;segment[at++]=2;segment[at++]=4;net_put16(segment+at,NET_TCP_MSS);at+=2;
        if(syn_sack){segment[at++]=4;segment[at++]=2;}
        if(syn_scale){segment[at++]=3;segment[at++]=3;segment[at++]=0;}
        if(syn_timestamp) {
            segment[at++]=8;segment[at++]=10;net_put32(segment+at,syn_tsval);at+=4;
            net_put32(segment+at,syn_tsecr);at+=4;
        }
        while(at<header_len)segment[at++]=1;
    } else if(options_len)memcpy(segment+20,options,options_len);
    if(len)memcpy(segment+header_len,data,len);
    net_put16(segment+16,net_tcp_checksum(net_ctx.address,peer_ip,segment,header_len+len));
    uint8_t frame[FRAME_MAX];uint16_t id;net_poll_identification(&id);
    size_t frame_len=net_build_ipv4(frame,peer_mac,peer_ip,IP_TCP,segment,header_len+len,id);
    if(!frame_len||!net_emit(frame,frame_len))return false;
    if(tracked)tracked->send_next+=(uint32_t)len+((flags&(TCP_SYN|TCP_FIN))?1u:0u);
    return true;
}
static bool emit_segment_fields6(struct net_conn *tracked,const struct net_conn *option_conn,
                                 bool syn_sack,bool syn_scale,bool syn_timestamp,
                                 uint32_t syn_tsval,uint32_t syn_tsecr,const uint8_t peer_ip[16],
                                 uint16_t peer_port,uint16_t local_port,const uint8_t peer_mac[6],
                                 uint32_t send_next,uint32_t recv_next,uint16_t rx_len,
                                 uint8_t flags,const uint8_t *data,size_t len) {
    if(!net_ctx.ipv6_enabled||!peer_ip)return false;
    uint8_t options[40];size_t options_len=0;
    size_t header_len=20;
    if(flags&TCP_SYN) {
        options_len=4;
        if(syn_sack)options_len+=2;
        if(syn_scale)options_len+=3;
        if(syn_timestamp)options_len+=10;
        while(options_len&3u)++options_len;
        header_len+=options_len;
    }
    else if(!(flags&(TCP_SYN|TCP_RST))&&(flags&TCP_ACK)) {
        if(option_conn&&option_conn->timestamps) {
            options[options_len++]=8;options[options_len++]=10;
            net_put32(options+options_len,(uint32_t)net_now());options_len+=4;
            net_put32(options+options_len,option_conn->peer_ts_recent);options_len+=4;
            options[options_len++]=1;options[options_len++]=1;
        }
        size_t sack_len=sack_options(option_conn,options+options_len);
        options_len+=sack_len;header_len+=options_len;
    }
    if(len>NET_TCP_MSS||header_len>FRAME_MAX-ETH_LEN-K18_IPV6_HEADER_SIZE||
       len>FRAME_MAX-ETH_LEN-K18_IPV6_HEADER_SIZE-header_len)return false;
    uint8_t segment[60+NET_TCP_MSS]={0};
    net_put16(segment,local_port);net_put16(segment+2,peer_port);
    net_put32(segment+4,send_next);net_put32(segment+8,recv_next);
    segment[12]=(uint8_t)((header_len/4)<<4);segment[13]=flags;
    net_put16(segment+14,(uint16_t)(NET_TCP_RX_BYTES-rx_len));
    if(flags&TCP_SYN){
        size_t at=20;segment[at++]=2;segment[at++]=4;net_put16(segment+at,NET_TCP_MSS);at+=2;
        if(syn_sack){segment[at++]=4;segment[at++]=2;}
        if(syn_scale){segment[at++]=3;segment[at++]=3;segment[at++]=0;}
        if(syn_timestamp) {
            segment[at++]=8;segment[at++]=10;net_put32(segment+at,syn_tsval);at+=4;
            net_put32(segment+at,syn_tsecr);at+=4;
        }
        while(at<header_len)segment[at++]=1;
    } else if(options_len)memcpy(segment+20,options,options_len);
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
        return emit_segment_fields6(track?c:NULL,c,false,false,false,0,0,c->peer_ip6,c->peer_port,c->local_port,c->peer_mac,
                                    c->send_next,c->recv_next,c->rx_len,flags,data,len);
    return emit_segment_fields(track?c:NULL,c,false,false,false,0,0,c->peer_ip,c->peer_port,c->local_port,c->peer_mac,
                              c->send_next,c->recv_next,c->rx_len,flags,data,len);
}
static struct net_tx_segment *tx_at(struct net_conn *c,unsigned offset) {
    return &c->tx[(c->tx_head+offset)%NET_TCP_TX_SLOTS];
}
static bool transmit_tx(struct net_conn *c,struct net_tx_segment *s,bool retry) {
    bool sent=c->is_ipv6?
        emit_segment_fields6(NULL,c,false,false,false,0,0,c->peer_ip6,c->peer_port,c->local_port,c->peer_mac,s->seq,c->recv_next,
                             c->rx_len,TCP_ACK|TCP_PSH,s->data,s->len):
        emit_segment_fields(NULL,c,false,false,false,0,0,c->peer_ip,c->peer_port,c->local_port,c->peer_mac,s->seq,c->recv_next,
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
        uint32_t flight=(uint32_t)(c->send_next-c->send_una);
        uint32_t limit=c->peer_window;
        if(c->congestion_window&&c->congestion_window<limit)limit=c->congestion_window;
        if((int32_t)(end-(c->send_una+limit))>0||flight>=limit)break;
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
static bool tx_retransmit_hole(struct net_conn *c) {
    for(unsigned i=0;i<c->tx_count;i++) {
        struct net_tx_segment *s=tx_at(c,i);
        if(s->sent&&!s->sacked) {
            bool ok=transmit_tx(c,s,false);
            if(ok)s->fast_retransmitted=1;
            return ok;
        }
    }
    return false;
}
static bool tx_apply_sack(struct net_conn *c,const struct tcp_options *options) {
    if(!c->sack_permitted||!options->sack_count)return false;
    bool changed=false;
    uint32_t left_edge=c->send_una,right_edge=c->send_next;
    for(unsigned b=0;b<options->sack_count;b++) {
        uint32_t left=net_be32(options->sack_blocks+b*8u);
        uint32_t right=net_be32(options->sack_blocks+b*8u+4u);
        if((int32_t)(left-right_edge)>=0||(int32_t)(right-left_edge)<=0||
           (int32_t)(right-left)<=0)continue;
        if((int32_t)(left-left_edge)<0)left=left_edge;
        if((int32_t)(right-right_edge)>0)right=right_edge;
        if((int32_t)(right-left)<=0)continue;
        for(unsigned i=0;i<c->tx_count;i++) {
            struct net_tx_segment *s=tx_at(c,i);
            uint32_t end=s->seq+s->len;
            if(s->sent&&(int32_t)(left-s->seq)<=0&&(int32_t)(right-end)>=0&&!s->sacked) {
                s->sacked=1;changed=true;
            }
        }
    }
    return changed;
}
static void tx_fast_recovery(struct net_conn *c) {
    uint32_t flight=(uint32_t)(c->send_next-c->send_una);
    uint32_t floor=(uint32_t)c->peer_mss*2u;
    c->slow_start_threshold=flight/2u>floor?flight/2u:floor;
    c->congestion_window=c->slow_start_threshold+(uint32_t)c->peer_mss*3u;
    c->recovery_seq=c->send_next;c->in_fast_recovery=1;
    (void)tx_retransmit_hole(c);
}
static void cwnd_add(struct net_conn *c,uint32_t amount) {
    if(c->congestion_window>UINT32_MAX-amount)c->congestion_window=UINT32_MAX;
    else c->congestion_window+=amount;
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
static bool tcp_options_valid(const uint8_t *p,size_t len,struct tcp_options *options) {
    bool saw_mss=false,saw_sack=false,saw_scale=false,saw_timestamp=false;
    memset(options,0,sizeof(*options));options->mss=536;
    size_t i=0;
    while(i<len) {
        uint8_t kind=p[i++];if(kind==0)return true;if(kind==1)continue;
        if(i>=len)return false;uint8_t n=p[i++];if(n<2||n-2>len-i)return false;
        if((kind==2&&n!=4)||(kind==3&&n!=3)||(kind==4&&n!=2)||(kind==8&&n!=10)||
           (kind==5&&(n<10||((n-2)&7u))))return false;
        if(kind==2){if(saw_mss)return false;saw_mss=true;options->mss=net_be16(p+i);if(!options->mss)return false;if(options->mss>NET_TCP_MSS)options->mss=NET_TCP_MSS;}
        if(kind==3){if(saw_scale||p[i]>14)return false;saw_scale=true;options->has_window_scale=1;options->window_scale=p[i];}
        if(kind==4){if(saw_sack)return false;saw_sack=true;options->sack_permitted=1;}
        if(kind==5){options->sack_blocks=p+i;options->sack_count=(uint8_t)((n-2)/8);}
        if(kind==8){if(saw_timestamp)return false;saw_timestamp=true;options->has_timestamp=1;
            options->tsval=net_be32(p+i);options->tsecr=net_be32(p+i+4);}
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
static uint32_t cookie_timestamp(uint8_t scale) {
    return (net_ctx.initial_sequence&~15u)|(uint32_t)(scale&15u);
}
static bool cookie_value(uint32_t peer_ip,uint16_t peer_port,uint16_t local_port,uint32_t client_isn,
                         uint64_t epoch,uint8_t mss_index,bool sack_permitted,uint8_t scale_code,
                         uint32_t *cookie) {
    static const uint8_t domain[4]={'K','1','8','C'};
    uint8_t input[35],digest[32];
    memcpy(input,domain,sizeof(domain));
    net_put32(input+4,net_ctx.address);net_put32(input+8,peer_ip);
    net_put16(input+12,local_port);net_put16(input+14,peer_port);
    net_put32(input+16,client_isn);net_put32(input+20,net_ctx.initial_sequence);
    for(unsigned i=0;i<8;i++)input[24+i]=(uint8_t)(epoch>>(56-8*i));
    input[32]=mss_index;
    input[33]=(uint8_t)sack_permitted;
    input[34]=scale_code;
    bool ok=arm_hmac_sha256(digest,net_ctx.cookie_key,sizeof(net_ctx.cookie_key),input,sizeof(input));
    if(ok) {
        uint32_t authenticator=(uint32_t)digest[0]<<16|(uint32_t)digest[1]<<8|digest[2];
        *cookie=(authenticator<<8)|(sack_permitted?0x80u:0u)|
                ((uint32_t)(epoch&15u)<<3)|mss_index;
    }
    volatile uint8_t *wipe=input;for(size_t i=0;i<sizeof(input);i++)wipe[i]=0;
    wipe=digest;for(size_t i=0;i<sizeof(digest);i++)wipe[i]=0;
    return ok;
}
static bool cookie_validate(uint32_t peer_ip,uint16_t peer_port,uint16_t local_port,uint32_t client_isn,
                            uint32_t value,uint16_t *peer_mss,bool *sack_permitted,uint8_t scale_code) {
    uint64_t current=cookie_epoch();uint8_t encoded_epoch=(uint8_t)((value>>3)&15u);
    uint8_t index=(uint8_t)(value&7u);bool sack=(value&0x80u)!=0;uint32_t expected;
    for(uint64_t age=0;age<=2&&age<=current;age++) {
        uint64_t epoch=current-age;
        if((epoch&15u)!=encoded_epoch)continue;
        if(cookie_value(peer_ip,peer_port,local_port,client_isn,epoch,index,sack,scale_code,&expected)&&
           (expected>>8)==(value>>8)) {
            *peer_mss=cookie_mss[index];*sack_permitted=sack;return true;
        }
    }
    return false;
}
static bool cookie_value6(const uint8_t peer_ip[16],uint16_t peer_port,uint16_t local_port,
                          uint32_t client_isn,uint64_t epoch,uint8_t mss_index,bool sack_permitted,
                          uint8_t scale_code,uint32_t *cookie) {
    static const uint8_t domain[4]={'K','1','8','6'};
    uint8_t input[59],digest[32];
    memcpy(input,domain,4);memcpy(input+4,net_ctx.ipv6_address,16);
    memcpy(input+20,peer_ip,16);net_put16(input+36,local_port);net_put16(input+38,peer_port);
    net_put32(input+40,client_isn);net_put32(input+44,net_ctx.initial_sequence);
    for(unsigned i=0;i<8;i++)input[48+i]=(uint8_t)(epoch>>(56-8*i));
    input[56]=mss_index;
    input[57]=(uint8_t)sack_permitted;
    input[58]=scale_code;
    bool ok=arm_hmac_sha256(digest,net_ctx.cookie_key,sizeof(net_ctx.cookie_key),input,sizeof(input));
    if(ok){uint32_t authenticator=(uint32_t)digest[0]<<16|(uint32_t)digest[1]<<8|digest[2];
        *cookie=(authenticator<<8)|(sack_permitted?0x80u:0u)|
                ((uint32_t)(epoch&15u)<<3)|mss_index;}
    volatile uint8_t *wipe=input;for(size_t i=0;i<sizeof(input);i++)wipe[i]=0;
    wipe=digest;for(size_t i=0;i<sizeof(digest);i++)wipe[i]=0;
    return ok;
}
static bool cookie_validate6(const uint8_t peer_ip[16],uint16_t peer_port,uint16_t local_port,
                             uint32_t client_isn,uint32_t value,uint16_t *peer_mss,
                             bool *sack_permitted,uint8_t scale_code) {
    uint64_t current=cookie_epoch();uint8_t encoded_epoch=(uint8_t)((value>>3)&15u);
    uint8_t index=(uint8_t)(value&7u);bool sack=(value&0x80u)!=0;uint32_t expected;
    for(uint64_t age=0;age<=2&&age<=current;age++) {
        uint64_t epoch=current-age;
        if((epoch&15u)!=encoded_epoch)continue;
        if(cookie_value6(peer_ip,peer_port,local_port,client_isn,epoch,index,sack,scale_code,&expected)&&
           (expected>>8)==(value>>8)){*peer_mss=cookie_mss[index];*sack_permitted=sack;return true;}
    }
    return false;
}
static bool send_syn_cookie(const uint8_t *eth,uint32_t peer_ip,uint16_t peer_port,
                            uint16_t local_port,uint32_t client_isn,const struct tcp_options *options) {
    uint32_t cookie;uint8_t index=cookie_mss_index(options->mss);
    bool scale_enabled=options->has_window_scale&&options->has_timestamp;
    uint8_t scale_code=scale_enabled?options->window_scale:15;
    if(!cookie_value(peer_ip,peer_port,local_port,client_isn,cookie_epoch(),index,options->sack_permitted,scale_code,&cookie))return false;
    uint32_t tsval=cookie_timestamp(scale_code);
    return emit_segment_fields(NULL,NULL,options->sack_permitted,scale_enabled,scale_enabled,
                               tsval,options->tsval,peer_ip,peer_port,local_port,eth+6,cookie,client_isn+1,0,
                               TCP_SYN|TCP_ACK,NULL,0);
}
static bool send_syn_cookie6(const uint8_t *eth,const uint8_t peer_ip[16],
                             uint16_t peer_port,uint16_t local_port,uint32_t client_isn,
                             const struct tcp_options *options) {
    uint32_t cookie;uint8_t index=cookie_mss_index(options->mss);
    bool scale_enabled=options->has_window_scale&&options->has_timestamp;
    uint8_t scale_code=scale_enabled?options->window_scale:15;
    if(!cookie_value6(peer_ip,peer_port,local_port,client_isn,cookie_epoch(),index,
                      options->sack_permitted,scale_code,&cookie))return false;
    uint32_t tsval=cookie_timestamp(scale_code);
    return emit_segment_fields6(NULL,NULL,options->sack_permitted,scale_enabled,scale_enabled,
                                tsval,options->tsval,peer_ip,peer_port,local_port,eth+6,cookie,client_isn+1,0,
                                TCP_SYN|TCP_ACK,NULL,0);
}
static struct net_conn *accept_cookie_ack(const uint8_t *eth,uint32_t peer_ip,uint16_t peer_port,uint16_t local_port,
                                          uint32_t seq,uint32_t ack,uint16_t window,uint8_t scale_code,
                                          const struct tcp_options *options) {
    if(!ack)return NULL;
    uint16_t mss;bool sack_permitted;
    if(!cookie_validate(peer_ip,peer_port,local_port,seq-1,ack-1,&mss,&sack_permitted,scale_code))return NULL;
    struct net_conn *c=NULL;
    for(unsigned i=0;i<NET_TCP_SLOTS;i++)if(net_ctx.conn[i].state==TCP_CLOSED){c=&net_ctx.conn[i];break;}
    if(!c)return NULL;
    memset(c,0,sizeof(*c));c->generation=next_connection_generation();c->state=TCP_ESTABLISHED;c->peer_ip=peer_ip;c->peer_port=peer_port;c->local_port=local_port;
    c->peer_scale=scale_code<15?scale_code:0;c->timestamps=(uint8_t)(scale_code<15);
    c->peer_ts_recent=options->tsval;
    c->peer_window=(uint32_t)window<<c->peer_scale;c->peer_mss=mss;c->sack_permitted=(uint8_t)sack_permitted;
    c->congestion_window=(uint32_t)mss*10u;c->slow_start_threshold=UINT32_MAX;
    memcpy(c->peer_mac,eth+6,6);c->recv_next=seq;c->rx_read_seq=seq;
    c->send_next=ack;c->send_una=ack;
    c->idle_deadline=net_now()+timer_ticks_from_ms(60000);
    return c;
}
static struct net_conn *accept_cookie_ack6(const uint8_t *eth,const uint8_t peer_ip[16],
                                           uint16_t peer_port,uint16_t local_port,uint32_t seq,uint32_t ack,
                                           uint16_t window,uint8_t scale_code,
                                           const struct tcp_options *options) {
    if(!ack)return NULL;uint16_t mss;bool sack_permitted;
    if(!cookie_validate6(peer_ip,peer_port,local_port,seq-1,ack-1,&mss,&sack_permitted,scale_code))return NULL;
    struct net_conn *c=NULL;
    for(unsigned i=0;i<NET_TCP_SLOTS;i++)if(net_ctx.conn[i].state==TCP_CLOSED){c=&net_ctx.conn[i];break;}
    if(!c)return NULL;memset(c,0,sizeof(*c));c->generation=next_connection_generation();c->state=TCP_ESTABLISHED;c->is_ipv6=1;
    memcpy(c->peer_ip6,peer_ip,16);c->peer_port=peer_port;c->local_port=local_port;
    c->peer_scale=scale_code<15?scale_code:0;c->timestamps=(uint8_t)(scale_code<15);
    c->peer_ts_recent=options->tsval;
    c->peer_window=(uint32_t)window<<c->peer_scale;c->peer_mss=mss;c->sack_permitted=(uint8_t)sack_permitted;
    c->congestion_window=(uint32_t)mss*10u;c->slow_start_threshold=UINT32_MAX;
    memcpy(c->peer_mac,eth+6,6);c->recv_next=seq;c->rx_read_seq=seq;c->send_next=ack;c->send_una=ack;
    c->idle_deadline=net_now()+timer_ticks_from_ms(60000);return c;
}

static bool rx_segment_acceptable(const struct net_conn *c,uint32_t seq,size_t payload_len,
                                 uint8_t flags) {
    if(c->rx_fin_received) {
        if(!payload_len&&(flags&TCP_FIN)&&seq+1u==c->recv_next)return true;
        return !payload_len&&!(flags&TCP_FIN)&&seq==c->recv_next;
    }
    if(!payload_len&&!(flags&TCP_FIN))return seq==c->recv_next;
    uint32_t window=NET_TCP_RX_BYTES-c->rx_len;
    if(!window)return false;
    int64_t start=(int32_t)(seq-c->recv_next);
    int64_t end=start+(int64_t)payload_len+((flags&TCP_FIN)?1:0);
    return end>0&&start<(int64_t)window;
}

static bool rx_store_payload(struct net_conn *c,uint32_t seq,const uint8_t *data,size_t len) {
    int32_t relative=(int32_t)(seq-c->recv_next);
    if(relative<0) {
        size_t old=(size_t)(-(int64_t)relative);
        if(old>=len)return true;
        seq+=(uint32_t)old;data+=old;len-=old;
    }
    uint32_t offset=seq-c->rx_read_seq;
    if(offset>=NET_TCP_RX_BYTES)return true;
    if(len>NET_TCP_RX_BYTES-offset)len=NET_TCP_RX_BYTES-offset;
    for(size_t i=0;i<len;++i) {
        size_t index=rx_index(c,(size_t)offset+i);
        if(rx_present(c,index)&&c->rx[index]!=data[i])return false;
    }
    for(size_t i=0;i<len;++i) {
        size_t index=rx_index(c,(size_t)offset+i);
        if(!rx_present(c,index)) {
            c->rx[index]=data[i];rx_mark_present(c,index);++c->rx_used;
        }
    }
    if((int32_t)(seq-c->recv_next)>0) {
        c->sack_recent_seq=seq;c->sack_recent_valid=1;
    }
    while(c->rx_len<NET_TCP_RX_BYTES&&rx_present(c,rx_index(c,c->rx_len))) {
        ++c->rx_len;++c->recv_next;
    }
    return true;
}

static void consume_fin(struct net_conn *c) {
    if(!c->rx_fin_pending||c->rx_fin_seq!=c->recv_next)return;
    c->rx_fin_pending=0;c->rx_fin_received=1;++c->recv_next;
    if(c->state==TCP_ESTABLISHED)c->state=TCP_CLOSE_WAIT;
    else if(c->state==TCP_FIN_WAIT1)c->state=c->fin_acked?TCP_TIME_WAIT:TCP_CLOSING;
    else if(c->state==TCP_FIN_WAIT2)c->state=TCP_TIME_WAIT;
    if(c->state==TCP_TIME_WAIT)c->timewait_deadline=net_now()+timer_ticks_from_ms(120000);
}

static void remember_fin(struct net_conn *c,uint32_t fin_seq) {
    int32_t offset=(int32_t)(fin_seq-c->recv_next);
    uint32_t window=NET_TCP_RX_BYTES-c->rx_len;
    if(offset>=0&&(uint32_t)offset<window) {
        if(!c->rx_fin_pending||c->rx_fin_seq==fin_seq) {
            c->rx_fin_pending=1;c->rx_fin_seq=fin_seq;
        }
    }
    consume_fin(c);
}

static void tcp_input_common(const uint8_t *eth,bool ipv6,uint32_t peer_ip,
                             const uint8_t peer_ip6[16],const uint8_t *t,size_t seglen) {
    if(!eth||!t||seglen<20)return;size_t thlen=(t[12]>>4)*4u;
    struct tcp_options options;
    if(thlen<20||thlen>seglen||(t[12]&0x0e)||
       !tcp_options_valid(t+20,thlen-20,&options))return;
    uint32_t seq=net_be32(t+4),ack=net_be32(t+8);
    uint16_t peer_port=net_be16(t),local_port=net_be16(t+2),window=net_be16(t+14);
    uint8_t flags=t[13];size_t payload_len=seglen-thlen;const uint8_t *payload=t+thlen;
    if((local_port!=80&&local_port!=443)||!peer_port)return;
    struct net_conn *c=lookup(ipv6,peer_ip,peer_ip6,peer_port);
    if(!c) {
        if((flags&TCP_SYN)&&!(flags&(TCP_ACK|TCP_RST|TCP_FIN))&&
           (ipv6?net_ctx.ipv6_enabled:net_ctx.address!=0)) {
            if(ipv6)(void)send_syn_cookie6(eth,peer_ip6,peer_port,local_port,seq,&options);
            else (void)send_syn_cookie(eth,peer_ip,peer_port,local_port,seq,&options);
            return;
        }
        if((flags&TCP_ACK)&&!(flags&(TCP_SYN|TCP_RST|TCP_FIN))&&
           (ipv6?net_ctx.ipv6_enabled:net_ctx.address!=0)) {
            uint8_t scale_code=15;
            uint32_t timestamp_base=net_ctx.initial_sequence&~15u;
            if(options.has_timestamp&&(options.tsecr&~15u)==timestamp_base&&
               (options.tsecr&15u)<15u)scale_code=(uint8_t)(options.tsecr&15u);
            c=ipv6?accept_cookie_ack6(eth,peer_ip6,peer_port,local_port,seq,ack,window,scale_code,&options):
                   accept_cookie_ack(eth,peer_ip,peer_port,local_port,seq,ack,window,scale_code,&options);
        }
        if(!c)return;
    }
    if(flags&TCP_RST) {
        if(seq==c->recv_next)close_conn(c);
        return;
    }
    if(flags&TCP_SYN) { send_ack(c);return; }
    if(c->timestamps) {
        if(!options.has_timestamp||(int32_t)(options.tsval-c->peer_ts_recent)<0)return;
        c->peer_ts_recent=options.tsval;
    }
    if(c->state==TCP_TIME_WAIT&&(flags&TCP_FIN)&&seq+payload_len+1==c->recv_next) {
        c->timewait_deadline=net_now()+timer_ticks_from_ms(120000);send_ack(c);return;
    }
    if(!(flags&TCP_ACK))return;
    if(!rx_segment_acceptable(c,seq,payload_len,flags)) {
        send_ack(c);
        return;
    }
    if(flags&TCP_ACK) {
        int32_t delta=(int32_t)(ack-c->send_una);
        int32_t outstanding=(int32_t)(c->send_next-c->send_una);
        if(delta<0||delta>outstanding)return;
        uint32_t old_window=c->peer_window;
        c->peer_window=(uint32_t)window<<c->peer_scale;
        if(delta>0) {
            c->dup_acks=0;
            c->tx_acknowledged+=(uint32_t)delta;
            c->send_una=ack;tx_ack(c,ack);
            if(c->in_fast_recovery) {
                if((int32_t)(ack-c->recovery_seq)>=0) {
                    c->in_fast_recovery=0;c->congestion_window=c->slow_start_threshold;
                } else {
                    c->congestion_window=c->slow_start_threshold+(uint32_t)c->peer_mss;
                    (void)tx_retransmit_hole(c);
                }
            } else if(c->congestion_window<c->slow_start_threshold) {
                cwnd_add(c,(uint32_t)delta);
            } else if(c->congestion_window) {
                c->ca_credit+=(uint32_t)delta;
                if(c->ca_credit>=c->congestion_window) {
                    c->ca_credit-=c->congestion_window;cwnd_add(c,c->peer_mss);
                }
            }
            if(c->fin_sent&&ack==c->send_next) {
                c->fin_acked=1;
                if(c->state==TCP_FIN_WAIT1)c->state=TCP_FIN_WAIT2;
                else if(c->state==TCP_LAST_ACK)close_conn(c);
                else if(c->state==TCP_CLOSING) {
                    c->state=TCP_TIME_WAIT;c->timewait_deadline=net_now()+timer_ticks_from_ms(120000);
                }
            }
        } else if(!payload_len&&!(flags&TCP_FIN)&&c->tx_count&&c->peer_window==old_window) {
            if(c->dup_acks<255)++c->dup_acks;
            uint32_t flight=(uint32_t)(c->send_next-c->send_una);
            if(!c->in_fast_recovery&&
               (c->dup_acks==3||
                (c->dup_acks==1&&flight<=2u*(uint32_t)c->peer_mss)))
                tx_fast_recovery(c);
            else if(c->in_fast_recovery&&c->dup_acks>3)cwnd_add(c,c->peer_mss);
        }
        bool new_sack=tx_apply_sack(c,&options);
        if(new_sack&&delta==0&&!c->in_fast_recovery)tx_retransmit_hole(c);
        tx_pump(c);
    }
    c->idle_deadline=net_now()+timer_ticks_from_ms(60000);
    if(payload_len&&!rx_store_payload(c,seq,payload,payload_len)) {
        send_ack(c);return;
    }
    /* Gap filling can make a previously buffered FIN immediately contiguous. */
    consume_fin(c);
    if(flags&TCP_FIN) {
        remember_fin(c,seq+(uint32_t)payload_len);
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
    for(size_t i=0;i<n;++i) {
        rx_clear_present(c,rx_index(c,i));if(c->rx_used)--c->rx_used;
    }
    c->rx_head=(uint16_t)((c->rx_head+n)%NET_TCP_RX_BYTES);c->rx_len-=(uint16_t)n;
    c->rx_read_seq+=(uint32_t)n;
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
        struct net_tx_segment *expired=NULL;
        for(unsigned j=0;j<c->tx_count;j++) {
            struct net_tx_segment *s=tx_at(c,j);
            if(s->sent&&!s->sacked&&now>=s->deadline){expired=s;break;}
        }
        if(expired) {
            if(expired->retries>=RETRY_MAX){close_conn(c);continue;}
            uint32_t flight=(uint32_t)(c->send_next-c->send_una);
            uint32_t floor=(uint32_t)c->peer_mss*2u;
            c->slow_start_threshold=flight/2u>floor?flight/2u:floor;
            /* Match K18's loss response: halve the flight allowance, with a two-MSS floor. */
            c->congestion_window=c->congestion_window/2u>floor?
                c->congestion_window/2u:floor;
            if(c->congestion_window<c->slow_start_threshold)
                c->slow_start_threshold=c->congestion_window;
            c->ca_credit=0;c->dup_acks=0;c->in_fast_recovery=0;
            if(transmit_tx(c,expired,true)) {
                for(unsigned j=0;j<c->tx_count;j++) {
                    struct net_tx_segment *s=tx_at(c,j);
                    if(s->sent&&!s->sacked&&s!=expired)s->deadline=expired->deadline;
                }
            }
        }
        if(c->fin_sent&&!c->fin_acked&&now>=c->deadline) {
            if(c->fin_retries>=RETRY_MAX){close_conn(c);continue;}
            c->fin_retries++;
            if(c->is_ipv6)
                (void)emit_segment_fields6(NULL,c,false,false,false,0,0,c->peer_ip6,c->peer_port,c->local_port,c->peer_mac,
                    c->send_next-1,c->recv_next,c->rx_len,TCP_ACK|TCP_FIN,NULL,0);
            else
                (void)emit_segment_fields(NULL,c,false,false,false,0,0,c->peer_ip,c->peer_port,c->local_port,c->peer_mac,
                    c->send_next-1,c->recv_next,c->rx_len,TCP_ACK|TCP_FIN,NULL,0);
            c->deadline=now+timer_ticks_from_ms(1000u<<(c->fin_retries<5?c->fin_retries:5));
        }
    }
}

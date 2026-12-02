#include "internal.h"
#include "frame.h"
#include "net_ipv6.h"
#include "platform.h"
#include "virtio.h"

struct net_context net_ctx;
static uint16_t ip_ident;

uint64_t net_now(void) { return timer_now(); }
bool net_has_address(void) { return net_ctx.address&&net_ctx.lease_expiry&&net_now()<net_ctx.lease_expiry; }
bool net_emit(const uint8_t *bytes,size_t len) {
    struct frame f={(uint8_t *)bytes,len,len};return virtio_tx(&f);
}
bool net_init(const uint8_t mac[6],uint32_t xid,uint32_t initial_sequence,const uint8_t cookie_key[32]) {
    if(!mac||!cookie_key||(mac[0]&1))return false;
    uint8_t any=0;for(unsigned i=0;i<6;i++)any|=mac[i];if(!any)return false;
    uint8_t key_any=0;for(unsigned i=0;i<32;i++)key_any|=cookie_key[i];if(!key_any)return false;
    memset(&net_ctx,0,sizeof(net_ctx));memcpy(net_ctx.mac,mac,6);memcpy(net_ctx.cookie_key,cookie_key,32);
    net_ctx.xid=xid;net_ctx.initial_sequence=initial_sequence;
    net_tcp_reset();net_dhcp_start();return true;
}
bool net_set_ipv6_address(const uint8_t address[16]) {
    if(!address||address[0]==0xff)return false;
    uint8_t any=0;for(unsigned i=0;i<16;i++)any|=address[i];if(!any)return false;
    for(unsigned i=0;i<NET_TCP_SLOTS;i++)
        if(net_ctx.conn[i].state!=TCP_CLOSED&&net_ctx.conn[i].is_ipv6)return false;
    memcpy(net_ctx.ipv6_address,address,16);net_ctx.ipv6_enabled=1;return true;
}
bool net_ipv6_address(uint8_t address[16]) {
    if(!address||!net_ctx.ipv6_enabled)return false;
    memcpy(address,net_ctx.ipv6_address,16);return true;
}
void net_input(const uint8_t *frame,size_t len) {
    if(!frame||len<ETH_LEN||len>FRAME_MAX)return;
    static const uint8_t broadcast[6]={255,255,255,255,255,255};
    uint16_t type=net_be16(frame+12);
    bool multicast6=type==0x86dd&&net_ctx.ipv6_enabled&&frame[0]==0x33&&frame[1]==0x33;
    if(memcmp(frame,net_ctx.mac,6)&&memcmp(frame,broadcast,6)&&!multicast6)return;
    if(type==ETH_ARP)(void)net_arp_input(frame,len);
    else if(type==ETH_IP)net_ipv4_input(frame,frame+ETH_LEN,len-ETH_LEN);
    else if(type==0x86dd)net_ipv6_input(frame,len);
}
void net_ipv6_input(const uint8_t *frame,size_t len) {
    if(!frame||!net_ctx.ipv6_enabled||len<ETH_LEN+K18_IPV6_HEADER_SIZE)return;
    uint8_t mac_any=0;for(unsigned i=0;i<6;i++)mac_any|=frame[6+i];
    if(!mac_any||(frame[6]&1u))return;
    const uint8_t *ip=frame+ETH_LEN;struct k18_ipv6_packet packet;
    if(!k18_ipv6_parse(ip,len-ETH_LEN,&packet))return;
    if(packet.next_header==K18_IPV6_TCP) {
        const uint8_t *payload;size_t payload_len;
        if(!k18_ipv6_validate_tcp(ip,len-ETH_LEN,net_ctx.ipv6_address,
                                  &packet,&payload,&payload_len))return;
        (void)payload;(void)payload_len;
        net_tcp_input_ipv6(frame,packet.source,packet.destination,
                           packet.payload,packet.payload_size);
    } else if(packet.next_header==K18_IPV6_ICMP) {
        uint8_t reply[ETH_LEN+K18_IPV6_HEADER_SIZE+32];
        size_t reply_len=k18_ipv6_neighbor_solicitation_reply(
            frame,len,net_ctx.ipv6_address,net_ctx.mac,reply,sizeof(reply));
        if(reply_len)(void)net_emit(reply,reply_len);
    }
}
void net_poll(void) {
    for(unsigned i=0;i<8;i++) {
        struct frame f={0};if(!virtio_rx(&f))break;
        if(f.data&&f.len<=f.capacity)net_input(f.data,f.len);
    }
    net_dhcp_poll();net_tcp_poll();
}
bool net_address(uint32_t *address,uint32_t *mask,uint32_t *gateway) {
    if(!net_has_address())return false;
    if(address)*address=net_ctx.address;if(mask)*mask=net_ctx.mask;
    if(gateway)*gateway=net_ctx.gateway;return true;
}
size_t net_connection_count(void) {
    size_t n=0;for(unsigned i=0;i<NET_TCP_SLOTS;i++)n+=net_ctx.conn[i].state!=TCP_CLOSED;return n;
}
bool net_tcp_write(unsigned slot,const uint8_t *bytes,size_t len) {
    return net_tcp_write_impl(slot,bytes,len);
}
bool net_tcp_close(unsigned slot) { return net_tcp_close_impl(slot); }
bool net_tcp_abort(unsigned slot) { return net_tcp_abort_impl(slot); }
bool net_tcp_tx_progress(unsigned slot,uint32_t *acknowledged) {
    return net_tcp_tx_progress_impl(slot,acknowledged);
}
bool net_tcp_tx_pending(unsigned slot,size_t *bytes) {
    return net_tcp_tx_pending_impl(slot,bytes);
}
size_t net_tcp_read(unsigned slot,uint8_t *bytes,size_t capacity) {
    return net_tcp_read_impl(slot,bytes,capacity);
}
bool net_tcp_slot_info(unsigned slot,uint32_t *generation,bool *connected,bool *peer_closed) {
    if(slot>=NET_TCP_SLOTS||!generation||!connected||!peer_closed)return false;
    const struct net_conn *c=&net_ctx.conn[slot];
    *generation=c->generation;
    *connected=c->state!=TCP_CLOSED&&c->state!=TCP_TIME_WAIT;
    *peer_closed=c->state==TCP_CLOSE_WAIT||c->state==TCP_CLOSING||
                 c->state==TCP_LAST_ACK||c->state==TCP_TIME_WAIT;
    return true;
}
bool net_tcp_local_port(unsigned slot,uint16_t *local_port) {
    if(slot>=NET_TCP_SLOTS||!local_port||net_ctx.conn[slot].state==TCP_CLOSED)return false;
    *local_port=net_ctx.conn[slot].local_port;
    return true;
}
void net_poll_identification(uint16_t *id) { *id=ip_ident++; }

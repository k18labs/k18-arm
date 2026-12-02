#include "internal.h"
#include "frame.h"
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
void net_input(const uint8_t *frame,size_t len) {
    if(!frame||len<ETH_LEN||len>FRAME_MAX)return;
    static const uint8_t broadcast[6]={255,255,255,255,255,255};
    if(memcmp(frame,net_ctx.mac,6)&&memcmp(frame,broadcast,6))return;
    uint16_t type=net_be16(frame+12);
    if(type==ETH_ARP)(void)net_arp_input(frame,len);
    else if(type==ETH_IP)net_ipv4_input(frame,frame+ETH_LEN,len-ETH_LEN);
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
size_t net_tcp_read(unsigned slot,uint8_t *bytes,size_t capacity) {
    return net_tcp_read_impl(slot,bytes,capacity);
}
void net_poll_identification(uint16_t *id) { *id=ip_ident++; }

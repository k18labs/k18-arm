#include "internal.h"

bool net_arp_input(const uint8_t *frame,size_t len) {
    if(len<ETH_LEN+ARP_LEN)return false;
    const uint8_t *a=frame+ETH_LEN;
    if(net_be16(a)!=1||net_be16(a+2)!=ETH_IP||a[4]!=6||a[5]!=4)return false;
    if(net_be16(a+6)!=1||!net_has_address()||net_be32(a+24)!=net_ctx.address)return false;
    uint8_t reply[ETH_LEN+ARP_LEN];memset(reply,0,sizeof(reply));
    memcpy(reply,frame+6,6);memcpy(reply+6,net_ctx.mac,6);net_put16(reply+12,ETH_ARP);
    uint8_t *r=reply+ETH_LEN;net_put16(r,1);net_put16(r+2,ETH_IP);r[4]=6;r[5]=4;
    net_put16(r+6,2);memcpy(r+8,net_ctx.mac,6);net_put32(r+14,net_ctx.address);
    memcpy(r+18,a+8,6);memcpy(r+24,a+14,4);
    return net_emit(reply,sizeof(reply));
}

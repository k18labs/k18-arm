#include "internal.h"

size_t net_build_ipv4_from(uint8_t *frame,const uint8_t *dst_mac,uint32_t src,uint32_t dst,
                           uint8_t protocol,const uint8_t *payload,size_t payload_len,
                           uint16_t identification) {
    if(!frame||(!payload&&payload_len)||payload_len>FRAME_MAX-ETH_LEN-IP_LEN)return 0;
    memset(frame,0,ETH_LEN+IP_LEN);
    if(dst_mac)memcpy(frame,dst_mac,6);else memset(frame,0xff,6);
    memcpy(frame+6,net_ctx.mac,6);net_put16(frame+12,ETH_IP);
    uint8_t *ip=frame+ETH_LEN;ip[0]=0x45;net_put16(ip+2,(uint16_t)(IP_LEN+payload_len));
    net_put16(ip+4,identification);net_put16(ip+6,0x4000);ip[8]=64;ip[9]=protocol;
    net_put32(ip+12,src);net_put32(ip+16,dst);
    net_put16(ip+10,net_checksum(ip,IP_LEN));
    if(payload_len)memcpy(ip+IP_LEN,payload,payload_len);
    return ETH_LEN+IP_LEN+payload_len;
}
size_t net_build_ipv4(uint8_t *frame,const uint8_t *dst_mac,uint32_t dst,
                      uint8_t protocol,const uint8_t *payload,size_t payload_len,
                      uint16_t identification) {
    return net_build_ipv4_from(frame,dst_mac,net_ctx.address,dst,protocol,payload,payload_len,identification);
}
bool net_send_ipv4(uint32_t dst,const uint8_t *dst_mac,uint8_t protocol,
                   const uint8_t *payload,size_t payload_len,uint16_t identification) {
    uint8_t frame[FRAME_MAX];size_t n=net_build_ipv4(frame,dst_mac,dst,protocol,payload,payload_len,identification);
    return n&&net_emit(frame,n);
}
void net_ipv4_input(const uint8_t *eth,const uint8_t *ip,size_t len) {
    if(len<IP_LEN||ip[0]>>4!=4)return;
    size_t ihl=(ip[0]&15u)*4u;if(ihl!=IP_LEN||ihl>len)return;
    size_t total=net_be16(ip+2);if(total<ihl||total>len||total>FRAME_MAX-ETH_LEN)return;
    if((net_be16(ip+6)&0xbfff)||!ip[8])return; /* reserved bit, fragments, TTL */
    if(net_checksum(ip,ihl)!=0)return;
    uint32_t src=net_be32(ip+12),dst=net_be32(ip+16);
    bool configured=net_has_address();
    if(!src||(!configured&&dst!=UINT32_MAX)||
       (configured&&dst!=net_ctx.address&&dst!=UINT32_MAX))return;
    const uint8_t *payload=ip+ihl;size_t plen=total-ihl;
    if(ip[9]==IP_UDP) {
        if(plen<8)return;size_t ulen=net_be16(payload+4);
        if(ulen<8||ulen>plen)return;
        uint16_t check=net_be16(payload+6);
        if(check&&net_l4_checksum(src,dst,IP_UDP,payload,ulen)!=0)return;
        if(net_be16(payload)==67&&net_be16(payload+2)==68)
            (void)net_dhcp_input(src,dst,eth+6,payload,ulen);
    } else if(ip[9]==IP_TCP) {
        if(plen<20||net_l4_checksum(src,dst,IP_TCP,payload,plen)!=0)return;
        net_tcp_input(eth,ip,total);
    }
}

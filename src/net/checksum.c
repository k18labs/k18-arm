#include "internal.h"

static uint32_t sum_bytes(uint32_t sum,const uint8_t *p,size_t len) {
    while(len>=2){sum+=(uint16_t)((uint16_t)p[0]<<8|p[1]);p+=2;len-=2;}
    if(len)sum+=(uint16_t)p[0]<<8;
    while(sum>>16)sum=(sum&0xffff)+(sum>>16);
    return sum;
}
uint16_t net_checksum(const void *bytes,size_t len) {
    if(!bytes&&len)return 0xffff;
    return (uint16_t)~sum_bytes(0,bytes,len);
}
uint16_t net_tcp_checksum(uint32_t source,uint32_t destination,const uint8_t *segment,size_t len) {
    return net_l4_checksum(source,destination,IP_TCP,segment,len);
}
uint16_t net_l4_checksum(uint32_t source,uint32_t destination,uint8_t protocol,const uint8_t *segment,size_t len) {
    if((!segment&&len)||len>UINT16_MAX)return 0xffff;
    uint8_t pseudo[12];net_put32(pseudo,source);net_put32(pseudo+4,destination);
    pseudo[8]=0;pseudo[9]=protocol;net_put16(pseudo+10,(uint16_t)len);
    uint32_t sum=sum_bytes(0,pseudo,sizeof(pseudo));sum=sum_bytes(sum,segment,len);
    return (uint16_t)~sum;
}

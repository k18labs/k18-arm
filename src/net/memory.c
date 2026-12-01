#include "internal.h"

void *net_memcpy(void *dst,const void *src,size_t len) {
    volatile uint8_t *d=dst;const volatile uint8_t *s=src;for(size_t i=0;i<len;i++)d[i]=s[i];return dst;
}
void *net_memset(void *dst,int value,size_t len) {
    volatile uint8_t *d=dst;for(size_t i=0;i<len;i++)d[i]=(uint8_t)value;return dst;
}
int net_memcmp(const void *a,const void *b,size_t len) {
    const uint8_t *x=a,*y=b;for(size_t i=0;i<len;i++)if(x[i]!=y[i])return (int)x[i]-(int)y[i];return 0;
}

/* Clang may lower freestanding byte loops to these ABI calls under LTO. */
#undef memcpy
#undef memset
#undef memcmp
void *memcpy(void *dst,const void *src,size_t len) { return net_memcpy(dst,src,len); }
void *memset(void *dst,int value,size_t len) { return net_memset(dst,value,len); }
int memcmp(const void *a,const void *b,size_t len) { return net_memcmp(a,b,len); }

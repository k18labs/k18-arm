#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include "platform.h"

static uint64_t reference(uint64_t hz,uint64_t ms) {
    __uint128_t product=(__uint128_t)hz*ms;
    __uint128_t ticks=(product+999)/1000;
    return ticks>UINT64_MAX?UINT64_MAX:(uint64_t)ticks;
}
int main(void) {
    assert(timer_ticks_from_ms_at_frequency(19200000,1000)==19200000);
    assert(timer_ticks_from_ms_at_frequency(19200000,1)==19200);
    assert(timer_ticks_from_ms_at_frequency(32768,1)==33);
    assert(timer_ticks_from_ms_at_frequency(0,1000)==UINT64_MAX);
    assert(timer_ticks_from_ms_at_frequency(UINT64_MAX,999)==reference(UINT64_MAX,999));
    assert(timer_ticks_from_ms_at_frequency(UINT64_MAX,1001)==UINT64_MAX);
    const uint64_t hz[]={1,999,1000,1001,19200000,UINT64_MAX};
    const uint64_t ms[]={0,1,17,999,1000,1001,UINT64_MAX};
    for(size_t i=0;i<sizeof(hz)/sizeof(hz[0]);i++)
        for(size_t j=0;j<sizeof(ms)/sizeof(ms[0]);j++)
            assert(timer_ticks_from_ms_at_frequency(hz[i],ms[j])==reference(hz[i],ms[j]));
    puts("timer deadline conversion tests passed");
    return 0;
}

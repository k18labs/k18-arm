#include <stdint.h>
#include "platform.h"

#ifdef K18_TIMER_HOST_TEST
uint64_t timer_now(void) { return 0; }
uint64_t timer_frequency(void) { return 0; }
#else
uint64_t timer_now(void) { uint64_t v; __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v)); return v; }
uint64_t timer_frequency(void) { uint64_t v; __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v)); return v; }
#endif
uint64_t timer_ticks_from_ms_at_frequency(uint64_t hz,uint64_t ms) {
    if(!hz)return UINT64_MAX;
    uint64_t whole=ms/1000,rem=ms%1000;
    if(whole&&hz>UINT64_MAX/whole)return UINT64_MAX;
    uint64_t ticks=hz*whole;
    uint64_t q=hz/1000,r=hz%1000;
    if(rem&&q>UINT64_MAX/rem)return UINT64_MAX;
    uint64_t part=q*rem,frac=r*rem,extra=frac/1000;
    if(part>UINT64_MAX-extra)return UINT64_MAX;
    part+=extra;
    if(frac%1000) {
        if(part==UINT64_MAX)return UINT64_MAX;
        ++part;
    }
    if(ticks>UINT64_MAX-part)return UINT64_MAX;
    return ticks+part;
}
uint64_t timer_ticks_from_ms(uint64_t ms) { return timer_ticks_from_ms_at_frequency(timer_frequency(),ms); }

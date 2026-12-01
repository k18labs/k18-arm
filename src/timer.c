#include <stdint.h>
#include "platform.h"

uint64_t timer_now(void) { uint64_t v; __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v)); return v; }
uint64_t timer_frequency(void) { uint64_t v; __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v)); return v; }
uint64_t timer_ticks_from_ms(uint64_t ms) {
    uint64_t hz=timer_frequency();
    if(!hz || ms>UINT64_MAX/hz)return UINT64_MAX;
    uint64_t p=hz*ms;
    return p/1000 + (p%1000 != 0);
}

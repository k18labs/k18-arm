#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "boot_info.h"
#include "platform.h"

static uint64_t uart_base;
enum { UART_FLAGS=0x18, UART_TX_FULL=1<<5 };
extern void k18_vectors(void);
extern void k18_brk_selftest(void);

static void putc(char c) {
    volatile uint32_t *flags=(volatile uint32_t *)(uintptr_t)(uart_base+UART_FLAGS);
    volatile uint32_t *data=(volatile uint32_t *)(uintptr_t)uart_base;
    unsigned n=1000000;while((*flags&UART_TX_FULL)&&--n){}
    if(n)*data=(uint8_t)c;
}
static void puts(const char *s) { while(*s)putc(*s++); }
static void hex(uint64_t n) { static const char d[]="0123456789abcdef";for(int i=60;i>=0;i-=4)putc(d[(n>>i)&15]); }
static void halt(void) { for(;;)__asm__ volatile("wfe"); }

void vectors_install(void) {
    uintptr_t v=(uintptr_t)k18_vectors;
    __asm__ volatile("msr vbar_el1, %0\n\tisb"::"r"(v):"memory");
}

void k18_exception_handler(uint64_t esr,uint64_t elr,uint64_t far) {
    uint64_t ec=esr>>26;
    if(ec==0x3c&&elr==(uintptr_t)k18_brk_selftest&&(esr&0xffff)==0x18) {
        puts("K18 ARM exception handled\r\n");
        elr+=4;__asm__ volatile("msr elr_el1, %0"::"r"(elr));return;
    }
    puts("K18 ARM terminal fault ESR=");hex(esr);puts(" ELR=");hex(elr);puts(" FAR=");hex(far);puts("\r\n");
    halt();
}

void kernel_main(const struct boot_info *info) {
    if(!info||!info->memory_map||info->descriptor_size<40||
       info->memory_map_size<info->descriptor_size||
       info->memory_map_size%info->descriptor_size||!info->fdt||!info->fdt_size||
       !info->kernel_base||!info->kernel_size||!info->site_base||!info->site_size||
       !info->identity_base||!info->identity_size) return;
    struct platform p;
    if(!fdt_init((const void *)(uintptr_t)info->fdt,(size_t)info->fdt_size,&p))return;
    uart_base=p.uart;
    vectors_install();
    uint64_t first=timer_now(), second=timer_now(), hz=timer_frequency();
    if(!hz||second<first||timer_ticks_from_ms(1000)!=hz) { puts("K18 ARM timer failed\r\n");halt(); }
    puts("K18 ARM timer verified\r\n");
    if(!mmu_init(info,&p)) {
        puts("K18 ARM MMU setup failed, check=");hex(mmu_failure_reason());puts("\r\n");halt();
    }
    if(!mmu_verify(info,&p)) { puts("K18 ARM W^X verification failed\r\n");halt(); }
    puts("K18 ARM W^X map verified\r\n");
#ifdef K18_TEST_TERMINAL_FAULT
    __asm__ volatile("brk #0x19" ::: "memory");
    puts("K18 ARM terminal fault continued\r\n");
#else
    k18_brk_selftest();
    puts("K18 ARM boot\r\n");
#endif
}

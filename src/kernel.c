#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "boot_info.h"
#include "platform.h"
#ifdef K18_TEST_VIRTIO
#include "virtio.h"
#endif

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
#ifdef K18_TEST_VIRTIO
static void hex_byte(uint8_t n) { static const char d[]="0123456789abcdef";putc(d[n>>4]);putc(d[n&15]); }
#else
static void hex(uint64_t n) { static const char d[]="0123456789abcdef";for(int i=60;i>=0;i-=4)putc(d[(n>>i)&15]); }
#endif
static void halt(void) { for(;;)__asm__ volatile("wfe"); }

void vectors_install(void) {
    uintptr_t v=(uintptr_t)k18_vectors;
    __asm__ volatile("msr vbar_el1, %0\n\tisb"::"r"(v):"memory");
}

void k18_exception_handler(uint64_t esr,uint64_t elr,uint64_t far) {
#ifdef K18_TEST_VIRTIO
    (void)esr;(void)elr;(void)far;
    halt();
#else
    uint64_t ec=esr>>26;
    if(ec==0x3c&&elr==(uintptr_t)k18_brk_selftest&&(esr&0xffff)==0x18) {
        puts("K18 ARM exception handled\r\n");
        elr+=4;__asm__ volatile("msr elr_el1, %0"::"r"(elr));return;
    }
    puts("K18 ARM terminal fault ESR=");hex(esr);puts(" ELR=");hex(elr);puts(" FAR=");hex(far);puts("\r\n");
    halt();
#endif
}

#ifdef K18_TEST_VIRTIO
static bool test_frame(const struct frame *frame,const uint8_t mac[6]) {
    static const uint8_t marker[]="K18ARM-TEST-FRAME";
    if(!frame||frame->len<14+sizeof(marker)-1||frame->data[12]!=0x88||frame->data[13]!=0xb5)return false;
    for(unsigned i=0;i<6;i++)if(frame->data[i]!=mac[i])return false;
    for(unsigned i=0;i<sizeof(marker)-1;i++)if(frame->data[14+i]!=marker[i])return false;
    return true;
}
static void virtio_frame_smoke(const struct platform *platform) {
    bool ready=false;
    for(size_t i=0;i<platform->device_count;i++) {
        if(virtio_net_init(&platform->devices[i])){ready=true;break;}
    }
    if(!ready){puts("virtio init failed\r\n");halt();}
    uint8_t mac[6];if(!virtio_net_mac(mac)){puts("K18 ARM virtio MAC missing\r\n");halt();}
    puts("K18 ARM virtio ready mac=");for(unsigned i=0;i<6;i++)hex_byte(mac[i]);puts("\r\n");
    uint64_t deadline=timer_now()+timer_ticks_from_ms(5000);
    bool rx_diag=false;
    while((int64_t)(timer_now()-deadline)<0) {
        struct frame frame={0};
        if(virtio_rx(&frame)) {
            if(test_frame(&frame,mac)) {
                if(!virtio_tx(&frame)){puts("K18 ARM virtio echo failed\r\n");halt();}
                puts("K18 ARM virtio echo queued\r\n");halt();
            }
            if(!rx_diag) {
                rx_diag=true;puts("RX=");hex_byte((uint8_t)frame.len);putc('/');
                if(frame.len>=14){hex_byte(frame.data[12]);hex_byte(frame.data[13]);}
                puts("\r\n");
            }
        }
        __asm__ volatile("yield");
    }
    puts("rx timeout=");hex_byte((uint8_t)virtio_net_last_error());putc('/');hex_byte((uint8_t)virtio_net_last_value());puts("\r\n");halt();
}
#endif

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
#ifdef K18_TEST_VIRTIO
        puts("K18 ARM MMU setup failed\r\n");
#else
        puts("K18 ARM MMU setup failed, check=");hex(mmu_failure_reason());puts("\r\n");halt();
#endif
        halt();
    }
    if(!mmu_verify(info,&p)) { puts("K18 ARM W^X verification failed\r\n");halt(); }
    puts("K18 ARM W^X map verified\r\n");
#ifdef K18_TEST_VIRTIO
    virtio_frame_smoke(&p);
#else
#ifdef K18_TEST_TERMINAL_FAULT
    __asm__ volatile("brk #0x19" ::: "memory");
    puts("K18 ARM terminal fault continued\r\n");
#else
    k18_brk_selftest();
    puts("K18 ARM boot\r\n");
#endif
#endif
}

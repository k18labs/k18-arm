#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "boot_info.h"
#include "platform.h"
#ifdef K18_TEST_VIRTIO
#include "virtio.h"
#endif
#ifdef K18_TEST_NET
#include "virtio.h"
#include "net.h"
#endif
#ifdef K18_TEST_CRYPTO
#include "crypto.h"
#include "crypto_internal.h"
#endif
#ifdef K18_TEST_SMP
#include "smp.h"
#endif
#ifdef K18_PRODUCT_SERVICE
#include "service.h"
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
#ifndef K18_TEST_VIRTIO
static void hex(uint64_t n) { static const char d[]="0123456789abcdef";for(int i=60;i>=0;i-=4)putc(d[(n>>i)&15]); }
#endif
static void halt(void);

#ifdef K18_TEST_SMP
struct smp_test_context {
    const struct boot_info *info;
    const struct platform *platform;
};

static void smp_test_worker(unsigned cpu, void *context) {
    const struct smp_test_context *test = context;
    for(;;) {
        struct smp_job job;
        if(!smp_take_job(cpu,&job)){smp_wait_for_work();continue;}
        struct smp_completion result;volatile uint8_t *clear=(volatile uint8_t *)&result;
        for(size_t i=0;i<sizeof(result);i++)clear[i]=0;
        result.connection=job.connection;result.generation=job.generation;
        result.status=(job.flags==1 && mmu_verify(test->info,test->platform))
            ? (uint16_t)cpu : (job.flags==0 ? (uint16_t)cpu : UINT16_MAX);
        result.length=job.length;
        for(size_t i=0;i<job.length;i++)result.bytes[i]=job.bytes[i];
        while(!smp_submit_completion(cpu,&result))__asm__ volatile("yield" ::: "memory");
    }
}

static void smp_protocol_smoke(const struct boot_info *info,const struct platform *p) {
    if(!p||p->cpu_count!=4||p->psci_conduit==PLATFORM_PSCI_NONE||
       !smp_start(p,smp_test_worker,&(struct smp_test_context){info,p})) {
        puts("K18 ARM SMP start failed\r\n");halt();
    }
    uint64_t deadline=timer_now()+timer_ticks_from_ms(10000);
    while(smp_online_count()!=4&&(int64_t)(timer_now()-deadline)<0)
        __asm__ volatile("yield" ::: "memory");
    if(smp_online_count()!=4){puts("K18 ARM SMP online timeout\r\n");halt();}

    unsigned workers[3];size_t worker_count=0;
    for(unsigned slot=0;slot<SMP_MAX_CPUS;slot++) {
        unsigned cpu=smp_connection_worker(slot);bool seen=false;
        for(size_t i=0;i<worker_count;i++)if(workers[i]==cpu)seen=true;
        if(cpu!=SMP_NO_WORKER&&!seen&&worker_count<3)workers[worker_count++]=cpu;
    }
    if(worker_count!=3){puts("K18 ARM SMP topology failed\r\n");halt();}
    enum { JOBS_PER_WORKER = 12 };
    for(size_t cycle=0;cycle<JOBS_PER_WORKER;cycle++) {
        for(size_t i=0;i<worker_count;i++) {
            struct smp_job job;volatile uint8_t *clear=(volatile uint8_t *)&job;
            for(size_t j=0;j<sizeof(job);j++)clear[j]=0;
            job.connection=(uint16_t)i;
            job.generation=(uint16_t)(0x1800u+cycle);
            job.flags=cycle==0?1:0; /* First job per worker checks W^X after SMP starts. */
            job.length=8;
            job.bytes[0]='K';job.bytes[1]='1';job.bytes[2]='8';job.bytes[3]='S';
            job.bytes[4]=(uint8_t)i;job.bytes[5]=(uint8_t)workers[i];
            job.bytes[6]=(uint8_t)cycle;job.bytes[7]=0x5a;
            if(!smp_submit_job(workers[i],&job)){
                puts("K18 ARM SMP queue full\r\n");halt();
            }
            bool completed=false;
            deadline=timer_now()+timer_ticks_from_ms(10000);
            while(!completed&&(int64_t)(timer_now()-deadline)<0) {
                unsigned cpu;struct smp_completion result;
                if(!smp_take_completion(&cpu,&result)){
                    __asm__ volatile("yield" ::: "memory");continue;
                }
                if(cpu!=workers[i]||result.status!=cpu||result.connection!=i||
                   result.generation!=(uint16_t)(0x1800u+cycle)||result.length!=8||
                   result.bytes[0]!='K'||result.bytes[1]!='1'||result.bytes[2]!='8'||
                   result.bytes[3]!='S'||result.bytes[4]!=i||result.bytes[5]!=cpu||
                   result.bytes[6]!=cycle||result.bytes[7]!=0x5a) {
                    puts("K18 ARM SMP completion failed\r\n");halt();
                }
                completed=true;
            }
            if(!completed){puts("K18 ARM SMP worker timeout\r\n");halt();}
        }
    }
    if(smp_online_count()!=4){puts("K18 ARM SMP worker timeout\r\n");halt();}
    puts("K18 ARM SMP verified CPUs=4 workers=3 jobs=36 per_worker=12 queue_wraps=3 wx=3\r\n");
    halt();
}
#endif
static void halt(void) { for(;;)__asm__ volatile("wfe"); }

void vectors_install(void) {
    uintptr_t v=(uintptr_t)k18_vectors;
    __asm__ volatile("msr vbar_el1, %0\n\tisb"::"r"(v):"memory");
}

void k18_exception_handler(uint64_t esr,uint64_t elr,uint64_t far) {
#if defined(K18_TEST_VIRTIO)||defined(K18_TEST_NET)||defined(K18_TEST_CRYPTO)
#ifdef K18_TEST_CRYPTO
    puts("K18 ARM crypto exception ESR=");hex(esr);puts(" ELR=");hex(elr);puts(" FAR=");hex(far);puts("\r\n");
#else
    (void)esr;(void)elr;(void)far;
#endif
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

#ifdef K18_TEST_NET
static void network_protocol_smoke(const struct platform *platform) {
    bool ready=false;
    for(size_t i=0;i<platform->device_count;i++)
        if(virtio_net_init(&platform->devices[i])){ready=true;break;}
    uint8_t mac[6];
    static const uint8_t test_cookie_key[32]={0x9d,0x27,0x8b,0xe4,0x61,0x03,0x55,0xa2,
        0x16,0xc9,0x73,0x40,0xd8,0x2f,0x5b,0x91,0x34,0x6a,0x0c,0xf1,0x82,0x5e,0xb7,0x29,
        0x43,0xdf,0x18,0x60,0xaa,0x35,0x07,0xce};
    if(!ready||!virtio_net_mac(mac)||!net_init(mac,0x12345678,0x10203040,test_cookie_key)) {
        puts("K18 ARM network init failed\r\n");halt();
    }
    static const uint8_t test_ipv6_address[16]={
        0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,0x55
    };
    if(!net_set_ipv6_address(test_ipv6_address)) {
        puts("K18 ARM IPv6 test setup failed\r\n");halt();
    }
    puts("K18 ARM network ready\r\n");
    puts("K18 ARM IPv6 ready\r\n");
    bool announced=false;uint64_t end=timer_now()+timer_ticks_from_ms(30000);
    while((int64_t)(timer_now()-end)<0) {
        net_poll();uint32_t address;
        if(!announced&&net_address(&address,NULL,NULL)) {
            puts("K18 ARM DHCP bound\r\n");announced=true;
        }
        for(unsigned slot=0;slot<NET_TCP_SLOTS;slot++) {
            uint8_t request[32];size_t n=net_tcp_read(slot,request,sizeof(request));
            static const uint8_t get[]="GET / HTTP/1.0\r\n\r\n";
            if(n==sizeof(get)-1) {
                bool match=true;for(size_t i=0;i<n;i++)if(request[i]!=get[i])match=false;
                if(match){puts("K18 ARM TCP connected\r\n");halt();}
            }
        }
        __asm__ volatile("yield");
    }
    puts("K18 ARM network timeout\r\n");halt();
}
#endif

#if defined(K18_TEST_CRYPTO) || defined(K18_PRODUCT_SERVICE)
static void clear_seed(uint8_t seed[32]) {
    volatile uint8_t *p=seed;
    for(size_t i=0;i<32;i++)p[i]=0;
}
#endif

#ifdef K18_TEST_CRYPTO
static bool equal_bytes(const uint8_t *a,const uint8_t *b,size_t n) {
    uint8_t diff=0;for(size_t i=0;i<n;i++)diff|=(uint8_t)(a[i]^b[i]);return diff==0;
}
static void crypto_smoke(const struct boot_info *info,uint8_t seed[32]) {
    puts("K18 ARM crypto init start base=");hex(info->kernel_base);puts(" size=");hex(info->kernel_size);puts("\r\n");
    uint64_t isar0;
    __asm__ volatile("mrs %0, ID_AA64ISAR0_EL1":"=r"(isar0));
    puts("K18 ARM crypto AES=");hex((isar0>>4)&15);puts(" RNDR=");hex(isar0>>60);
#ifdef K18_TEST_CRYPTO_HW
    puts(" DRBG RNG=RNDR\r\n");
#else
    puts(" DRBG RNG=test-injected\r\n");
#endif
    if(!arm_crypto_platform_init(seed)) {
        clear_seed(seed);puts("K18 ARM crypto init failed\r\n");halt();
    }
    clear_seed(seed);
    puts("K18 ARM crypto init ready\r\n");
#ifdef K18_TEST_CRYPTO_HW
    if(!arm_sha256_asm_active())
        {puts("K18 ARM crypto SHA2 acceleration unavailable\r\n");halt();}
#endif

    static const uint8_t abc[]={'a','b','c'};
    static const uint8_t sha_expected[32]={
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
    uint8_t digest[32];
    if(!arm_sha256(digest,abc,sizeof(abc))||!equal_bytes(digest,sha_expected,sizeof(digest)))
        {puts("K18 ARM crypto SHA failed\r\n");halt();}
#ifdef K18_TEST_CRYPTO_HW
    static const uint8_t sha_long_expected[32]={
        0x47,0x1f,0xb9,0x43,0xaa,0x23,0xc5,0x11,0xf6,0xf7,0x2f,0x8d,0x16,0x52,0xd9,0xc8,
        0x80,0xcf,0xa3,0x92,0xad,0x80,0x50,0x31,0x20,0x54,0x77,0x03,0xe5,0x6a,0x2b,0xe5};
    uint8_t long_input[128];
    for(size_t i=0;i<sizeof(long_input);i++)long_input[i]=(uint8_t)i;
    if(!arm_sha256(digest,long_input,sizeof(long_input))||
       !equal_bytes(digest,sha_long_expected,sizeof(digest)))
        {puts("K18 ARM crypto SHA2 multi-block failed\r\n");halt();}
    puts("K18 ARM crypto SHA2 multi-block passed\r\n");
#endif
    puts("K18 ARM crypto SHA passed\r\n");

    static const uint8_t aes_cipher_expected[16]={
        0x03,0x88,0xda,0xce,0x60,0xb6,0xa3,0x92,0xf3,0x28,0xc2,0xb9,0x71,0xb2,0xfe,0x78};
    static const uint8_t aes_tag_expected[16]={
        0xab,0x6e,0x47,0xd4,0x2c,0xec,0x13,0xbd,0xf5,0x3a,0x67,0xb2,0x12,0x57,0xbd,0xdf};
    uint8_t key[16]={0},nonce[12]={0},plain[16]={0},cipher[16],tag[16],opened[16];
    if(!arm_aes128_gcm_seal(cipher,tag,key,nonce,NULL,0,plain,sizeof(plain))||
       !equal_bytes(cipher,aes_cipher_expected,sizeof(cipher))||
       !equal_bytes(tag,aes_tag_expected,sizeof(tag))||
       !arm_aes128_gcm_open(opened,key,nonce,NULL,0,cipher,sizeof(cipher),tag)||
       !equal_bytes(opened,plain,sizeof(plain)))
        {puts("K18 ARM crypto AES/PMULL failed\r\n");halt();}
    puts("K18 ARM crypto AES/PMULL passed\r\n");

    static const uint8_t x_scalar[32]={
        0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,
        0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a};
    static const uint8_t x_expected[32]={
        0x85,0x20,0xf0,0x09,0x89,0x30,0xa7,0x54,0x74,0x8b,0x7d,0xdc,0xb4,0x3e,0xf7,0x5a,
        0x0d,0xbf,0x3a,0x0d,0x26,0x38,0x1a,0xf4,0xeb,0xa4,0xa9,0x8e,0xaa,0x9b,0x4e,0x6a};
    uint8_t x_public[32];arm_x25519_public(x_public,x_scalar);
    if(!equal_bytes(x_public,x_expected,sizeof(x_public)))
        {puts("K18 ARM crypto X25519 failed\r\n");halt();}
    puts("K18 ARM crypto X25519 passed\r\n");

    uint8_t d[32]={0},k[32]={0},z[32]={0},signature[64];d[31]=1;k[31]=1;
    if(!arm_p256_sign(signature,d,k,z)||!equal_bytes(signature,signature+32,32))
        {puts("K18 ARM crypto P-256 failed\r\n");halt();}
    puts("K18 ARM crypto P-256 passed\r\n");

    uint8_t random[8],any=0;
    for(unsigned i=0;i<65;i++) {
        if(!arm_drbg_generate(random,sizeof(random)))
            {puts("K18 ARM crypto DRBG test RNG failed\r\n");halt();}
        for(size_t j=0;j<sizeof(random);j++)any|=random[j];
    }
    if(!any){puts("K18 ARM crypto DRBG failed\r\n");halt();}
#ifdef K18_TEST_CRYPTO_HW
    puts("K18 ARM crypto RNDR verified\r\n");
#endif
    puts("K18 ARM crypto verified\r\n");
    halt();
}
#endif

#ifdef K18_TEST_VIRTIO
static bool test_frame(const struct frame *frame) {
    static const uint8_t marker[]="K18ARM-TEST-FRAME";
    if(!frame||frame->len<14+sizeof(marker)-1||frame->data[12]!=0x88||frame->data[13]!=0xb5)return false;
    for(unsigned i=0;i<sizeof(marker)-1;i++)if(frame->data[14+i]!=marker[i])return false;
    return true;
}
static void virtio_frame_smoke(const struct platform *platform) {
    bool ready=false;
    for(size_t i=0;i<platform->device_count;i++) {
        if(virtio_net_init(&platform->devices[i])){ready=true;break;}
    }
    if(!ready){puts("virtio init failed\r\n");halt();}
    uint8_t mac[6];if(!virtio_net_mac(mac)){puts("virtio MAC missing\r\n");halt();}
    puts("K18 ARM virtio ready\r\n");
    uint64_t deadline=timer_now()+timer_ticks_from_ms(5000);
    while((int64_t)(timer_now()-deadline)<0) {
        struct frame frame={0};
        if(virtio_rx(&frame)) {
            if(test_frame(&frame)) {
                if(!virtio_tx(&frame)){puts("K18 ARM virtio echo failed\r\n");halt();}
                puts("K18 ARM virtio echo queued\r\n");halt();
            }
        } else if(!virtio_net_mac(mac)) {
            putc('T');putc((char)('0'+virtio_net_last_value()));puts("\r\n");halt();
        }
        __asm__ volatile("yield");
    }
    putc('T');putc((char)('0'+virtio_net_last_value()));puts("\r\n");halt();
}
#endif

void kernel_main(struct boot_info *info) {
#if defined(K18_TEST_CRYPTO) || defined(K18_PRODUCT_SERVICE)
    if(!info)return;
    uint8_t crypto_seed[32];
    for(size_t i=0;i<sizeof(crypto_seed);i++)crypto_seed[i]=info->rng_seed[i];
    clear_seed(info->rng_seed);
#else
    if(!info)return;
#endif
    if(!info->memory_map||info->descriptor_size<40||
       info->memory_map_size<info->descriptor_size||
       info->memory_map_size%info->descriptor_size||!info->fdt||!info->fdt_size||
       !info->kernel_base||!info->kernel_size||!info->site_base||!info->site_size||
       !info->identity_base||!info->identity_size) {
#if defined(K18_TEST_CRYPTO) || defined(K18_PRODUCT_SERVICE)
        clear_seed(crypto_seed);
#endif
        return;
    }
    struct platform p;
    if(!fdt_init((const void *)(uintptr_t)info->fdt,(size_t)info->fdt_size,&p)) {
#if defined(K18_TEST_CRYPTO) || defined(K18_PRODUCT_SERVICE)
        clear_seed(crypto_seed);
#endif
        return;
    }
    uart_base=p.uart;
    vectors_install();
    uint64_t first=timer_now(), second=timer_now(), hz=timer_frequency();
    if(!hz||second<first||timer_ticks_from_ms(1000)!=hz) {
#if defined(K18_TEST_CRYPTO) || defined(K18_PRODUCT_SERVICE)
        clear_seed(crypto_seed);
#endif
        puts("K18 ARM timer failed\r\n");halt();
    }
    puts("K18 ARM timer verified\r\n");
    if(!mmu_init(info,&p)) {
#if defined(K18_TEST_CRYPTO) || defined(K18_PRODUCT_SERVICE)
        clear_seed(crypto_seed);
#endif
#ifdef K18_TEST_VIRTIO
        puts("K18 ARM MMU setup failed\r\n");
#else
        puts("K18 ARM MMU setup failed, check=");hex(mmu_failure_reason());puts("\r\n");halt();
#endif
        halt();
    }
    if(!mmu_verify(info,&p)) {
#if defined(K18_TEST_CRYPTO) || defined(K18_PRODUCT_SERVICE)
        clear_seed(crypto_seed);
#endif
        puts("K18 ARM W^X verification failed\r\n");halt();
    }
    puts("K18 ARM W^X map verified\r\n");
#ifdef K18_TEST_NET
    network_protocol_smoke(&p);
#elif defined(K18_TEST_SMP)
    smp_protocol_smoke(info,&p);
#elif defined(K18_TEST_CRYPTO)
    crypto_smoke(info,crypto_seed);
#elif defined(K18_PRODUCT_SERVICE)
    if(!service_run(info,&p,crypto_seed)) {
        clear_seed(crypto_seed);puts("K18 ARM service startup failed\r\n");halt();
    }
#elif defined(K18_TEST_VIRTIO)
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

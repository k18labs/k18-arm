#include <stddef.h>
#include <stdint.h>
#include "platform.h"

enum { PAGE=4096, L2_SPAN=1<<21, L1_SPAN=1<<30, MAX_PHYS_BITS=40 };
#define VALID (UINT64_C(1)<<0)
#define TABLE (UINT64_C(1)<<1)
#define AF (UINT64_C(1)<<10)
#define SH_INNER (UINT64_C(3)<<8)
#define AP_RO (UINT64_C(2)<<6)
#define PXN (UINT64_C(1)<<53)
#define UXN (UINT64_C(1)<<54)
#define ATTR_DEVICE UINT64_C(0)
#define ATTR_NORMAL (UINT64_C(1)<<2)

extern uint8_t __text_start[],__text_last_byte[],__rodata_start[],__rodata_last_byte[],__data_start[],__kernel_last_byte[];
static uint64_t *root;
static unsigned verify_failure;
static uint64_t *new_table(void) {
    uint64_t *p=memory_alloc(PAGE,PAGE); if(!p)return 0;
    for(size_t i=0;i<PAGE/8;i++)p[i]=0;
    return p;
}
static uint64_t *child(uint64_t *parent,size_t index,uint64_t span) {
    uint64_t d=parent[index]; if(d&VALID) {
        if(d&TABLE)return (uint64_t *)(uintptr_t)(d&UINT64_C(0x0000fffffffff000));
        uint64_t *t=new_table();if(!t)return 0;
        uint64_t mask=span==L2_SPAN?UINT64_C(0x0000ffffc0000000):UINT64_C(0x0000ffffffe00000);
        uint64_t base=d&mask;
        uint64_t flags=d&~mask;
        flags=(flags&~UINT64_C(3))|VALID|(span==PAGE?TABLE:0);
        for(size_t i=0;i<512;i++)t[i]=(base+(uint64_t)i*span)|flags;
        parent[index]=((uintptr_t)t&UINT64_C(0x0000fffffffff000))|VALID|TABLE;
        return t;
    }
    uint64_t *t=new_table();if(!t)return 0;
    parent[index]=((uintptr_t)t&UINT64_C(0x0000fffffffff000))|VALID|TABLE; return t;
}
static uint64_t page_desc(uint64_t pa,bool device,bool readonly,bool executable) {
    uint64_t d=(pa&UINT64_C(0x0000fffffffff000))|VALID|TABLE|AF|(device?ATTR_DEVICE:(SH_INNER|ATTR_NORMAL));
    if(readonly)d|=AP_RO;
    d|=UXN;
    if(!executable)d|=PXN;
    return d;
}
static bool set_page(uint64_t va,uint64_t flags) {
    if(va>=(UINT64_C(1)<<39))return false;
    uint64_t *l2=child(root,(va>>30)&511,L2_SPAN);if(!l2)return false;
    uint64_t *l3=child(l2,(va>>21)&511,PAGE);if(!l3)return false;
    l3[(va>>12)&511]=page_desc(va,(flags&1)!=0,(flags&2)!=0,(flags&4)!=0);return true;
}
static bool map_range(uint64_t base,uint64_t size,uint64_t flags) {
    if(!size||base>UINT64_MAX-size)return false;
    uint64_t start=base&~(uint64_t)(PAGE-1),end=(base+size+PAGE-1)&~(uint64_t)(PAGE-1);
    if(end<base||end>(UINT64_C(1)<<39))return false;
    for(uint64_t p=start;p<end;p+=PAGE)if(!set_page(p,flags))return false;
    return true;
}
static bool map_ram(const struct platform_range *r) {
    if(!r->size||r->base>UINT64_MAX-r->size)return false;
    uint64_t start=r->base&~(uint64_t)(PAGE-1),end=(r->base+r->size)&~(uint64_t)(PAGE-1);
    if(end<=start||end>(UINT64_C(1)<<39))return false;
    for(uint64_t p=start;p<end;) {
        if(!(p&(L1_SPAN-1))&&end-p>=L1_SPAN) {
            /* RAM ranges are disjoint; install the compact 1 GiB identity block. */
            root[p>>30]=(p&UINT64_C(0x0000ffffc0000000))|VALID|AF|SH_INNER|ATTR_NORMAL|PXN|UXN;
            p+=L1_SPAN;
        } else if(!(p&(L2_SPAN-1))&&end-p>=L2_SPAN) {
            uint64_t *l2=child(root,p>>30,L2_SPAN);if(!l2)return false;
            l2[(p>>21)&511]=(p&UINT64_C(0x0000ffffffe00000))|VALID|AF|SH_INNER|ATTR_NORMAL|PXN|UXN;
            p+=L2_SPAN;
        } else { if(!set_page(p,0))return false;p+=PAGE; }
    }
    return true;
}
static void clean_tables(uint64_t *p) {
    for(size_t i=0;i<PAGE;i+=64)__asm__ volatile("dc cvac, %0"::"r"((uintptr_t)p+i):"memory");
}
static void clean_tree(uint64_t *table,unsigned level) {
    clean_tables(table);
    if(level==3)return;
    for(size_t i=0;i<512;i++)if((table[i]&3)==3)clean_tree((uint64_t *)(uintptr_t)(table[i]&UINT64_C(0x0000fffffffff000)),level+1);
}
bool mmu_init(const struct boot_info *info,const struct platform *platform) {
    if(!info||!platform||!memory_init(info))return false;
    root=new_table();if(!root)return false;
    /* Explicit identity mappings keep the firmware handoff and all RAM usable. */
    for(size_t i=0;i<platform->ram_count;i++)if(!map_ram(&platform->ram[i]))return false;
    if(!map_range((uintptr_t)__text_start,(uintptr_t)(__text_last_byte-__text_start)+1,4|2) ||
       !map_range((uintptr_t)__rodata_start,(uintptr_t)(__rodata_last_byte-__rodata_start)+1,2) ||
       !map_range((uintptr_t)__data_start,(uintptr_t)(__kernel_last_byte-__data_start)+1,0) ||
       !map_range(info->fdt,info->fdt_size,2) || !map_range(info->site_base,info->site_size,2) ||
       !map_range(info->identity_base,info->identity_size,2) ||
       !map_range(info->memory_map,info->memory_map_size,2))return false;
    if(!map_range(platform->uart,0x1000,1))return false;
    for(size_t i=0;i<platform->device_count;i++)if(!map_range(platform->devices[i].base,platform->devices[i].size,1))return false;
    clean_tree(root,1);__asm__ volatile("dsb sy" ::: "memory");
    if(!mmu_verify(info,platform))return false;
    uint64_t mair=UINT64_C(0x000000000000ff00); /* Attr0 Device-nGnRnE, Attr1 Normal WB */
    uint64_t tcr=25 | (UINT64_C(1)<<8) | (UINT64_C(1)<<10) | (UINT64_C(3)<<12) | (UINT64_C(2)<<32);
    uintptr_t ttbr=(uintptr_t)root;
    uint64_t sctlr;__asm__ volatile("mrs %0, sctlr_el1":"=r"(sctlr));
    sctlr&=~((UINT64_C(1)<<0)|(UINT64_C(1)<<2)|(UINT64_C(1)<<12));
    __asm__ volatile("msr sctlr_el1, %0\n\tdsb sy\n\tisb"::"r"(sctlr):"memory");
    __asm__ volatile("msr mair_el1, %0\n\tmsr tcr_el1, %1\n\tmsr ttbr0_el1, %2\n\tdsb sy\n\ttlbi vmalle1\n\tdsb sy\n\tisb"::"r"(mair),"r"(tcr),"r"(ttbr):"memory");
    sctlr|=(UINT64_C(1)<<0)|(UINT64_C(1)<<2)|(UINT64_C(1)<<12);
    __asm__ volatile("msr sctlr_el1, %0\n\tisb"::"r"(sctlr):"memory");
    return true;
}

static uint64_t descriptor_at(uint64_t va) {
    uint64_t d=root[(va>>30)&511];if(!(d&VALID))return 0;
    if(!(d&TABLE))return d;
    uint64_t *l2=(uint64_t *)(uintptr_t)(d&UINT64_C(0x0000fffffffff000));
    d=l2[(va>>21)&511];if(!(d&VALID))return 0;
    if(!(d&TABLE))return d;
    uint64_t *l3=(uint64_t *)(uintptr_t)(d&UINT64_C(0x0000fffffffff000));
    return l3[(va>>12)&511];
}
static bool protected(uint64_t va,bool ro,bool exec,uint64_t attr) {
    uint64_t d=descriptor_at(va&~(uint64_t)(PAGE-1));
    return (d&VALID)&&((d>>2)&7)==attr&&(((d>>6)&3)==(ro?2:0))&&
           ((d&PXN)!=0)==!exec&&(d&UXN);
}
static bool verify_tables(uint64_t *table,unsigned level) {
    if(!protected((uintptr_t)table,false,false,1))return false;
    if(level==3)return true;
    for(size_t i=0;i<512;i++)if((table[i]&3)==3)
        if(!verify_tables((uint64_t *)(uintptr_t)(table[i]&UINT64_C(0x0000fffffffff000)),level+1))return false;
    return true;
}
bool mmu_verify(const struct boot_info *info,const struct platform *platform) {
    verify_failure=0;
    if(!root||!info||!platform) { verify_failure=1;return false; }
    if(!protected((uintptr_t)mmu_init,true,true,1))verify_failure=2;
    else if(!protected((uintptr_t)__builtin_return_address(0),true,true,1))verify_failure=3;
    else if(!protected((uintptr_t)__text_start,true,true,1))verify_failure=4;
    else if(!protected((uintptr_t)__rodata_start,true,false,1))verify_failure=5;
    else if(!protected((uintptr_t)__data_start,false,false,1))verify_failure=6;
    else if(!protected(info->fdt,true,false,1))verify_failure=7;
    else if(!protected(info->site_base,true,false,1))verify_failure=8;
    else if(!protected(info->identity_base,true,false,1))verify_failure=9;
    else if(!protected(info->memory_map,true,false,1))verify_failure=10;
    else if(!protected(platform->uart,false,false,0))verify_failure=11;
    else {
        for(size_t i=0;i<platform->device_count;i++) {
            const struct platform_device *d=&platform->devices[i];
            if(!d->size||d->base>UINT64_MAX-d->size||!protected(d->base,false,false,0)||
               !protected(d->base+d->size-1,false,false,0)){verify_failure=12;break;}
        }
        if(!verify_failure&&!verify_tables(root,1))verify_failure=13;
    }
    return verify_failure==0;
}
unsigned mmu_failure_reason(void) { return verify_failure; }

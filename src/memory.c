#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "platform.h"

struct descriptor { uint32_t type, pad; uint64_t physical, virtual, pages, attributes; };
struct range { uint64_t base, end, next; };
/* QEMU/UEFI commonly exposes dozens of small loader and boot-service spans. */
static struct range free_ranges[256];
static size_t free_count, current;
static uint64_t reserved_base[6], reserved_end[6];

static bool overlap(uint64_t a,uint64_t ae,uint64_t b,uint64_t be) { return a<be&&b<ae; }
static bool add_free(uint64_t base,uint64_t end) {
    if(base>=end)return true;
    uint64_t fragments[14];size_t n=2;fragments[0]=base;fragments[1]=end;
    for(size_t r=0;r<6;r++)if(overlap(base,end,reserved_base[r],reserved_end[r])) {
        uint64_t lo=reserved_base[r]>base?reserved_base[r]:base, hi=reserved_end[r]<end?reserved_end[r]:end;
        size_t i=0;while(i+1<n&&!(fragments[i]<=lo&&lo<=fragments[i+1]))i+=2;
        if(i+1<n){if(hi<=fragments[i]||lo>=fragments[i+1])continue;
            if(lo==fragments[i]&&hi==fragments[i+1]){for(size_t j=i;j+2<n;j++)fragments[j]=fragments[j+2];n-=2;}
            else if(lo==fragments[i])fragments[i]=hi;
            else if(hi==fragments[i+1])fragments[i+1]=lo;
            else { if(n+2>14)return false; fragments[n]=hi;fragments[n+1]=fragments[i+1];fragments[i+1]=lo;n+=2; }
        }
    }
    for(size_t i=0;i+1<n;i+=2)if(fragments[i]<fragments[i+1]) {
        if(free_count==256)return false; free_ranges[free_count++]=(struct range){fragments[i],fragments[i+1],fragments[i]};
    }
    return true;
}

bool memory_init(const struct boot_info *info) {
    if(!info||!info->memory_map||info->descriptor_size<40||info->descriptor_size>4096||
       !info->memory_map_size||info->memory_map_size%info->descriptor_size)return false;
    free_count=current=0;
    uint64_t bases[6]={info->memory_map,info->fdt,info->kernel_base,info->site_base,info->identity_base,(uintptr_t)info};
    uint64_t sizes[6]={info->memory_map_size,info->fdt_size,info->kernel_size,info->site_size,info->identity_size,sizeof(*info)};
    for(size_t i=0;i<6;i++) { if(bases[i]>UINT64_MAX-sizes[i])return false; reserved_base[i]=bases[i];reserved_end[i]=bases[i]+sizes[i]; }
    const uint8_t *map=(const uint8_t *)(uintptr_t)info->memory_map;
    size_t count=(size_t)(info->memory_map_size/info->descriptor_size);
    for(size_t i=0;i<count;i++) {
        struct descriptor d; const uint8_t *p=map+i*info->descriptor_size;
        d.type=*(const uint32_t *)p; d.pad=0; d.physical=*(const uint64_t *)(p+8); d.pages=*(const uint64_t *)(p+24);
        if(d.pages>UINT64_MAX/4096||d.physical>UINT64_MAX-d.pages*4096)return false;
        /* LoaderCode/Data can contain the live boot image and stack; keep them reserved. */
        if(d.type==3||d.type==4||d.type==7)
            if(!add_free(d.physical,d.physical+d.pages*4096))return false;
    }
    return free_count!=0;
}

void *memory_alloc(size_t size,size_t alignment) {
    if(!size||!alignment||(alignment&(alignment-1)))return NULL;
    for(size_t i=current;i<free_count;i++) {
        struct range *r=&free_ranges[i]; uint64_t at=(r->next+alignment-1)&~((uint64_t)alignment-1);
        if(at<r->next||at>r->end||size>r->end-at)continue;
        r->next=at+size;current=i;return (void *)(uintptr_t)at;
    }
    return NULL;
}

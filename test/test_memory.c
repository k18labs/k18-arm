#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "platform.h"

struct descriptor { uint32_t type, pad; uint64_t physical, virtual, pages, attributes; };
_Static_assert(sizeof(struct descriptor)==40,"UEFI descriptor fixture");
_Alignas(4096) static uint8_t arena[8192];

int main(void) {
    struct boot_info *info=(struct boot_info *)(void *)(arena+0x100);
    struct descriptor *map=(struct descriptor *)(void *)(arena+0x800);
    memset(arena,0,sizeof(arena));
    map[0]=(struct descriptor){.type=7,.physical=(uintptr_t)arena,.pages=2};
    map[1]=(struct descriptor){.type=1,.physical=0x10000000,.pages=2};
    map[2]=(struct descriptor){.type=2,.physical=0x20000000,.pages=2};
    map[3]=(struct descriptor){.type=4,.physical=0x30000000,.pages=1};
    info->memory_map=(uintptr_t)map;
    info->memory_map_size=4*sizeof(*map);
    info->descriptor_size=sizeof(*map);

    assert(memory_init(info));
    bool saw_boot_services=false;
    for(size_t i=0;i<8;i++) {
        void *p=memory_alloc(4096,4096);
        if(!p)break;
        uintptr_t a=(uintptr_t)p;
        assert(!(a<info->memory_map+info->memory_map_size && info->memory_map<a+4096));
        assert(!(a<(uintptr_t)info+sizeof(*info) && (uintptr_t)info<a+4096));
        assert(!(a>=0x10000000&&a<0x10002000)); /* LoaderCode */
        assert(!(a>=0x20000000&&a<0x20002000)); /* LoaderData */
        if(a==0x30000000)saw_boot_services=true;
    }
    assert(saw_boot_services);
    puts("allocator excludes loader and live handoff pages");
    return 0;
}

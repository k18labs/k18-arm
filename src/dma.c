#include <stddef.h>
#include <stdint.h>

#include "dma.h"
#include "platform.h"

#ifdef K18_VIRTIO_HOST_TEST
extern void *virtio_test_dma_alloc(size_t bytes, size_t alignment);
extern size_t virtio_test_cache_line_size(void);
extern void virtio_test_dma_clean(const void *address, size_t bytes);
extern void virtio_test_dma_invalidate(const void *address, size_t bytes);
extern void virtio_test_dmb(void);
#endif

void *dma_alloc(size_t bytes, size_t alignment) {
#ifdef K18_VIRTIO_HOST_TEST
    return virtio_test_dma_alloc(bytes, alignment);
#else
    return memory_alloc(bytes, alignment);
#endif
}

size_t dma_cache_line_size(void) {
#ifdef K18_VIRTIO_HOST_TEST
    size_t line=virtio_test_cache_line_size();
#else
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    unsigned shift = (unsigned)((ctr >> 16) & 15);
    size_t line=(size_t)4<<shift;
#endif
    return line;
}

void *dma_alloc_cache_isolated(size_t bytes) {
    size_t line=dma_cache_line_size();
    if(!bytes||line<16||line>256||bytes>SIZE_MAX-(line-1))return NULL;
    size_t padded=(bytes+line-1)&~(line-1);
    return dma_alloc(padded,line);
}

uint64_t dma_address(const void *address) {
    /* The kernel currently uses identity mappings for all DMA-capable RAM. */
    return (uint64_t)(uintptr_t)address;
}

static void cache_range(const void *address, size_t bytes, unsigned operation) {
    if (!address || !bytes) return;
#ifdef K18_VIRTIO_HOST_TEST
    if (operation == 0) virtio_test_dma_clean(address, bytes);
    else virtio_test_dma_invalidate(address, bytes);
#else
    size_t line = dma_cache_line_size();
    uintptr_t start = (uintptr_t)address & ~(uintptr_t)(line - 1);
    uintptr_t end = ((uintptr_t)address + bytes + line - 1) & ~(uintptr_t)(line - 1);
    for (uintptr_t p = start; p < end; p += line) {
        if (operation == 0) __asm__ volatile("dc cvac, %0" :: "r"(p) : "memory");
        else if (operation == 1) __asm__ volatile("dc ivac, %0" :: "r"(p) : "memory");
        else __asm__ volatile("dc civac, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb osh" ::: "memory");
#endif
}

void dma_clean(const void *address, size_t bytes) { cache_range(address, bytes, 0); }
void dma_invalidate(const void *address, size_t bytes) { cache_range(address, bytes, 1); }
void dma_clean_invalidate(const void *address, size_t bytes) { cache_range(address, bytes, 2); }

void dma_write_barrier(void) {
#ifdef K18_VIRTIO_HOST_TEST
    virtio_test_dmb();
#else
    __asm__ volatile("dmb oshst" ::: "memory");
#endif
}

void dma_read_barrier(void) {
#ifdef K18_VIRTIO_HOST_TEST
    virtio_test_dmb();
#else
    __asm__ volatile("dmb oshld" ::: "memory");
#endif
}

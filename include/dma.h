#ifndef K18_DMA_H
#define K18_DMA_H

#include <stddef.h>
#include <stdint.h>

void *dma_alloc(size_t bytes, size_t alignment);
void *dma_alloc_cache_isolated(size_t bytes);
size_t dma_cache_line_size(void);
uint64_t dma_address(const void *address);
void dma_clean(const void *address, size_t bytes);
void dma_invalidate(const void *address, size_t bytes);
void dma_clean_invalidate(const void *address, size_t bytes);
void dma_write_barrier(void);
void dma_read_barrier(void);

#endif

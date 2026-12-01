#ifndef K18_VIRTIO_H
#define K18_VIRTIO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "frame.h"
#include "platform.h"

#define VIRTIO_MMIO_MAGIC UINT32_C(0x74726976)
#define VIRTIO_DEVICE_NET UINT32_C(1)
#define VIRTIO_F_VERSION_1 (UINT64_C(1) << 32)
#define VIRTIO_NET_F_MAC (UINT64_C(1) << 5)
#define VIRTIO_NET_F_MRG_RXBUF (UINT64_C(1) << 15)

bool virtio_net_init(const struct platform_device *device);
bool virtio_net_mac(uint8_t mac[6]);
bool virtio_rx(struct frame *frame);
bool virtio_tx(const struct frame *frame);
unsigned virtio_net_last_error(void);
unsigned virtio_net_last_value(void);

#ifdef K18_VIRTIO_HOST_TEST
uint32_t virtio_test_mmio_read32(uint64_t base, uint32_t offset);
uint8_t virtio_test_mmio_read8(uint64_t base, uint32_t offset);
void virtio_test_mmio_write32(uint64_t base, uint32_t offset, uint32_t value);
void *virtio_test_dma_alloc(size_t bytes, size_t alignment);
void virtio_test_dma_clean(const void *address, size_t bytes);
void virtio_test_dma_invalidate(const void *address, size_t bytes);
void virtio_test_dmb(void);
#endif

#endif

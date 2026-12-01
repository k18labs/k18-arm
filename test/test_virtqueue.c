#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "virtio.h"

enum {
    REG_MAGIC = 0x000, REG_VERSION = 0x004, REG_DEVICE_ID = 0x008,
    REG_DEVICE_FEATURES = 0x010, REG_DEVICE_FEATURES_SEL = 0x014,
    REG_DRIVER_FEATURES = 0x020, REG_DRIVER_FEATURES_SEL = 0x024,
    REG_QUEUE_SEL = 0x030, REG_QUEUE_NUM_MAX = 0x034,
    REG_QUEUE_NUM = 0x038, REG_QUEUE_READY = 0x044,
    REG_QUEUE_NOTIFY = 0x050, REG_STATUS = 0x070,
    REG_QUEUE_DESC_LOW = 0x080, REG_QUEUE_DESC_HIGH = 0x084,
    REG_QUEUE_AVAIL_LOW = 0x090, REG_QUEUE_AVAIL_HIGH = 0x094,
    REG_QUEUE_USED_LOW = 0x0a0, REG_QUEUE_USED_HIGH = 0x0a4,
    REG_CONFIG = 0x100, QUEUE_COUNT = 2, QSIZE = 4,
};
enum { STATUS_ACK = 1, STATUS_DRIVER = 2, STATUS_DRIVER_OK = 4,
       STATUS_FEATURES_OK = 8, STATUS_FAILED = 128 };
enum { DESC_F_WRITE = 2, NET_HDR_SIZE = 12, PACKET_MAX = 1518 };

struct desc { uint64_t addr; uint32_t len; uint16_t flags, next; };
struct used_elem { uint32_t id, len; };
struct avail_area { uint16_t flags, idx, ring[QSIZE]; };
struct used_area { uint16_t flags, idx; struct used_elem ring[QSIZE]; };
struct fake_queue {
    uint32_t size, ready;
    uint64_t desc, avail, used;
};
struct fake_device {
    uint64_t base;
    uint32_t feature_sel, driver_feature_sel, queue_sel, status;
    uint32_t device_id, queue_max, reject_features;
    uint64_t features, driver_features;
    uint8_t mac[6];
    struct fake_queue queue[QUEUE_COUNT];
    unsigned notifications, resets;
};
static struct fake_device fake;
static uint8_t dma_pool[128 * 1024] __attribute__((aligned(4096)));
static size_t dma_used;

uint32_t virtio_test_mmio_read32(uint64_t base, uint32_t offset) {
    if (base != fake.base) return 0;
    switch (offset) {
    case REG_MAGIC: return VIRTIO_MMIO_MAGIC;
    case REG_VERSION: return 2;
    case REG_DEVICE_ID: return fake.device_id;
    case REG_DEVICE_FEATURES:
        return (uint32_t)(fake.features >> (fake.feature_sel * 32));
    case REG_QUEUE_NUM_MAX: return fake.queue_max;
    case REG_QUEUE_NUM: return fake.queue[fake.queue_sel].size;
    case REG_QUEUE_READY: return fake.queue[fake.queue_sel].ready;
    case REG_STATUS: return fake.status;
    case REG_CONFIG: return 0;
    default:
        for (unsigned i = 0; i < QUEUE_COUNT; ++i) {
            struct fake_queue *q = &fake.queue[i];
            switch (offset) {
            case REG_QUEUE_DESC_LOW: return (uint32_t)q->desc;
            case REG_QUEUE_DESC_HIGH: return (uint32_t)(q->desc >> 32);
            case REG_QUEUE_AVAIL_LOW: return (uint32_t)q->avail;
            case REG_QUEUE_AVAIL_HIGH: return (uint32_t)(q->avail >> 32);
            case REG_QUEUE_USED_LOW: return (uint32_t)q->used;
            case REG_QUEUE_USED_HIGH: return (uint32_t)(q->used >> 32);
            default: break;
            }
        }
        return 0;
    }
}

uint8_t virtio_test_mmio_read8(uint64_t base, uint32_t offset) {
    if (base != fake.base || offset < REG_CONFIG || offset >= REG_CONFIG + 6) return 0;
    return fake.mac[offset - REG_CONFIG];
}

void virtio_test_mmio_write32(uint64_t base, uint32_t offset, uint32_t value) {
    assert(base == fake.base);
    switch (offset) {
    case REG_DEVICE_FEATURES_SEL: fake.feature_sel = value; break;
    case REG_DRIVER_FEATURES_SEL: fake.driver_feature_sel = value; break;
    case REG_DRIVER_FEATURES:
        if (fake.driver_feature_sel == 0)
            fake.driver_features = (fake.driver_features & UINT64_C(0xffffffff00000000)) | value;
        else
            fake.driver_features = (fake.driver_features & UINT64_C(0xffffffff)) | ((uint64_t)value << 32);
        break;
    case REG_QUEUE_SEL: fake.queue_sel = value; break;
    case REG_QUEUE_NUM: fake.queue[fake.queue_sel].size = value; break;
    case REG_QUEUE_READY: fake.queue[fake.queue_sel].ready = value; break;
    case REG_QUEUE_DESC_LOW: fake.queue[fake.queue_sel].desc = (fake.queue[fake.queue_sel].desc & UINT64_C(0xffffffff00000000)) | value; break;
    case REG_QUEUE_DESC_HIGH: fake.queue[fake.queue_sel].desc = (fake.queue[fake.queue_sel].desc & UINT64_C(0xffffffff)) | ((uint64_t)value << 32); break;
    case REG_QUEUE_AVAIL_LOW: fake.queue[fake.queue_sel].avail = (fake.queue[fake.queue_sel].avail & UINT64_C(0xffffffff00000000)) | value; break;
    case REG_QUEUE_AVAIL_HIGH: fake.queue[fake.queue_sel].avail = (fake.queue[fake.queue_sel].avail & UINT64_C(0xffffffff)) | ((uint64_t)value << 32); break;
    case REG_QUEUE_USED_LOW: fake.queue[fake.queue_sel].used = (fake.queue[fake.queue_sel].used & UINT64_C(0xffffffff00000000)) | value; break;
    case REG_QUEUE_USED_HIGH: fake.queue[fake.queue_sel].used = (fake.queue[fake.queue_sel].used & UINT64_C(0xffffffff)) | ((uint64_t)value << 32); break;
    case REG_QUEUE_NOTIFY: fake.notifications++; break;
    case REG_STATUS:
        if (!value) { fake.status = 0; fake.resets++; }
        else { fake.status = value; if (fake.reject_features) fake.status &= ~STATUS_FEATURES_OK; }
        break;
    default: break;
    }
}

void *virtio_test_dma_alloc(size_t bytes, size_t alignment) {
    size_t at = (dma_used + alignment - 1) & ~(alignment - 1);
    if (!alignment || (alignment & (alignment - 1)) || at > sizeof(dma_pool) || bytes > sizeof(dma_pool) - at) return NULL;
    dma_used = at + bytes;
    memset(dma_pool + at, 0, bytes);
    return dma_pool + at;
}
void virtio_test_dma_clean(const void *address, size_t bytes) { (void)address; (void)bytes; }
void virtio_test_dma_invalidate(const void *address, size_t bytes) { (void)address; (void)bytes; }
void virtio_test_dmb(void) {}

static void fake_reset(void) {
    memset(&fake, 0, sizeof(fake));
    fake.base = UINT64_C(0x10000000);
    fake.device_id = VIRTIO_DEVICE_NET;
    fake.queue_max = QSIZE;
    fake.features = VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC | VIRTIO_NET_F_MRG_RXBUF | 1;
    const uint8_t mac[6] = {0x52, 0x54, 0, 0x12, 0x34, 0x56};
    memcpy(fake.mac, mac, sizeof(mac));
    dma_used = 0;
}

static struct platform_device candidate(void) {
    return (struct platform_device){fake.base, 0x200, 0};
}

static struct desc *desc_for(unsigned q) { return (struct desc *)(uintptr_t)fake.queue[q].desc; }
static struct avail_area *avail_for(unsigned q) { return (struct avail_area *)(uintptr_t)fake.queue[q].avail; }
static struct used_area *used_for(unsigned q) { return (struct used_area *)(uintptr_t)fake.queue[q].used; }

static void complete_tx(uint16_t id) {
    struct used_area *used = used_for(1);
    used->ring[used->idx % QSIZE] = (struct used_elem){id, 0};
    used->idx++;
}

static void test_probe_and_feature_policy(void) {
    fake_reset();
    struct platform_device d = candidate();
    d.base++;
    assert(!virtio_net_init(&d));
    d = candidate();
    fake.device_id = 2;
    unsigned resets = fake.resets;
    assert(!virtio_net_init(&d));
    assert(fake.resets == resets); /* non-network candidate is ignored */
    fake.device_id = VIRTIO_DEVICE_NET;
    fake.features &= ~VIRTIO_F_VERSION_1;
    assert(!virtio_net_init(&d));
    assert(fake.status == 0);
    fake_reset(); d = candidate(); fake.reject_features = 1;
    assert(!virtio_net_init(&d));
    assert(fake.status == 0);
    fake_reset(); d = candidate(); fake.queue_max = 0;
    assert(!virtio_net_init(&d));
    assert(fake.status == 0);

    fake_reset(); d = candidate();
    assert(virtio_net_init(&d));
    assert(fake.driver_features == (VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC | VIRTIO_NET_F_MRG_RXBUF));
    assert(fake.status & STATUS_DRIVER_OK);
    uint8_t mac[6];
    assert(virtio_net_mac(mac));
    assert(memcmp(mac, fake.mac, sizeof(mac)) == 0);
}

static void test_tx_wrap_and_descriptor_ownership(void) {
    uint8_t bytes[64];
    memset(bytes, 0xa5, sizeof(bytes));
    struct frame frame = {bytes, sizeof(bytes), sizeof(bytes)};
    for (unsigned i = 0; i < QSIZE; ++i) assert(virtio_tx(&frame));
    assert(!virtio_tx(&frame)); /* all four descriptors are device-owned */
    struct desc *desc = desc_for(1);
    for (unsigned i = 0; i < QSIZE; ++i) {
        assert(desc[i].flags == 0);
        assert(desc[i].len == NET_HDR_SIZE + sizeof(bytes));
        assert(memcmp((const void *)(uintptr_t)desc[i].addr + NET_HDR_SIZE, bytes, sizeof(bytes)) == 0);
    }
    complete_tx(0); complete_tx(1);
    assert(virtio_tx(&frame)); assert(virtio_tx(&frame));
    assert(avail_for(1)->idx == 6);
    assert(avail_for(1)->ring[4 % QSIZE] == 0);
    assert(avail_for(1)->ring[5 % QSIZE] == 1);
    assert(!virtio_tx(&frame));
    complete_tx(2); complete_tx(3); complete_tx(0); complete_tx(1);
    assert(virtio_tx(&frame));
    assert(avail_for(1)->idx == 7);
    assert(avail_for(1)->ring[6 % QSIZE] == 0);
}

static void test_rx_ownership_and_repost(void) {
    struct desc *desc = desc_for(0);
    assert(desc[1].flags == DESC_F_WRITE);
    assert(desc[1].len >= NET_HDR_SIZE + 64);
    uint8_t *buffer = (uint8_t *)(uintptr_t)desc[1].addr;
    memset(buffer, 0, NET_HDR_SIZE);
    buffer[10] = 1; /* single-buffer mergeable header */
    for (unsigned i = 0; i < 60; ++i) buffer[NET_HDR_SIZE + i] = (uint8_t)i;
    struct used_area *used = used_for(0);
    used->ring[used->idx % QSIZE] = (struct used_elem){1, NET_HDR_SIZE + 60};
    used->idx++;
    struct frame frame = {0};
    assert(virtio_rx(&frame));
    assert(frame.data == buffer + NET_HDR_SIZE && frame.len == 60 && frame.capacity >= 60);
    for (unsigned i = 0; i < frame.len; ++i) assert(frame.data[i] == (uint8_t)i);
    uint16_t posted = avail_for(0)->idx;
    assert(!virtio_rx(&frame));
    assert(avail_for(0)->idx == (uint16_t)(posted + 1));
    assert(avail_for(0)->ring[(posted) % QSIZE] == 1);
}

static void test_malformed_used_ring_fails_closed(void) {
    struct used_area *used = used_for(1);
    used->idx = (uint16_t)(used->idx + QSIZE + 1);
    uint8_t bytes[64] = {0};
    struct frame frame = {bytes, sizeof(bytes), sizeof(bytes)};
    assert(!virtio_tx(&frame));
    assert(fake.status == 0);
    assert(!virtio_net_mac(bytes));
}

int main(void) {
    test_probe_and_feature_policy();
    test_tx_wrap_and_descriptor_ownership();
    test_rx_ownership_and_repost();
    test_malformed_used_ring_fails_closed();
    puts("virtio-mmio fake-register and queue tests passed");
    return 0;
}

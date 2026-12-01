#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dma.h"
#include "virtio.h"

#ifndef K18_VIRTIO_HOST_TEST
static uint32_t mmio_read32(uint64_t base, uint32_t offset) {
    return *(volatile uint32_t *)(uintptr_t)(base + offset);
}
static uint8_t mmio_read8(uint64_t base, uint32_t offset) {
    return *(volatile uint8_t *)(uintptr_t)(base + offset);
}
static void mmio_write32(uint64_t base, uint32_t offset, uint32_t value) {
    *(volatile uint32_t *)(uintptr_t)(base + offset) = value;
}
#else
static uint32_t mmio_read32(uint64_t base, uint32_t offset) {
    return virtio_test_mmio_read32(base, offset);
}
static uint8_t mmio_read8(uint64_t base, uint32_t offset) {
    return virtio_test_mmio_read8(base, offset);
}
static void mmio_write32(uint64_t base, uint32_t offset, uint32_t value) {
    virtio_test_mmio_write32(base, offset, value);
}
#endif

enum {
    MMIO_MAGIC=0x000, MMIO_VERSION=0x004, MMIO_DEVICE_ID=0x008,
    MMIO_DEVICE_FEATURES=0x010, MMIO_DEVICE_FEATURES_SEL=0x014,
    MMIO_DRIVER_FEATURES=0x020, MMIO_DRIVER_FEATURES_SEL=0x024,
    MMIO_QUEUE_SEL=0x030, MMIO_QUEUE_NUM_MAX=0x034,
    MMIO_QUEUE_NUM=0x038, MMIO_QUEUE_READY=0x044,
    MMIO_QUEUE_NOTIFY=0x050, MMIO_STATUS=0x070,
    MMIO_QUEUE_DESC_LOW=0x080, MMIO_QUEUE_DESC_HIGH=0x084,
    MMIO_QUEUE_AVAIL_LOW=0x090, MMIO_QUEUE_AVAIL_HIGH=0x094,
    MMIO_QUEUE_USED_LOW=0x0a0, MMIO_QUEUE_USED_HIGH=0x0a4,
    MMIO_CONFIG_GENERATION=0x0fc, MMIO_CONFIG=0x100, MMIO_STATUS_NEEDS_RESET=64,
    STATUS_ACK=1, STATUS_DRIVER=2, STATUS_DRIVER_OK=4,
    STATUS_FEATURES_OK=8, STATUS_FAILED=128,
    RX_QUEUE=0, TX_QUEUE=1, QUEUE_MAX=8,
    RX_BUFFER_BYTES=2048, TX_BUFFER_BYTES=2048,
    NET_HEADER_BYTES=12, ETHERNET_MIN_BYTES=14, ETHERNET_MAX_BYTES=1518,
    DESC_F_WRITE=2,
};

struct virtq_desc { uint64_t addr; uint32_t len; uint16_t flags, next; };
struct virtq_used_elem { uint32_t id, len; };
struct virtq_avail { uint16_t flags, idx; uint16_t ring[]; };
struct virtq_used { uint16_t flags, idx; struct virtq_used_elem ring[]; };
_Static_assert(sizeof(struct virtq_desc)==16,"virtqueue descriptor layout");
_Static_assert(sizeof(struct virtq_used_elem)==8,"virtqueue used element layout");
_Static_assert(RX_BUFFER_BYTES%256==0&&TX_BUFFER_BYTES%256==0,"packet buffers must isolate supported cache lines");

struct virtqueue {
    uint16_t size, next_avail, last_used;
    struct virtq_desc *desc;
    struct virtq_avail *avail;
    struct virtq_used *used;
    bool *posted;
    bool *busy;
};
struct net_device {
    uint64_t base;
    bool online, mergeable_rx;
    struct virtqueue rx, tx;
    uint8_t *rx_buffers, *tx_buffers;
    uint8_t mac[6];
    int held_rx;
};
static struct net_device net;
static unsigned last_value;
static unsigned queue_error;

static void bytes_zero(void *memory, size_t bytes) {
    uint8_t *p=memory;while(bytes--)*p++=0;
}
static void bytes_copy(void *destination,const void *source,size_t bytes) {
    uint8_t *d=destination;const uint8_t *s=source;while(bytes--)*d++=*s++;
}
#ifdef K18_VIRTIO_HOST_TEST
void virtio_test_reset_driver(void) {
    bytes_zero(&net, sizeof(net));
    net.held_rx=-1;last_value=0;queue_error=0;
}
#endif
static uint16_t avail_ring_bytes(uint16_t size) { return (uint16_t)(4+2*size); }
static uint16_t used_ring_bytes(uint16_t size) { return (uint16_t)(4+8*size); }

static bool queue_alloc(struct virtqueue *q,uint16_t size,bool receive) {
    size_t bytes_desc=(size_t)size*sizeof(*q->desc);
    q->desc=dma_alloc(bytes_desc,16);
    q->avail=dma_alloc(avail_ring_bytes(size),2);
    q->used=dma_alloc_cache_isolated(used_ring_bytes(size));
    q->posted=dma_alloc(size*sizeof(bool),16);
    q->busy=dma_alloc(size*sizeof(bool),16);
    if(!q->desc||!q->avail||!q->used||!q->posted||!q->busy)return false;
    bytes_zero(q->desc,bytes_desc);bytes_zero(q->avail,avail_ring_bytes(size));
    bytes_zero(q->used,used_ring_bytes(size));bytes_zero(q->posted,size*sizeof(bool));
    bytes_zero(q->busy,size*sizeof(bool));q->size=size;q->next_avail=0;q->last_used=0;
    dma_clean_invalidate(q->desc,bytes_desc);
    dma_clean_invalidate(q->avail,avail_ring_bytes(size));
    dma_clean_invalidate(q->used,used_ring_bytes(size));
    dma_write_barrier();
    (void)receive;
    return true;
}

static bool publish(struct virtqueue *q,uint16_t id,uint32_t queue_index,bool notify) {
    if(id>=q->size)return false;
    uint16_t slot=(uint16_t)(q->next_avail&(q->size-1));
    q->avail->ring[slot]=id;
    dma_clean(&q->avail->ring[slot],sizeof(q->avail->ring[slot]));
    dma_write_barrier();
    q->next_avail++;
    q->avail->idx=q->next_avail;
    dma_clean(&q->avail->idx,sizeof(q->avail->idx));
    dma_write_barrier();
    if(notify)mmio_write32(net.base,MMIO_QUEUE_NOTIFY,queue_index);
    return true;
}

static void queue_address(uint64_t base,uint32_t low_offset,uint32_t high_offset,uint64_t address) {
    mmio_write32(base,low_offset,(uint32_t)address);
    mmio_write32(base,high_offset,(uint32_t)(address>>32));
}

static void reset_device(uint64_t base) {
    mmio_write32(base,MMIO_STATUS,STATUS_FAILED);
    dma_write_barrier();
    mmio_write32(base,MMIO_STATUS,0);
    dma_write_barrier();
    for(unsigned i=0;i<10000;i++)if(mmio_read32(base,MMIO_STATUS)==0)return;
}

static bool fail_device(uint64_t base) {
    reset_device(base);
    net.online=false;net.base=0;net.held_rx=-1;
    return false;
}
static bool init_fail(uint64_t base,unsigned reason) {
    (void)reason;return fail_device(base);
}
static bool healthy_status(uint64_t base,uint32_t required) {
    uint32_t status=mmio_read32(base,MMIO_STATUS);
    if((status&(STATUS_FAILED|MMIO_STATUS_NEEDS_RESET))||(status&required)!=required) {
        last_value=status;return false;
    }
    return true;
}
unsigned virtio_net_last_value(void) { return last_value; }

static uint16_t choose_queue_size(uint32_t maximum) {
    uint16_t n=1;
    while(n<QUEUE_MAX&&((uint32_t)n<<1)<=maximum)n<<=1;
    return n>=4?n:0;
}

static bool read_mac(uint64_t base,uint8_t mac[6]) {
    for(unsigned attempt=0;attempt<4;attempt++) {
        uint32_t before=mmio_read32(base,MMIO_CONFIG_GENERATION);
        for(unsigned i=0;i<6;i++)mac[i]=mmio_read8(base,MMIO_CONFIG+i);
        uint32_t after=mmio_read32(base,MMIO_CONFIG_GENERATION);
        if(before!=after)continue;
        uint8_t any=0;for(unsigned i=0;i<6;i++)any|=mac[i];
        return any!=0&&(mac[0]&1)==0;
    }
    return false;
}

static bool setup_queue(struct virtqueue *q,uint64_t base,uint32_t index,bool receive) {
    mmio_write32(base,MMIO_QUEUE_SEL,index);
    uint32_t maximum=mmio_read32(base,MMIO_QUEUE_NUM_MAX);
    uint16_t size=choose_queue_size(maximum);
    if(!size){queue_error=10;return false;}
    if(mmio_read32(base,MMIO_QUEUE_READY)){queue_error=11;return false;}
    if(!queue_alloc(q,size,receive)){queue_error=12;return false;}
    mmio_write32(base,MMIO_QUEUE_NUM,size);
    queue_address(base,MMIO_QUEUE_DESC_LOW,MMIO_QUEUE_DESC_HIGH,dma_address(q->desc));
    queue_address(base,MMIO_QUEUE_AVAIL_LOW,MMIO_QUEUE_AVAIL_HIGH,dma_address(q->avail));
    queue_address(base,MMIO_QUEUE_USED_LOW,MMIO_QUEUE_USED_HIGH,dma_address(q->used));
    dma_write_barrier();
    mmio_write32(base,MMIO_QUEUE_READY,1);
    if(mmio_read32(base,MMIO_QUEUE_READY)!=1){queue_error=13;return false;}
    return true;
}

static bool post_rx(uint16_t id,bool notify) {
    struct virtqueue *q=&net.rx;
    if(id>=q->size||q->posted[id])return false;
    uint8_t *buffer=net.rx_buffers+(size_t)id*RX_BUFFER_BYTES;
    q->desc[id].addr=dma_address(buffer);
    q->desc[id].len=RX_BUFFER_BYTES;q->desc[id].flags=DESC_F_WRITE;q->desc[id].next=0;
    dma_clean_invalidate(buffer,RX_BUFFER_BYTES);
    dma_clean(&q->desc[id],sizeof(q->desc[id]));dma_write_barrier();
    q->posted[id]=true;
    return publish(q,id,RX_QUEUE,notify);
}

static bool setup_buffers(void) {
    size_t line=dma_cache_line_size();
    net.rx_buffers=dma_alloc((size_t)net.rx.size*RX_BUFFER_BYTES,line);
    net.tx_buffers=dma_alloc((size_t)net.tx.size*TX_BUFFER_BYTES,line);
    if(!net.rx_buffers||!net.tx_buffers)return false;
    bytes_zero(net.rx_buffers,(size_t)net.rx.size*RX_BUFFER_BYTES);
    bytes_zero(net.tx_buffers,(size_t)net.tx.size*TX_BUFFER_BYTES);
    for(uint16_t i=0;i<net.rx.size;i++)if(!post_rx(i,false))return false;
    return true;
}

bool virtio_net_init(const struct platform_device *device) {
    last_value=0;
    if(!device||net.online||!device->base||(device->base&3)||device->size<MMIO_CONFIG+6||
       device->base>UINT64_MAX-device->size)return false;
    uint64_t base=device->base;
    if(mmio_read32(base,MMIO_MAGIC)!=VIRTIO_MMIO_MAGIC)return false;
    if(mmio_read32(base,MMIO_DEVICE_ID)!=VIRTIO_DEVICE_NET)return false;
    net.base=base;net.online=false;net.mergeable_rx=false;net.held_rx=-1;
    reset_device(base);
    if(mmio_read32(base,MMIO_STATUS)!=0||mmio_read32(base,MMIO_VERSION)!=2)return init_fail(base,2);
    mmio_write32(base,MMIO_STATUS,STATUS_ACK);
    mmio_write32(base,MMIO_STATUS,STATUS_ACK|STATUS_DRIVER);
    dma_write_barrier();
    mmio_write32(base,MMIO_DEVICE_FEATURES_SEL,0);
    uint64_t features=mmio_read32(base,MMIO_DEVICE_FEATURES);
    mmio_write32(base,MMIO_DEVICE_FEATURES_SEL,1);
    features|=(uint64_t)mmio_read32(base,MMIO_DEVICE_FEATURES)<<32;
    uint64_t required=VIRTIO_F_VERSION_1|VIRTIO_NET_F_MAC;
    if((features&required)!=required)return init_fail(base,3);
    uint64_t selected=required;
    net.mergeable_rx=(selected&VIRTIO_NET_F_MRG_RXBUF)!=0;
    mmio_write32(base,MMIO_DRIVER_FEATURES_SEL,0);
    mmio_write32(base,MMIO_DRIVER_FEATURES,(uint32_t)selected);
    mmio_write32(base,MMIO_DRIVER_FEATURES_SEL,1);
    mmio_write32(base,MMIO_DRIVER_FEATURES,(uint32_t)(selected>>32));
    mmio_write32(base,MMIO_STATUS,STATUS_ACK|STATUS_DRIVER|STATUS_FEATURES_OK);
    dma_write_barrier();
    if(!healthy_status(base,STATUS_ACK|STATUS_DRIVER|STATUS_FEATURES_OK))return init_fail(base,4);
    if(!read_mac(base,net.mac))return init_fail(base,5);
    if(!setup_queue(&net.rx,base,RX_QUEUE,true))return init_fail(base,queue_error);
    if(!setup_queue(&net.tx,base,TX_QUEUE,false))return init_fail(base,queue_error);
    if(!setup_buffers())return init_fail(base,8);
    mmio_write32(base,MMIO_STATUS,STATUS_ACK|STATUS_DRIVER|STATUS_FEATURES_OK|STATUS_DRIVER_OK);
    dma_write_barrier();
    if(!healthy_status(base,STATUS_ACK|STATUS_DRIVER|STATUS_FEATURES_OK|STATUS_DRIVER_OK))return init_fail(base,9);
    net.online=true;
    dma_write_barrier();mmio_write32(base,MMIO_QUEUE_NOTIFY,RX_QUEUE);
    return true;
}

bool virtio_net_mac(uint8_t mac[6]) {
    if(!net.online||!mac)return false;
    bytes_copy(mac,net.mac,6);return true;
}

static bool runtime_healthy(void) {
    if(healthy_status(net.base,STATUS_DRIVER_OK))return true;
    fail_device(net.base);return false;
}

static bool read_used_index(struct virtqueue *q,uint16_t *device_idx) {
    dma_invalidate(&q->used->idx,sizeof(q->used->idx));
    dma_read_barrier();
    *device_idx=q->used->idx;
    dma_read_barrier();
    return (uint16_t)(*device_idx-q->last_used)<=q->size;
}

static struct virtq_used_elem read_used_elem(struct virtqueue *q,uint16_t index) {
    struct virtq_used_elem *element=&q->used->ring[index&(q->size-1)];
    struct virtq_used_elem result;
    dma_invalidate(element,sizeof(*element));
    dma_read_barrier();
    result=*element;
    return result;
}

static bool reclaim_tx(void) {
    struct virtqueue *q=&net.tx;
    uint16_t device_idx;
    if(!read_used_index(q,&device_idx))return false;
    while(q->last_used!=device_idx) {
        struct virtq_used_elem e=read_used_elem(q,q->last_used);
        if(e.id>=q->size||!q->busy[e.id]||e.len)return false;
        q->last_used++;
        q->busy[e.id]=false;
    }
    return true;
}

bool virtio_tx(const struct frame *frame) {
    if(!net.online||!frame||!frame->data||frame->len<ETHERNET_MIN_BYTES||
       frame->len>ETHERNET_MAX_BYTES||frame->len>frame->capacity)return false;
    if(!runtime_healthy())return false;
    if(!reclaim_tx())return fail_device(net.base);
    struct virtqueue *q=&net.tx;uint16_t id=q->size;
    for(uint16_t i=0;i<q->size;i++)if(!q->busy[i]){id=i;break;}
    if(id==q->size)return false;
    uint8_t *buffer=net.tx_buffers+(size_t)id*TX_BUFFER_BYTES;
    bytes_zero(buffer,NET_HEADER_BYTES);bytes_copy(buffer+NET_HEADER_BYTES,frame->data,frame->len);
    buffer[10]=0;buffer[11]=0;
    q->desc[id].addr=dma_address(buffer);q->desc[id].len=(uint32_t)(NET_HEADER_BYTES+frame->len);
    q->desc[id].flags=0;q->desc[id].next=0;
    dma_clean(buffer,NET_HEADER_BYTES+frame->len);dma_clean(&q->desc[id],sizeof(q->desc[id]));
    dma_write_barrier();q->busy[id]=true;
    if(!publish(q,id,TX_QUEUE,true)){q->busy[id]=false;return fail_device(net.base);}
    return true;
}

bool virtio_rx(struct frame *frame) {
    if(!net.online||!frame)return false;
    if(!runtime_healthy())return false;
    struct virtqueue *q=&net.rx;
    uint16_t device_idx;
    if(!read_used_index(q,&device_idx)){last_value=device_idx;return fail_device(net.base);}
    if(q->last_used==device_idx) {
        if(net.held_rx>=0) {
            uint16_t old=(uint16_t)net.held_rx;net.held_rx=-1;
            if(!post_rx(old,true))return fail_device(net.base);
        }
        return false;
    }
    struct virtq_used_elem e=read_used_elem(q,q->last_used);
    if(e.id>=q->size||!q->posted[e.id]||e.len<NET_HEADER_BYTES||e.len>RX_BUFFER_BYTES) {
        last_value=e.len;return fail_device(net.base);
    }
    uint8_t *buffer=net.rx_buffers+(size_t)e.id*RX_BUFFER_BYTES;
    dma_invalidate(buffer,e.len);dma_read_barrier();
    if(buffer[0]||buffer[1]){last_value=1;return fail_device(net.base);}
    if(buffer[10]>1||buffer[11]||(net.mergeable_rx&&!buffer[10])){
        last_value=(!buffer[10]&&!buffer[11])?2:3;
        return fail_device(net.base);
    }
    q->last_used++;
    int previous=net.held_rx;
    q->posted[e.id]=false;
    /* Validate this completion before recycling the previous frame: a duplicate
       completion for that held descriptor must still observe posted=false. */
    if(previous>=0) {
        uint16_t old=(uint16_t)previous;
        if(!post_rx(old,true))return fail_device(net.base);
    }
    net.held_rx=(int)e.id;
    frame->data=buffer+NET_HEADER_BYTES;frame->capacity=RX_BUFFER_BYTES-NET_HEADER_BYTES;
    frame->len=e.len-NET_HEADER_BYTES;
    if(frame->len<ETHERNET_MIN_BYTES||frame->len>ETHERNET_MAX_BYTES){last_value=frame->len;return fail_device(net.base);}
    return true;
}

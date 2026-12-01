#ifndef K18_FRAME_H
#define K18_FRAME_H

#include <stddef.h>
#include <stdint.h>

/* RX data remains valid until the next virtio_rx call. */
struct frame {
    uint8_t *data;
    size_t capacity;
    size_t len;
};

#endif

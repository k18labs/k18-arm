#ifndef K18_KERNEL_PACK_H
#define K18_KERNEL_PACK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define K18_KERNEL_PACK_HEADER_SIZE 16u
#define K18_KERNEL_MAX_SIZE (64u * 1024u * 1024u)

/* Decode the version-1 K18Z envelope produced by tools/kernel_pack.py.
 * Raw DEFLATE stored, fixed-Huffman, and dynamic-Huffman blocks are supported.
 * The input must contain exactly one stream, with no trailing bytes. */
bool k18_kernel_unpack(const uint8_t *packed, size_t packed_size,
                       uint8_t *output, size_t output_capacity,
                       size_t *output_size);

#endif

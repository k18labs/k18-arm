#include "kernel_pack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int read_file(const char *path, uint8_t **data, size_t *size)
{
    FILE *file = fopen(path, "rb");
    if (!file) return 0;
    if (fseek(file, 0, SEEK_END) || ftell(file) < 0) { fclose(file); return 0; }
    long length = ftell(file);
    if (fseek(file, 0, SEEK_SET)) { fclose(file); return 0; }
    *data = malloc((size_t)length ? (size_t)length : 1);
    if (!*data) { fclose(file); return 0; }
    *size = (size_t)length;
    int ok = fread(*data, 1, *size, file) == *size;
    fclose(file);
    return ok;
}

static void put32(uint8_t *p, uint32_t n)
{
    p[0] = (uint8_t)n;
    p[1] = (uint8_t)(n >> 8);
    p[2] = (uint8_t)(n >> 16);
    p[3] = (uint8_t)(n >> 24);
}

static int expect_reject(const uint8_t *blob, size_t blob_size, uint8_t *output,
                         size_t capacity)
{
    size_t output_size = 123;
    return !k18_kernel_unpack(blob, blob_size, output, capacity, &output_size) &&
           output_size == 0;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s packed.k18z original.elf\n", argv[0]);
        return 2;
    }
    uint8_t *packed = NULL, *original = NULL;
    size_t packed_size = 0, original_size = 0;
    if (!read_file(argv[1], &packed, &packed_size) ||
        !read_file(argv[2], &original, &original_size)) {
        fprintf(stderr, "could not read test inputs\n");
        free(packed); free(original);
        return 2;
    }
    uint8_t *output = malloc(original_size ? original_size : 1);
    uint8_t *mutated = malloc(packed_size ? packed_size + 1 : 1);
    if (!output || !mutated) {
        fprintf(stderr, "allocation failure\n");
        free(packed); free(original); free(output); free(mutated);
        return 2;
    }

    size_t output_size = 0;
    int ok = k18_kernel_unpack(packed, packed_size, output, original_size, &output_size) &&
             output_size == original_size && !memcmp(output, original, original_size);
    if (!ok) fprintf(stderr, "valid Python-produced envelope failed to decode\n");

    /* A small independently constructed stored-block envelope exercises BTYPE=0. */
    uint8_t stored[24] = {
        'K','1','8','Z', 1,0,0,0, 3,0,0,0, 0xc2,0x41,0x24,0x35,
        0x01, 0x03,0x00, 0xfc,0xff, 'a','b','c'
    };
    uint8_t stored_output[3] = {0};
    size_t stored_size = 0;
    if (!k18_kernel_unpack(stored, sizeof(stored), stored_output,
                           sizeof(stored_output), &stored_size) ||
        stored_size != 3 || memcmp(stored_output, "abc", 3)) {
        fprintf(stderr, "valid stored DEFLATE block failed to decode\n");
        ok = 0;
    }

#define REJECT(label, size, capacity) do { \
    if (!expect_reject(mutated, (size), output, (capacity))) { \
        fprintf(stderr, "accepted malformed input: %s\n", (label)); ok = 0; \
    } \
} while (0)

    memcpy(mutated, packed, packed_size);
    mutated[0] ^= 0x20; REJECT("bad magic", packed_size, original_size);
    memcpy(mutated, packed, packed_size);
    mutated[4] = 2; REJECT("unsupported version", packed_size, original_size);
    memcpy(mutated, packed, packed_size);
    mutated[5] = 1; REJECT("nonzero reserved header", packed_size, original_size);
    memcpy(mutated, packed, packed_size);
    mutated[12] ^= 1; REJECT("bad checksum", packed_size, original_size);
    memcpy(mutated, packed, packed_size);
    put32(mutated + 8, (uint32_t)(original_size - 1));
    REJECT("declared size too small", packed_size, original_size);
    memcpy(mutated, packed, packed_size);
    put32(mutated + 8, (uint32_t)(original_size + 1));
    REJECT("declared size too large", packed_size, original_size);
    memcpy(mutated, packed, packed_size);
    mutated[K18_KERNEL_PACK_HEADER_SIZE] = 0x05; /* BFINAL=1, reserved BTYPE=2. */
    REJECT("unsupported dynamic Huffman block", packed_size, original_size);
    memcpy(mutated, packed, packed_size);
    REJECT("output capacity too small", packed_size, original_size - 1);
    memcpy(mutated, packed, packed_size);
    REJECT("truncated stream", packed_size - 1, original_size);
    memcpy(mutated, packed, packed_size);
    mutated[packed_size] = 0;
    REJECT("trailing bytes", packed_size + 1, original_size);

    /* Valid envelope around a stored block with an invalid one's-complement length. */
    memset(mutated, 0, 21);
    memcpy(mutated, "K18Z", 4); mutated[4] = 1;
    put32(mutated + 8, 1); put32(mutated + 12, 0);
    mutated[16] = 1; /* final, stored block; byte-aligned */
    mutated[17] = 1; mutated[18] = 0;
    mutated[19] = 0; mutated[20] = 0; /* should be 0xfe, 0xff */
    REJECT("invalid stored block length", 21, original_size);

    /* A single-bit change may select an equivalent DEFLATE spelling, but it
     * must never produce different bytes with the stored CRC accepted. Cover
     * envelope fields and representative early, middle, and late stream bytes. */
    size_t mutation_offsets[] = {
        0, 4, 5, 8, 12, 16, 17, 56,
        packed_size / 4, packed_size / 2, (packed_size * 3) / 4, packed_size - 1
    };
    for (size_t j = 0; j < sizeof(mutation_offsets) / sizeof(mutation_offsets[0]); ++j) {
        size_t i = mutation_offsets[j];
        for (unsigned bit = 0; bit < 8; ++bit) {
            memcpy(mutated, packed, packed_size);
            mutated[i] ^= (uint8_t)(1u << bit);
            size_t changed_size = 0;
            if (k18_kernel_unpack(mutated, packed_size, output, original_size, &changed_size) &&
                (changed_size != original_size || memcmp(output, original, original_size))) {
                fprintf(stderr, "single-bit mutation changed accepted output at byte %zu bit %u\n", i, bit);
                ok = 0;
                break;
            }
        }
    }

#undef REJECT
    if (ok) printf("kernel pack C decoder: valid payload and malformed-input checks passed\n");
    free(packed); free(original); free(output); free(mutated);
    return ok ? 0 : 1;
}

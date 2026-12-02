#include "kernel_pack.h"

enum { MAX_CODE_BITS = 15, MAX_SYMBOLS = 288, MAX_DISTANCE = 32768 };

struct bit_reader {
    const uint8_t *data;
    size_t size;
    size_t bit;
};

struct huffman {
    uint16_t count[MAX_CODE_BITS + 1];
    uint16_t first[MAX_CODE_BITS + 1];
    uint16_t first_symbol[MAX_CODE_BITS + 1];
    uint16_t symbols[MAX_SYMBOLS];
};

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static bool read_bits(struct bit_reader *reader, unsigned count, uint32_t *value)
{
    if (count > 24 || reader->bit > reader->size * 8 ||
        count > reader->size * 8 - reader->bit)
        return false;
    uint32_t result = 0;
    for (unsigned i = 0; i < count; ++i, ++reader->bit)
        result |= (uint32_t)((reader->data[reader->bit >> 3] >> (reader->bit & 7)) & 1u) << i;
    *value = result;
    return true;
}

static bool build_huffman(struct huffman *table, const uint8_t *lengths,
                          unsigned symbols, bool allow_empty, bool allow_single)
{
    uint16_t offsets[MAX_CODE_BITS + 1];
    unsigned max_bits = 0;
    for (unsigned i = 0; i <= MAX_CODE_BITS; ++i) {
        table->count[i] = 0;
        table->first[i] = 0;
        table->first_symbol[i] = 0;
    }
    for (unsigned symbol = 0; symbol < symbols; ++symbol) {
        if (lengths[symbol] > MAX_CODE_BITS)
            return false;
        if (lengths[symbol]) {
            ++table->count[lengths[symbol]];
            max_bits = lengths[symbol] > max_bits ? lengths[symbol] : max_bits;
        }
    }

    if (!max_bits)
        return allow_empty;

    int32_t left = 1;
    uint32_t code = 0;
    uint16_t offset = 0;
    for (unsigned bits = 1; bits <= MAX_CODE_BITS; ++bits) {
        left = (left << 1) - table->count[bits];
        if (left < 0)
            return false; /* over-subscribed tree */
        code = (code + table->count[bits - 1]) << 1;
        if (code > UINT16_MAX)
            return false;
        table->first[bits] = (uint16_t)code;
        table->first_symbol[bits] = offset;
        offsets[bits] = offset;
        offset = (uint16_t)(offset + table->count[bits]);
    }
    if (!offset)
        return allow_empty;
    int32_t remaining = 1;
    for (unsigned bits = 1; bits <= max_bits; ++bits)
        remaining = (remaining << 1) - table->count[bits];
    if (remaining && !(allow_single && offset == 1 && max_bits == 1))
        return false; /* incomplete trees are valid only for one one-bit code */
    for (unsigned symbol = 0; symbol < symbols; ++symbol) {
        unsigned bits = lengths[symbol];
        if (bits)
            table->symbols[offsets[bits]++] = (uint16_t)symbol;
    }
    return true;
}

static bool decode_symbol(struct bit_reader *reader, const struct huffman *table,
                          uint16_t *symbol)
{
    uint32_t code = 0;
    for (unsigned bits = 1; bits <= MAX_CODE_BITS; ++bits) {
        uint32_t next;
        if (!read_bits(reader, 1, &next))
            return false;
        code = (code << 1) | next;
        uint32_t first = table->first[bits];
        if (code >= first && code - first < table->count[bits]) {
            *symbol = table->symbols[table->first_symbol[bits] + code - first];
            return true;
        }
    }
    return false;
}

static void fixed_tables(struct huffman *literal, struct huffman *distance,
                         uint8_t literal_lengths[288], uint8_t distance_lengths[32])
{
    for (unsigned i = 0; i <= 143; ++i) literal_lengths[i] = 8;
    for (unsigned i = 144; i <= 255; ++i) literal_lengths[i] = 9;
    for (unsigned i = 256; i <= 279; ++i) literal_lengths[i] = 7;
    for (unsigned i = 280; i <= 287; ++i) literal_lengths[i] = 8;
    for (unsigned i = 0; i < 32; ++i) distance_lengths[i] = 5;
    (void)build_huffman(literal, literal_lengths, 288, false, false);
    (void)build_huffman(distance, distance_lengths, 32, false, false);
}

static bool dynamic_tables(struct bit_reader *reader, struct huffman *literal,
                           struct huffman *distance)
{
    static const uint8_t code_order[19] = {
        16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15
    };
    uint32_t value;
    if (!read_bits(reader, 5, &value)) return false;
    unsigned literal_count = value + 257u;
    if (literal_count > 286u) return false;
    if (!read_bits(reader, 5, &value)) return false;
    unsigned distance_count = value + 1u;
    if (!read_bits(reader, 4, &value)) return false;
    unsigned code_count = value + 4u;

    uint8_t code_lengths[19] = {0};
    for (unsigned i = 0; i < code_count; ++i) {
        if (!read_bits(reader, 3, &value)) return false;
        code_lengths[code_order[i]] = (uint8_t)value;
    }
    struct huffman code_table;
    /* RFC 1951 requires the code-length alphabet to form a complete tree. */
    if (!build_huffman(&code_table, code_lengths, 19, false, false))
        return false;

    uint8_t lengths[286 + 32];
    unsigned total = literal_count + distance_count;
    unsigned position = 0;
    while (position < total) {
        uint16_t symbol;
        if (!decode_symbol(reader, &code_table, &symbol)) return false;
        if (symbol <= 15) {
            lengths[position++] = (uint8_t)symbol;
            continue;
        }

        unsigned repeat;
        uint8_t repeated;
        if (symbol == 16) {
            if (!position || !read_bits(reader, 2, &value)) return false;
            repeat = value + 3u;
            repeated = lengths[position - 1];
        } else if (symbol == 17) {
            if (!read_bits(reader, 3, &value)) return false;
            repeat = value + 3u;
            repeated = 0;
        } else if (symbol == 18) {
            if (!read_bits(reader, 7, &value)) return false;
            repeat = value + 11u;
            repeated = 0;
        } else {
            return false;
        }
        if (repeat > total - position) return false;
        for (unsigned i = 0; i < repeat; ++i)
            lengths[position++] = repeated;
    }

    if (!lengths[256] ||
        !build_huffman(literal, lengths, literal_count, false, true) ||
        !build_huffman(distance, lengths + literal_count, distance_count, true, true))
        return false;
    return true;
}

static bool emit_byte(uint8_t *output, size_t capacity, size_t *written, uint8_t value)
{
    if (*written >= capacity)
        return false;
    output[(*written)++] = value;
    return true;
}

static bool decode_compressed_block(struct bit_reader *reader, uint8_t *output,
                                    size_t capacity, size_t *written,
                                    const struct huffman *literal,
                                    const struct huffman *distance)
{
    static const uint16_t length_base[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static const uint8_t length_extra[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static const uint16_t distance_base[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static const uint8_t distance_extra[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };

    for (;;) {
        uint16_t symbol;
        if (!decode_symbol(reader, literal, &symbol))
            return false;
        if (symbol < 256) {
            if (!emit_byte(output, capacity, written, (uint8_t)symbol))
                return false;
            continue;
        }
        if (symbol == 256)
            return true;
        if (symbol < 257 || symbol > 285)
            return false;

        unsigned li = symbol - 257;
        uint32_t extra = 0;
        if (!read_bits(reader, length_extra[li], &extra))
            return false;
        size_t length = (size_t)length_base[li] + extra;

        uint16_t dsymbol;
        if (!decode_symbol(reader, distance, &dsymbol) || dsymbol >= 30)
            return false;
        if (!read_bits(reader, distance_extra[dsymbol], &extra))
            return false;
        size_t back = (size_t)distance_base[dsymbol] + extra;
        if (!back || back > MAX_DISTANCE || back > *written ||
            length > capacity - *written)
            return false;
        for (size_t i = 0; i < length; ++i) {
            output[*written] = output[*written - back];
            ++*written;
        }
    }
}

static bool decode_deflate(const uint8_t *input, size_t input_size,
                           uint8_t *output, size_t output_capacity, size_t *written)
{
    struct bit_reader reader = { input, input_size, 0 };
    struct huffman literal, distance;
    bool final = false;
    *written = 0;

    while (!final) {
        uint32_t value;
        if (!read_bits(&reader, 1, &value)) return false;
        final = value != 0;
        if (!read_bits(&reader, 2, &value)) return false;
        if (value == 0) {
            /* Stored blocks begin at the next byte boundary. */
            size_t aligned = (reader.bit + 7u) & ~(size_t)7u;
            while (reader.bit < aligned) {
                if (!read_bits(&reader, 1, &value)) return false;
            }
            uint32_t len, nlen;
            if (!read_bits(&reader, 16, &len) || !read_bits(&reader, 16, &nlen) ||
                (len ^ 0xffffu) != nlen || len > output_capacity - *written)
                return false;
            for (uint32_t i = 0; i < len; ++i) {
                if (!read_bits(&reader, 8, &value) ||
                    !emit_byte(output, output_capacity, written, (uint8_t)value))
                    return false;
            }
        } else if (value == 1) {
            uint8_t literal_lengths[288], distance_lengths[32];
            fixed_tables(&literal, &distance, literal_lengths, distance_lengths);
            if (!decode_compressed_block(&reader, output, output_capacity, written,
                                         &literal, &distance))
                return false;
        } else if (value == 2) {
            if (!dynamic_tables(&reader, &literal, &distance) ||
                !decode_compressed_block(&reader, output, output_capacity, written,
                                         &literal, &distance))
                return false;
        } else {
            /* BTYPE 3 is reserved by DEFLATE. */
            return false;
        }
    }

    size_t consumed = (reader.bit + 7u) >> 3;
    if (consumed != input_size)
        return false;
    while (reader.bit < consumed * 8u) {
        uint32_t pad;
        if (!read_bits(&reader, 1, &pad))
            return false;
    }
    return true;
}

static uint32_t crc32_bytes(const uint8_t *data, size_t size)
{
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < size; ++i) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

bool k18_kernel_unpack(const uint8_t *packed, size_t packed_size,
                       uint8_t *output, size_t output_capacity,
                       size_t *output_size)
{
    if (output_size) *output_size = 0;
    if (!packed || !output || !output_size ||
        packed_size <= K18_KERNEL_PACK_HEADER_SIZE || packed_size > K18_KERNEL_MAX_SIZE ||
        packed[0] != 'K' || packed[1] != '1' || packed[2] != '8' || packed[3] != 'Z' ||
        packed[4] != 1 || packed[5] || packed[6] || packed[7])
        return false;

    uint32_t expected_size = get_le32(packed + 8);
    uint32_t expected_crc = get_le32(packed + 12);
    if (!expected_size || expected_size > K18_KERNEL_MAX_SIZE ||
        expected_size > output_capacity)
        return false;

    size_t decoded_size;
    if (!decode_deflate(packed + K18_KERNEL_PACK_HEADER_SIZE,
                        packed_size - K18_KERNEL_PACK_HEADER_SIZE,
                        output, expected_size, &decoded_size) ||
        decoded_size != expected_size || crc32_bytes(output, decoded_size) != expected_crc)
        return false;
    *output_size = decoded_size;
    return true;
}

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "boot_info.h"

enum {
    FDT_BEGIN_NODE = 1,
    FDT_END_NODE = 2,
    FDT_PROP = 3,
    FDT_NOP = 4,
    FDT_END = 9,
    FDT_MAGIC = 0xd00dfeed,
    FDT_V17_HEADER_SIZE = 40,
    PL011_FLAGS = 0x18,
    PL011_TX_FULL = 1 << 5,
};

static const char *volatile boot_message = "K18 ARM boot\r\n";

static uint32_t be32(const uint8_t *value)
{
    return (uint32_t)value[0] << 24 | (uint32_t)value[1] << 16 |
           (uint32_t)value[2] << 8 | value[3];
}

static bool in_bounds(size_t offset, size_t bytes, size_t limit)
{
    return offset <= limit && bytes <= limit - offset;
}

static size_t string_bytes(const uint8_t *value, size_t limit)
{
    for (size_t i = 0; i < limit; ++i)
        if (!value[i])
            return i + 1;
    return 0;
}

static bool string_equal(const uint8_t *value, const char *expected)
{
    while (*value && *value == (uint8_t)*expected) {
        ++value;
        ++expected;
    }
    return *value == (uint8_t)*expected;
}

static bool compatible_pl011(const uint8_t *value, size_t bytes)
{
    while (bytes) {
        size_t length = string_bytes(value, bytes);
        if (!length)
            break;
        if (string_equal(value, "arm,pl011"))
            return true;
        value += length;
        bytes -= length;
    }
    return false;
}

static uint64_t cells(const uint8_t *value, uint32_t count)
{
    return count == 2 ? (uint64_t)be32(value) << 32 | be32(value + 4) : be32(value);
}

/* The reference virt platform exposes PL011 directly under the root bus. */
static uint64_t find_pl011(const uint8_t *fdt, size_t bytes)
{
    if (bytes < FDT_V17_HEADER_SIZE || be32(fdt) != FDT_MAGIC ||
        be32(fdt + 4) != bytes || be32(fdt + 20) < 17 || be32(fdt + 24) > 17)
        return 0;

    size_t structure = be32(fdt + 8), strings = be32(fdt + 12);
    size_t strings_size = be32(fdt + 32), structure_size = be32(fdt + 36);
    if (structure < FDT_V17_HEADER_SIZE || strings < FDT_V17_HEADER_SIZE ||
        (structure & 3) || !in_bounds(structure, structure_size, strings) ||
        !in_bounds(strings, strings_size, bytes))
        return 0;

    size_t cursor = structure, end = structure + structure_size;
    uint32_t address_cells = 2, size_cells = 1;
    unsigned depth = 0;
    bool root_seen = false, pl011 = false, enabled = true;
    const uint8_t *reg = NULL;
    size_t reg_bytes = 0;
    uint64_t uart = 0;

    while (in_bounds(cursor, 4, end)) {
        uint32_t token = be32(fdt + cursor);
        cursor += 4;
        if (token == FDT_NOP)
            continue;
        if (token == FDT_BEGIN_NODE) {
            size_t length = string_bytes(fdt + cursor, end - cursor);
            if (!length || (!depth && (root_seen || length != 1)))
                return 0;
            root_seen = true;
            cursor += (length + 3) & ~(size_t)3;
            if (++depth == 2) {
                pl011 = false;
                enabled = true;
                reg = NULL;
            }
            continue;
        }
        if (token == FDT_END_NODE) {
            if (!depth)
                return 0;
            if (depth == 2 && pl011 && enabled && reg && address_cells &&
                address_cells <= 2 && size_cells && size_cells <= 2 &&
                reg_bytes >= 4 * (address_cells + size_cells)) {
                uint64_t address = cells(reg, address_cells);
                uint64_t extent = cells(reg + 4 * address_cells, size_cells);
                if ((address & 3) == 0 && extent >= PL011_FLAGS + 4 &&
                    extent <= UINT64_MAX - address && !uart)
                    uart = address;
            }
            --depth;
            continue;
        }
        if (token == FDT_END)
            return root_seen && !depth ? uart : 0;
        if (token != FDT_PROP || !depth || !in_bounds(cursor, 8, end))
            return 0;

        size_t length = be32(fdt + cursor), name_offset = be32(fdt + cursor + 4);
        cursor += 8;
        if (!in_bounds(cursor, (length + 3) & ~(size_t)3, end) ||
            name_offset >= strings_size ||
            !string_bytes(fdt + strings + name_offset, strings_size - name_offset))
            return 0;
        const uint8_t *name = fdt + strings + name_offset;
        const uint8_t *value = fdt + cursor;
        if (depth == 1 && length == 4) {
            if (string_equal(name, "#address-cells"))
                address_cells = be32(value);
            if (string_equal(name, "#size-cells"))
                size_cells = be32(value);
        } else if (depth == 2) {
            if (string_equal(name, "compatible"))
                pl011 = compatible_pl011(value, length);
            if (string_equal(name, "reg")) {
                reg = value;
                reg_bytes = length;
            }
            if (string_equal(name, "status"))
                enabled = string_bytes(value, length) &&
                          (string_equal(value, "ok") || string_equal(value, "okay"));
        }
        cursor += (length + 3) & ~(size_t)3;
    }
    return 0;
}

static void print_boot_message(uint64_t uart)
{
    volatile uint32_t *data = (void *)(uintptr_t)uart;
    volatile uint32_t *flags = (void *)(uintptr_t)(uart + PL011_FLAGS);
    for (const char *message = boot_message; *message; ++message) {
        unsigned remaining = 1000000;
        while (*flags & PL011_TX_FULL)
            if (!--remaining)
                return;
        *data = (uint8_t)*message;
    }
}

void kernel_main(const struct boot_info *info)
{
    if (!info->memory_map || info->descriptor_size < 40 ||
        info->memory_map_size < info->descriptor_size ||
        info->memory_map_size % info->descriptor_size ||
        !info->fdt || !info->site_base || !info->site_size ||
        !info->identity_base || !info->identity_size)
        return;

    uint64_t uart = find_pl011((const uint8_t *)(uintptr_t)info->fdt, info->fdt_size);
    if (uart)
        print_boot_message(uart);
}

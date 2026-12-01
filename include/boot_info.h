#ifndef K18_BOOT_INFO_H
#define K18_BOOT_INFO_H

#include <stdint.h>

/* Addresses are physical. Sizes, including the UEFI descriptor stride, are bytes. */
struct boot_info {
    uint64_t memory_map;
    uint64_t memory_map_size;
    uint64_t descriptor_size;
    uint64_t fdt;
    uint64_t fdt_size;
    uint64_t kernel_base;
    uint64_t kernel_size;
    uint64_t site_base;
    uint64_t site_size;
    uint64_t identity_base;
    uint64_t identity_size;
};

_Static_assert(sizeof(struct boot_info) == 11 * sizeof(uint64_t), "boot ABI shape");

void kernel_entry(const struct boot_info *info);
void kernel_main(const struct boot_info *info);

#endif

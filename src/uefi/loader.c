#include <stdbool.h>

#include "boot_info.h"
#include "efi.h"
#include "kernel_pack.h"
#if defined(K18_SEALED) || defined(K18_TEST_PIN_CHECK)
#include "crypto.h"
#ifndef K18_ARTIFACT_PINS_HEADER
#define K18_ARTIFACT_PINS_HEADER "artifact_pins.h"
#endif
#include K18_ARTIFACT_PINS_HEADER
#endif

/* The EFI link currently treats the loader as one translation unit. */
#include "../kernel_pack.c"

enum {
    PAGE_SIZE = 4096,
#if defined(K18_TEST_SERVICE)
    /* Raw, over-budget ELF is permitted only for the QEMU service test image. */
    KERNEL_FILE_LIMIT = 1024 * 1024,
#elif defined(K18_TEST_NET) || defined(K18_TEST_CRYPTO)
    /* Test-only loader for over-budget protocol and crypto smoke kernels. */
    KERNEL_FILE_LIMIT = 65536,
#else
    KERNEL_FILE_LIMIT = K18_KERNEL_MAX_SIZE,
#endif
    KERNEL_MAPPING_LIMIT = 64 * 1024 * 1024,
    SITE_FILE_LIMIT = 768 * 1024 * 1024,
    IDENTITY_FILE_LIMIT = 44 + 8192,
    IDENTITY_HEADER_SIZE = 44,
    IDENTITY_CERT_BODY_LIMIT = 8192,
    FDT_SIZE_LIMIT = 16 * 1024 * 1024,
    MAX_ELF_PROGRAMS = 32,
    ELF_LOAD = 1,
    ELF_DYNAMIC = 2,
    ELF_GNU_STACK = 0x6474e551,
    ELF_EXECUTE = 1,
    ELF_WRITE = 2,
    ELF_READ = 4,
    AARCH64_RELATIVE = 1027,
};

static const EFI_GUID loaded_image_guid = {
    0x5b1b31a1, 0x9562, 0x11d2, {0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b},
};
static const EFI_GUID filesystem_guid = {
    0x964e5b22, 0x6459, 0x11d2, {0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b},
};
static const EFI_GUID file_info_guid = {
    0x09576e92, 0x6d3f, 0x11d2, {0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b},
};
static const EFI_GUID fdt_guid = {
    0xb1b621d5, 0xf19c, 0x41a5, {0x83, 0x0b, 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0},
};
static const EFI_GUID rng_protocol_guid = {
    0x3152bca5, 0xeade, 0x433d, {0x86, 0x2e, 0xc0, 0x1c, 0xdc, 0x29, 0x1f, 0x44},
};

struct elf_header {
    uint8_t ident[16];
    uint16_t type, machine;
    uint32_t version;
    uint64_t entry, phoff, shoff;
    uint32_t flags;
    uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
};

struct elf_program {
    uint32_t type, flags;
    uint64_t offset, vaddr, paddr, filesz, memsz, align;
};

struct elf_section {
    uint32_t name, type;
    uint64_t flags, address, offset, size;
    uint32_t link, info;
    uint64_t align, entry_size;
};

struct elf_dynamic {
    int64_t tag;
    uint64_t value;
};

struct elf_rela {
    uint64_t offset, info;
    int64_t addend;
};

struct elf_layout {
    struct elf_header header;
    uint64_t start, size;
    uint64_t rela_offset, rela_size;
};

_Static_assert(sizeof(struct elf_header) == 64, "ELF64 header");
_Static_assert(sizeof(struct elf_program) == 56, "ELF64 program header");
_Static_assert(sizeof(struct elf_section) == 64, "ELF64 section header");
_Static_assert(sizeof(struct elf_dynamic) == 16, "ELF64 dynamic entry");
_Static_assert(sizeof(struct elf_rela) == 24, "ELF64 RELA entry");

static void copy_bytes(void *destination, const void *source, size_t bytes)
{
    uint8_t *dest = destination;
    const uint8_t *src = source;
    while (bytes--)
        *dest++ = *src++;
}

static void zero_bytes(void *destination, size_t bytes)
{
    uint8_t *dest = destination;
    while (bytes--)
        *dest++ = 0;
}

static EFI_STATUS get_rng_seed(EFI_BOOT_SERVICES *boot, uint8_t seed[32])
{
    if (!boot || !seed)
        return EFI_INVALID_PARAMETER;
    zero_bytes(seed, 32);
    if (!boot->locate_protocol)
        return EFI_UNSUPPORTED;

    EFI_RNG_PROTOCOL *rng = NULL;
    EFI_STATUS status = boot->locate_protocol(&rng_protocol_guid, NULL, (void **)&rng);
    if (status != EFI_SUCCESS || !rng || !rng->get_rng) {
        zero_bytes(seed, 32);
        return status == EFI_SUCCESS ? EFI_NOT_FOUND : status;
    }

    status = rng->get_rng(rng, NULL, 32, seed);
    if (status != EFI_SUCCESS) {
        zero_bytes(seed, 32);
        return status;
    }

    uint8_t any = 0;
    for (size_t i = 0; i < 32; ++i)
        any |= seed[i];
    if (!any) {
        zero_bytes(seed, 32);
        return EFI_COMPROMISED_DATA;
    }
    return EFI_SUCCESS;
}

static bool bytes_equal(const void *first, const void *second, size_t bytes)
{
    const uint8_t *left = first, *right = second;
    while (bytes--)
        if (*left++ != *right++)
            return false;
    return true;
}

#if defined(K18_SEALED) || defined(K18_TEST_PIN_CHECK)
static bool sha256_matches(const uint8_t *data, size_t bytes,
                           const uint8_t expected[32])
{
    uint8_t actual[32] = {0};
    bool hashed = arm_sha256(actual, data, bytes);
    uint8_t difference = 0;
    for (size_t i = 0; i < sizeof(actual); ++i)
        difference |= (uint8_t)(actual[i] ^ expected[i]);
    zero_bytes(actual, sizeof(actual));
    return hashed && difference == 0;
}

static bool artifact_pins_match(const uint8_t *kernel, size_t kernel_size,
                                const uint8_t *site, size_t site_size,
                                const uint8_t *identity, size_t identity_size)
{
    return kernel && kernel_size && site && site_size && identity && identity_size &&
           sha256_matches(kernel, kernel_size, k18_kernel_sha256) &&
           sha256_matches(site, site_size, k18_site_sha256) &&
           sha256_matches(identity, identity_size, k18_identity_sha256);
}
#endif

static bool range_ok(uint64_t offset, uint64_t bytes, uint64_t limit)
{
    return offset <= limit && bytes <= limit - offset;
}

static uint64_t page_floor(uint64_t value)
{
    return value & ~(uint64_t)(PAGE_SIZE - 1);
}

static uint64_t page_ceil(uint64_t value)
{
    return page_floor(value + PAGE_SIZE - 1);
}

static void elf_program_at(const uint8_t *file, const struct elf_header *header,
                           unsigned index, struct elf_program *out)
{
    copy_bytes(out, file + header->phoff + index * sizeof(*out), sizeof(*out));
}

/* A load range must lie entirely within one segment, even if pages or padding
 * beyond it were allocated for the image. File-backed queries exclude BSS. */
static bool elf_find_range(const uint8_t *file, const struct elf_header *header,
                           uint64_t address, uint64_t bytes, uint32_t flags,
                           bool file_backed, uint64_t *file_offset)
{
    for (unsigned i = 0; i < header->phnum; ++i) {
        struct elf_program program;
        elf_program_at(file, header, i, &program);
        if (program.type != ELF_LOAD || (program.flags & flags) != flags ||
            address < program.vaddr)
            continue;
        uint64_t within = address - program.vaddr;
        if (range_ok(within, bytes, file_backed ? program.filesz : program.memsz)) {
            if (file_offset)
                *file_offset = program.offset + within;
            return true;
        }
    }
    return false;
}

static bool elf_segments(const uint8_t *file, uint64_t bytes, struct elf_layout *layout,
                         struct elf_program *dynamic)
{
    const struct elf_header *header = &layout->header;
    uint64_t start = UINT64_MAX, end = 0;
    for (unsigned i = 0; i < header->phnum; ++i) {
        struct elf_program program;
        elf_program_at(file, header, i, &program);
        if (!range_ok(program.offset, program.filesz, bytes) || program.filesz > program.memsz ||
            program.memsz > UINT64_MAX - program.vaddr ||
            (program.align > 1 && ((program.align & (program.align - 1)) ||
             (program.vaddr & (program.align - 1)) != (program.offset & (program.align - 1)))))
            return false;

        if (program.type == ELF_DYNAMIC) {
            if (dynamic->type || !program.filesz || program.filesz != program.memsz)
                return false;
            copy_bytes(dynamic, &program, sizeof(program));
            continue;
        }
        if (program.type == ELF_GNU_STACK) {
            if ((program.flags & ELF_EXECUTE) || program.memsz)
                return false;
            continue;
        }
        if (program.type != ELF_LOAD || !program.memsz || program.align > PAGE_SIZE ||
            (program.flags & ~(ELF_READ | ELF_WRITE | ELF_EXECUTE)) ||
            (program.flags & (ELF_WRITE | ELF_EXECUTE)) == (ELF_WRITE | ELF_EXECUTE) ||
            !range_ok(program.vaddr, program.memsz, UINT64_MAX - (PAGE_SIZE - 1)))
            return false;

        uint64_t first = page_floor(program.vaddr);
        uint64_t last = page_ceil(program.vaddr + program.memsz);
        for (unsigned j = 0; j < i; ++j) {
            struct elf_program previous;
            elf_program_at(file, header, j, &previous);
            if (previous.type == ELF_LOAD && first < page_ceil(previous.vaddr + previous.memsz) &&
                page_floor(previous.vaddr) < last)
                return false;
        }
        if (first < start)
            start = first;
        if (last > end)
            end = last;
    }

    if (start >= end || end - start > KERNEL_MAPPING_LIMIT || (header->entry & 3) ||
        !elf_find_range(file, header, header->entry, 4, ELF_EXECUTE, true, NULL))
        return false;
    layout->start = start;
    layout->size = end - start;
    return true;
}

static bool elf_relocations(const uint8_t *file, struct elf_layout *layout,
                            const struct elf_program *dynamic)
{
    if (!dynamic->type)
        return true;

    const struct elf_header *header = &layout->header;
    uint64_t offset;
    if (dynamic->filesz % sizeof(struct elf_dynamic) ||
        !elf_find_range(file, header, dynamic->vaddr, dynamic->filesz, 0, true, &offset) ||
        offset != dynamic->offset)
        return false;

    uint64_t values[3] = {0}; /* DT_RELA, DT_RELASZ, DT_RELAENT */
    unsigned seen = 0;
    bool terminated = false;
    for (uint64_t i = 0; i < dynamic->filesz; i += sizeof(struct elf_dynamic)) {
        struct elf_dynamic entry;
        copy_bytes(&entry, file + offset + i, sizeof(entry));
        if (!entry.tag) {
            terminated = true;
            break;
        }
        if (entry.tag >= 7 && entry.tag <= 9) {
            unsigned index = (unsigned)entry.tag - 7;
            unsigned bit = 1u << index;
            if (seen & bit)
                return false;
            seen |= bit;
            values[index] = entry.value;
            continue;
        }
        switch (entry.tag) {
        case 4:          /* DT_HASH */
        case 5:          /* DT_STRTAB */
        case 6:          /* DT_SYMTAB */
        case 10:         /* DT_STRSZ */
        case 11:         /* DT_SYMENT */
        case 21:         /* DT_DEBUG */
        case 0x6ffffef5:  /* DT_GNU_HASH */
        case 0x6ffffff9:  /* DT_RELACOUNT (all entries are checked below) */
            break;
        case 0x6ffffffb:  /* DT_FLAGS_1 */
            if (entry.value != 0x08000000) /* DF_1_PIE */
                return false;
            break;
        default:
            return false;
        }
    }
    if (!terminated || (seen && seen != 7))
        return false;
    if (!seen)
        return true;
    if (values[2] != sizeof(struct elf_rela) || values[1] % sizeof(struct elf_rela) ||
        !elf_find_range(file, header, values[0], values[1], 0, true, &layout->rela_offset))
        return false;

    for (uint64_t i = 0; i < values[1]; i += sizeof(struct elf_rela)) {
        struct elf_rela rela;
        copy_bytes(&rela, file + layout->rela_offset + i, sizeof(rela));
        if (rela.info != AARCH64_RELATIVE || (rela.offset & 7) || rela.addend < 0 ||
            !elf_find_range(file, header, rela.offset, sizeof(uint64_t), ELF_WRITE, false, NULL) ||
            !elf_find_range(file, header, (uint64_t)rela.addend, 1, 0, false, NULL))
            return false;
    }
    layout->rela_size = values[1];
    return true;
}

static bool elf_sections(const uint8_t *file, uint64_t bytes, const struct elf_layout *layout)
{
    const struct elf_header *header = &layout->header;
    if (!header->shnum)
        return !header->shoff && !header->shstrndx;
    if (header->shoff < sizeof(*header) || header->shentsize != sizeof(struct elf_section) ||
        header->shstrndx >= header->shnum ||
        !range_ok(header->shoff, header->shnum * sizeof(struct elf_section), bytes))
        return false;

    for (unsigned i = 0; i < header->shnum; ++i) {
        struct elf_section section;
        copy_bytes(&section, file + header->shoff + i * sizeof(section), sizeof(section));
        if (section.type != 8 && !range_ok(section.offset, section.size, bytes)) /* SHT_NOBITS */
            return false;
        if (section.type == 9 || section.type == 19) /* SHT_REL and SHT_RELR */
            return false;
        if (section.type == 4 && (section.offset != layout->rela_offset ||
            section.size != layout->rela_size || section.entry_size != sizeof(struct elf_rela)))
            return false;
    }
    return true;
}

static bool elf_validate(const uint8_t *file, uint64_t bytes, struct elf_layout *layout)
{
    static const uint8_t ident[] = {0x7f, 'E', 'L', 'F', 2, 1, 1};
    struct elf_header *header = &layout->header;
    if (bytes < sizeof(*header))
        return false;
    copy_bytes(header, file, sizeof(*header));
    if (!bytes_equal(header->ident, ident, sizeof(ident)) || header->type != 3 ||
        header->machine != 183 || header->version != 1 || header->flags ||
        header->ehsize != sizeof(*header) || header->phentsize != sizeof(struct elf_program) ||
        !header->phnum || header->phnum > MAX_ELF_PROGRAMS || header->phoff < sizeof(*header) ||
        !range_ok(header->phoff, header->phnum * sizeof(struct elf_program), bytes))
        return false;

    layout->rela_offset = layout->rela_size = 0;
    struct elf_program dynamic = {0};
    return elf_segments(file, bytes, layout, &dynamic) &&
           elf_relocations(file, layout, &dynamic) && elf_sections(file, bytes, layout);
}

static void elf_copy(const uint8_t *file, const struct elf_layout *layout, uint8_t *dest)
{
    zero_bytes(dest, layout->size);
    for (unsigned i = 0; i < layout->header.phnum; ++i) {
        struct elf_program program;
        elf_program_at(file, &layout->header, i, &program);
        if (program.type == ELF_LOAD)
            copy_bytes(dest + (program.vaddr - layout->start), file + program.offset, program.filesz);
    }
    for (uint64_t i = 0; i < layout->rela_size; i += sizeof(struct elf_rela)) {
        struct elf_rela rela;
        copy_bytes(&rela, file + layout->rela_offset + i, sizeof(rela));
        uint64_t value = (uintptr_t)dest + ((uint64_t)rela.addend - layout->start);
        copy_bytes(dest + (rela.offset - layout->start), &value, sizeof(value));
    }
}

static void sync_loaded_code(uintptr_t base, size_t bytes)
{
#if defined(__aarch64__)
    uint64_t ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    size_t dline = (size_t)4 << ((ctr >> 16) & 15);
    size_t iline = (size_t)4 << (ctr & 15);
    size_t last = bytes - 1;
    for (size_t i = 0; i <= last; i += dline)
        __asm__ volatile("dc cvau, %0" :: "r"(base + i) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (size_t i = 0; i <= last; i += iline)
        __asm__ volatile("ic ivau, %0" :: "r"(base + i) : "memory");
    __asm__ volatile("dsb ish; isb" ::: "memory");
#else
    (void)base;
    (void)bytes;
#endif
}

static EFI_STATUS open_boot_volume(EFI_BOOT_SERVICES *boot, EFI_HANDLE image, EFI_FILE_PROTOCOL **root)
{
    EFI_LOADED_IMAGE_PROTOCOL *loaded = NULL;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *filesystem = NULL;
    EFI_STATUS status = boot->handle_protocol(image, &loaded_image_guid, (void **)&loaded);
    if (status != EFI_SUCCESS)
        return status;
    status = boot->handle_protocol(loaded->device_handle, &filesystem_guid, (void **)&filesystem);
    if (status != EFI_SUCCESS)
        return status;
    return filesystem->open_volume(filesystem, root);
}

static EFI_STATUS read_file(EFI_BOOT_SERVICES *boot, EFI_FILE_PROTOCOL *root, const CHAR16 *name,
                            uint64_t limit, uint64_t *address, uint64_t *bytes)
{
    EFI_FILE_PROTOCOL *file;
    EFI_STATUS status = root->open(root, &file, name, EFI_FILE_MODE_READ, 0);
    if (status != EFI_SUCCESS)
        return status;

    union {
        EFI_FILE_INFO header;
        uint8_t storage[512];
    } metadata;
    const size_t min_info = offsetof(EFI_FILE_INFO, name) + sizeof(CHAR16);
    size_t capacity = sizeof(metadata);
    size_t count = 0;
    void *data = NULL;
    status = file->get_info(file, &file_info_guid, &capacity, &metadata);
    if (status == EFI_SUCCESS) {
        const EFI_FILE_INFO *header = &metadata.header;
        if (capacity < min_info || capacity > sizeof(metadata) ||
            header->size < min_info || header->size > capacity ||
            (header->attributes & EFI_FILE_DIRECTORY) || !header->file_size ||
            header->file_size > limit) {
            status = EFI_COMPROMISED_DATA;
        } else {
            count = (size_t)metadata.header.file_size;
            status = boot->allocate_pool(EFI_LOADER_DATA, count, &data);
        }
    }
    if (status == EFI_SUCCESS) {
        status = file->read(file, &count, data);
        if (status == EFI_SUCCESS && count != metadata.header.file_size)
            status = EFI_LOAD_ERROR;
    }
    EFI_STATUS close_status = file->close(file);
    if (status == EFI_SUCCESS)
        status = close_status;
    if (status == EFI_SUCCESS) {
        *address = (uintptr_t)data;
        *bytes = count;
    } else if (data) {
        boot->free_pool(data);
    }
    return status;
}

static uint32_t big_endian_u32(const uint8_t *value)
{
    return (uint32_t)value[0] << 24 | (uint32_t)value[1] << 16 |
           (uint32_t)value[2] << 8 | value[3];
}

#if defined(K18_SEALED) || defined(K18_TEST_PIN_CHECK)
static bool identity_bounds_valid(const uint8_t *identity, size_t bytes)
{
    static const uint8_t magic[8] = {'K','1','8','I','D','1',0,0};
    if (!identity || bytes < IDENTITY_HEADER_SIZE || bytes > IDENTITY_FILE_LIMIT ||
        !bytes_equal(identity, magic, sizeof(magic)))
        return false;
    uint32_t body_bytes = big_endian_u32(identity + 40);
    return body_bytes != 0 && body_bytes <= IDENTITY_CERT_BODY_LIMIT &&
           bytes == IDENTITY_HEADER_SIZE + (size_t)body_bytes;
}
#endif

static EFI_STATUS copy_fdt(EFI_SYSTEM_TABLE *system, struct boot_info *info)
{
    for (size_t i = 0; i < system->table_count; ++i) {
        const EFI_CONFIGURATION_TABLE *table = &system->tables[i];
        if (!bytes_equal(&table->guid, &fdt_guid, sizeof(fdt_guid)))
            continue;
        const uint8_t *fdt = table->table;
        if (!fdt || big_endian_u32(fdt) != 0xd00dfeed)
            return EFI_COMPROMISED_DATA;
        size_t size = big_endian_u32(fdt + 4);
        if (size < 40 || size > FDT_SIZE_LIMIT)
            return EFI_COMPROMISED_DATA;
        void *copy = NULL;
        EFI_STATUS status = system->boot_services->allocate_pool(EFI_LOADER_DATA, size, &copy);
        if (status == EFI_SUCCESS) {
            copy_bytes(copy, fdt, size);
            info->fdt = (uintptr_t)copy;
            info->fdt_size = size;
        }
        return status;
    }
    return EFI_NOT_FOUND;
}

static EFI_STATUS exit_with_map(EFI_BOOT_SERVICES *boot, EFI_HANDLE image,
                                struct boot_info *info, bool *attempted)
{
    enum { MAX_MAP_CALLS = 8, MAX_EXIT_CALLS = 4, MAP_SLACK = PAGE_SIZE };
    EFI_STATUS status = EFI_OUT_OF_RESOURCES;
    void *map = NULL;
    size_t capacity = 0;
    unsigned exit_calls = 0;

    for (unsigned attempt = 0; attempt < MAX_MAP_CALLS; ++attempt) {
        size_t bytes = capacity, key = 0, stride = 0;
        uint32_t version = 0;
        status = boot->get_memory_map(&bytes, map, &key, &stride, &version);
        if (status == EFI_BUFFER_TOO_SMALL) {
            if (bytes <= capacity || bytes > SIZE_MAX - MAP_SLACK) {
                status = EFI_COMPROMISED_DATA;
                break;
            }
            if (map)
                boot->free_pool(map);
            map = NULL;
            capacity = bytes + MAP_SLACK;
            status = boot->allocate_pool(EFI_LOADER_DATA, capacity, &map);
            if (status != EFI_SUCCESS)
                break;
            status = EFI_OUT_OF_RESOURCES;
            continue;
        }
        if (status != EFI_SUCCESS)
            break;
        if (!map || bytes > capacity || stride < 40 || bytes < stride || bytes % stride) {
            status = EFI_COMPROMISED_DATA;
            break;
        }
        *attempted = true;
        status = boot->exit_boot_services(image, key);
        if (status == EFI_SUCCESS) {
            info->memory_map = (uintptr_t)map;
            info->memory_map_size = bytes;
            info->descriptor_size = stride;
            return EFI_SUCCESS;
        }
        if (status != EFI_INVALID_PARAMETER || ++exit_calls == MAX_EXIT_CALLS)
            break;
    }
    if (map)
        boot->free_pool(map);
    return status;
}

#if !defined(K18_TEST_NET) && !defined(K18_TEST_CRYPTO) && !defined(K18_TEST_SERVICE)
static EFI_STATUS unpack_kernel(EFI_BOOT_SERVICES *boot, const uint8_t *packed,
                                size_t packed_size, void **unpacked,
                                size_t *unpacked_size)
{
    if (unpacked) *unpacked = NULL;
    if (unpacked_size) *unpacked_size = 0;
    if (!boot || !unpacked || !unpacked_size || !packed ||
        packed_size < K18_KERNEL_PACK_HEADER_SIZE ||
        packed[0] != 'K' || packed[1] != '1' || packed[2] != '8' || packed[3] != 'Z' ||
        packed[4] != 1 || packed[5] || packed[6] || packed[7])
        return EFI_COMPROMISED_DATA;

    uint32_t expected = get_le32(packed + 8);
    if (!expected || expected > KERNEL_MAPPING_LIMIT)
        return EFI_COMPROMISED_DATA;

    EFI_STATUS status = boot->allocate_pool(EFI_LOADER_DATA, expected, unpacked);
    if (status != EFI_SUCCESS)
        return status;
    if (!*unpacked)
        return EFI_OUT_OF_RESOURCES;
    if (!k18_kernel_unpack(packed, packed_size, *unpacked, expected, unpacked_size)) {
        boot->free_pool(*unpacked);
        *unpacked = NULL;
        *unpacked_size = 0;
        return EFI_COMPROMISED_DATA;
    }
    return EFI_SUCCESS;
}
#endif

static EFI_STATUS load_files(EFI_BOOT_SERVICES *boot, EFI_HANDLE image,
                             struct boot_info *info, uint64_t *entry)
{
    /* Host protocol-test images still use raw ELF; release images use K18Z. */
#if defined(K18_TEST_NET) || defined(K18_TEST_CRYPTO) || defined(K18_TEST_SERVICE)
    static const CHAR16 kernel_name[] = {'K','E','R','N','E','L','.','E','L','F',0};
#else
    static const CHAR16 kernel_name[] = {'K','E','R','N','E','L','.','K','Z',0};
#endif
    static const CHAR16 site_name[] = {'S','I','T','E','.','B','I','N',0};
    static const CHAR16 identity_name[] = {'I','D','E','N','T','I','T','Y','.','B','I','N',0};
    EFI_FILE_PROTOCOL *root;
    EFI_STATUS status = open_boot_volume(boot, image, &root);
    if (status != EFI_SUCCESS)
        return status;

    uint64_t kernel_file = 0, kernel_bytes = 0;
    status = read_file(boot, root, kernel_name, KERNEL_FILE_LIMIT, &kernel_file, &kernel_bytes);
    if (status == EFI_SUCCESS)
        status = read_file(boot, root, site_name, SITE_FILE_LIMIT,
                           &info->site_base, &info->site_size);
    if (status == EFI_SUCCESS)
        status = read_file(boot, root, identity_name, IDENTITY_FILE_LIMIT,
                           &info->identity_base, &info->identity_size);
    EFI_STATUS close_status = root->close(root);
    if (status == EFI_SUCCESS)
        status = close_status;
#if defined(K18_SEALED)
    if (status == EFI_SUCCESS &&
        !artifact_pins_match((const uint8_t *)(uintptr_t)kernel_file,
                             (size_t)kernel_bytes,
                             (const uint8_t *)(uintptr_t)info->site_base,
                             info->site_size,
                             (const uint8_t *)(uintptr_t)info->identity_base,
                             info->identity_size))
        status = EFI_COMPROMISED_DATA;
#endif
#if defined(K18_SEALED)
    if (status == EFI_SUCCESS &&
        !identity_bounds_valid((const uint8_t *)(uintptr_t)info->identity_base,
                               info->identity_size))
        status = EFI_COMPROMISED_DATA;
#endif
    if (status == EFI_SUCCESS) {
#if !defined(K18_TEST_NET) && !defined(K18_TEST_CRYPTO) && !defined(K18_TEST_SERVICE)
        const uint8_t *file = (const void *)(uintptr_t)kernel_file;
#endif
        uint64_t elf_file = kernel_file, elf_bytes = kernel_bytes;
#if !defined(K18_TEST_NET) && !defined(K18_TEST_CRYPTO) && !defined(K18_TEST_SERVICE)
        void *unpacked = NULL;
        size_t unpacked_bytes = 0;
        status = unpack_kernel(boot, file, (size_t)kernel_bytes,
                               &unpacked, &unpacked_bytes);
        if (status == EFI_SUCCESS) {
            elf_file = (uintptr_t)unpacked;
            elf_bytes = unpacked_bytes;
        }
#endif
        const uint8_t *elf = (const void *)(uintptr_t)elf_file;
        struct elf_layout layout;
        if (status == EFI_SUCCESS && !elf_validate(elf, elf_bytes, &layout))
            status = EFI_LOAD_ERROR;
        else if (status == EFI_SUCCESS) {
            status = boot->allocate_pages(EFI_ALLOCATE_ANY_PAGES, EFI_LOADER_CODE,
                                          layout.size / PAGE_SIZE, &info->kernel_base);
            if (status == EFI_SUCCESS) {
                info->kernel_size = layout.size;
                elf_copy(elf, &layout, (void *)(uintptr_t)info->kernel_base);
                *entry = info->kernel_base + (layout.header.entry - layout.start);
                sync_loaded_code(info->kernel_base, info->kernel_size);
            }
        }
        if (elf_file != kernel_file)
            boot->free_pool((void *)(uintptr_t)elf_file);
    }
    if (kernel_file)
        boot->free_pool((void *)(uintptr_t)kernel_file);
    return status;
}

static _Noreturn void halt(void)
{
    for (;;) {
#if defined(__aarch64__)
        __asm__ volatile("msr daifset, #0xf; wfe" ::: "memory");
#endif
    }
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *system_table)
{
    EFI_BOOT_SERVICES *boot = system_table->boot_services;
    struct boot_info *info;
    EFI_STATUS status = boot->allocate_pool(EFI_LOADER_DATA, sizeof(*info), (void **)&info);
    if (status != EFI_SUCCESS)
        return status;
    zero_bytes(info, sizeof(*info));

    uint64_t entry = 0;
    bool attempted_exit = false;
    status = get_rng_seed(boot, info->rng_seed);
    if (status == EFI_SUCCESS)
        status = load_files(boot, image, info, &entry);
    if (status == EFI_SUCCESS)
        status = copy_fdt(system_table, info);
    if (status == EFI_SUCCESS)
        status = exit_with_map(boot, image, info, &attempted_exit);
    if (status == EFI_SUCCESS) {
        ((void (*)(struct boot_info *))(uintptr_t)entry)(info);
        halt();
    }
    if (attempted_exit)
        halt(); /* Firmware may have partially shut down after an unsuccessful exit. */

    if (info->identity_base)
        boot->free_pool((void *)(uintptr_t)info->identity_base);
    if (info->site_base)
        boot->free_pool((void *)(uintptr_t)info->site_base);
    if (info->fdt)
        boot->free_pool((void *)(uintptr_t)info->fdt);
    if (info->kernel_base)
        boot->free_pages(info->kernel_base, info->kernel_size / PAGE_SIZE);
    zero_bytes(info->rng_seed, sizeof(info->rng_seed));
    boot->free_pool(info);
    return status;
}

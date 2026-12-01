#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/uefi/loader.c"

static void test_elf(void)
{
    unsigned char source[1024] = {0};
    struct elf_header header = {
        .ident = {0x7f, 'E', 'L', 'F', 2, 1, 1},
        .type = 3, .machine = 183, .version = 1, .entry = 0x100,
        .phoff = sizeof(header), .ehsize = sizeof(header),
        .phentsize = sizeof(struct elf_program), .phnum = 3,
    };
    struct elf_program programs[] = {
        {.type = 1, .flags = 5, .filesz = 0x180, .memsz = 0x180, .align = 0x1000},
        {.type = 1, .flags = 6, .offset = 0x200, .vaddr = 0x1200,
         .filesz = 0x100, .memsz = 0x114, .align = 0x1000},
        {.type = 2, .flags = 6, .offset = 0x200, .vaddr = 0x1200,
         .filesz = 4 * sizeof(struct elf_dynamic),
         .memsz = 4 * sizeof(struct elf_dynamic), .align = 8},
    };
    struct elf_dynamic dynamic[] = {
        {.tag = 7, .value = 0x1260}, {.tag = 8, .value = sizeof(struct elf_rela)},
        {.tag = 9, .value = sizeof(struct elf_rela)}, {0},
    };
    struct elf_rela rela = {.offset = 0x1300, .info = 1027, .addend = 0x100};
    struct elf_layout layout;
    unsigned char destination[0x2000];
    uint64_t relocated;

    memcpy(source, &header, sizeof(header));
    memcpy(source + header.phoff, programs, sizeof(programs));
    memcpy(source + 0x200, dynamic, sizeof(dynamic));
    memcpy(source + 0x260, &rela, sizeof(rela));
    source[0x100] = 0x5a;

    assert(elf_validate(source, sizeof(source), &layout));
    memset(destination, 0xcc, sizeof(destination));
    elf_copy(source, &layout, destination);
    assert(destination[0x100] == 0x5a);
    /* The relocation fills 0x1300 through 0x1307. The rest of BSS stays zero. */
    assert(destination[0x1308] == 0);
    memcpy(&relocated, destination + 0x1300, sizeof(relocated));
    assert(relocated == (uintptr_t)destination + 0x100);

    assert(!elf_validate(source, 63, &layout));
    assert(!elf_validate(source, 128, &layout));
    assert(!elf_validate(source, 0x280, &layout));

    const struct {
        size_t offset;
        uint64_t replacement;
    } bad[] = {
        {32, UINT64_MAX},                   /* Program table outside the file. */
        {24, 0x1200},                       /* Entry in writable data. */
        {64 + 56 + 8, UINT64_MAX},           /* Segment file offset overflow. */
        {64 + 56 + 40, UINT64_MAX},          /* Segment memory end overflow. */
        {64 + 56 + 32, 0x115},              /* Segment file size exceeds memory size. */
        {64 + 56 + 16, 0x200},              /* Segment permissions share a page. */
        {64 + 112 + 8, 0x210},              /* Dynamic data outside its mapped file offset. */
        {0x208, 0x12f8},                    /* Relocation table crosses file-backed memory. */
        {0x218, 25},                        /* Partial relocation record. */
        {0x230, 1},                         /* Dependency in place of DT_NULL. */
        {0x260, 0x1318},                    /* Relocation begins past the segment end. */
        {0x260, 0x1310},                    /* Partial relocation write outside load range. */
        {0x260, 0x100},                     /* Relocation targets executable bytes. */
        {0x268, 257},                       /* Unsupported relocation type. */
        {0x268, (1ULL << 32) | 1027},       /* Relative relocation names a symbol. */
        {0x270, UINT64_MAX},                /* Negative relocation addend. */
        {0x270, 0x900},                     /* Relocation resolves into an unmapped gap. */
    };

    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        unsigned char changed[sizeof(source)];
        memcpy(changed, source, sizeof(changed));
        memcpy(changed + bad[i].offset, &bad[i].replacement, sizeof(uint64_t));
        if (elf_validate(changed, sizeof(changed), &layout)) {
            fprintf(stderr, "accepted malformed ELF fixture %zu\n", i);
            abort();
        }
    }
}

static unsigned map_successes;
static unsigned exit_attempts;
static unsigned alloc_attempts;
static bool never_accept;

static EFI_STATUS EFIAPI fixture_get_map(size_t *bytes, void *map, size_t *key,
                                         size_t *stride, uint32_t *version)
{
    size_t required = exit_attempts ? 12000 : 80;
    *stride = 40;
    *version = 1;
    if (*bytes < required) {
        *bytes = required;
        return EFI_BUFFER_TOO_SMALL;
    }
    *bytes = required;
    *key = ++map_successes;
    memset(map, (int)*key, *bytes);
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI fixture_allocate(uint32_t type, size_t bytes, void **result)
{
    assert(type == EFI_LOADER_DATA);
    ++alloc_attempts;
    *result = malloc(bytes);
    return *result ? EFI_SUCCESS : EFI_OUT_OF_RESOURCES;
}

static EFI_STATUS EFIAPI fixture_free(void *buffer)
{
    free(buffer);
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI fixture_exit(EFI_HANDLE image, size_t key)
{
    assert(image == (void *)1);
    assert(++exit_attempts == map_successes);
    assert(key == map_successes);
    return exit_attempts == 1 || never_accept ? EFI_INVALID_PARAMETER : EFI_SUCCESS;
}

static void test_retry(void)
{
    EFI_BOOT_SERVICES services = {
        .get_memory_map = fixture_get_map, .allocate_pool = fixture_allocate,
        .free_pool = fixture_free, .exit_boot_services = fixture_exit,
    };
    struct boot_info info = {0};
    bool attempted = false;

    assert(exit_with_map(&services, (void *)1, &info, &attempted) == EFI_SUCCESS);
    assert(attempted);
    assert(exit_attempts == 2 && alloc_attempts == 2);
    assert(info.memory_map_size == 12000 && info.descriptor_size == 40);
    assert(*(const unsigned char *)(uintptr_t)info.memory_map == 2);
    free((void *)(uintptr_t)info.memory_map);

    map_successes = exit_attempts = alloc_attempts = 0;
    never_accept = true;
    memset(&info, 0, sizeof(info));
    attempted = false;
    assert(exit_with_map(&services, (void *)1, &info, &attempted) == EFI_INVALID_PARAMETER);
    assert(attempted);
    assert(exit_attempts >= 2 && exit_attempts <= 8);
    assert(info.memory_map == 0);
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    test_elf();
    test_retry();

    unsigned char actual[18000];
    FILE *kernel = fopen(argv[1], "rb");
    assert(kernel);
    size_t size = fread(actual, 1, sizeof(actual), kernel);
    assert(feof(kernel) && !ferror(kernel));
    fclose(kernel);

    struct elf_layout layout;
    if (!elf_validate(actual, size, &layout)) {
        layout.rela_offset = layout.rela_size = 0;
        copy_bytes(&layout.header, actual, sizeof(layout.header));
        struct elf_program dynamic = {0};
        bool segments = elf_segments(actual, size, &layout, &dynamic);
        bool relocations = segments && elf_relocations(actual, &layout, &dynamic);
        bool sections = relocations && elf_sections(actual, size, &layout);
        fprintf(stderr, "ELF validation stages: segments=%d relocations=%d sections=%d\n",
                segments, relocations, sections);
    }
    assert(elf_validate(actual, size, &layout));
    return 0;
}

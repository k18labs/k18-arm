#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/uefi/loader.c"

#ifdef K18_TEST_PIN_CHECK
static uint8_t *read_bytes(const char *path, size_t *bytes)
{
    FILE *file = fopen(path, "rb");
    assert(file);
    assert(!fseek(file, 0, SEEK_END));
    long size = ftell(file);
    assert(size > 0);
    assert(!fseek(file, 0, SEEK_SET));
    uint8_t *data = malloc((size_t)size);
    assert(data);
    assert(fread(data, 1, (size_t)size, file) == (size_t)size);
    assert(fgetc(file) == EOF && !ferror(file));
    fclose(file);
    *bytes = (size_t)size;
    return data;
}

static void test_artifact_pins(const char *kernel_path, const char *site_path,
                               const char *identity_path)
{
    size_t kernel_size, site_size, identity_size;
    uint8_t *kernel = read_bytes(kernel_path, &kernel_size);
    uint8_t *site = read_bytes(site_path, &site_size);
    uint8_t *identity = read_bytes(identity_path, &identity_size);
    assert(artifact_pins_match(kernel, kernel_size, site, site_size,
                               identity, identity_size));

    uint8_t *changed = malloc(kernel_size > site_size ?
                              (kernel_size > identity_size ? kernel_size : identity_size) :
                              (site_size > identity_size ? site_size : identity_size));
    assert(changed);
    memcpy(changed, kernel, kernel_size);
    changed[kernel_size / 2] ^= 1;
    assert(!artifact_pins_match(changed, kernel_size, site, site_size,
                                identity, identity_size));
    memcpy(changed, site, site_size);
    changed[site_size / 2] ^= 1;
    assert(!artifact_pins_match(kernel, kernel_size, changed, site_size,
                                identity, identity_size));
    memcpy(changed, identity, identity_size);
    changed[identity_size / 2] ^= 1;
    assert(!artifact_pins_match(kernel, kernel_size, site, site_size,
                                changed, identity_size));

    free(changed);
    free(identity);
    free(site);
    free(kernel);
}
#endif

static void test_identity_bounds(void)
{
    uint8_t identity[IDENTITY_FILE_LIMIT] = {0};
    static const uint8_t magic[8] = {'K','1','8','I','D','1',0,0};
    assert(KERNEL_FILE_LIMIT > 18000);
    assert(SITE_FILE_LIMIT > 18000);
    assert(IDENTITY_FILE_LIMIT == 44 + 8192);

    memcpy(identity, magic, sizeof(magic));
    identity[43] = 1;
    assert(identity_bounds_valid(identity, IDENTITY_HEADER_SIZE + 1));
    assert(!identity_bounds_valid(identity, IDENTITY_HEADER_SIZE));
    assert(!identity_bounds_valid(identity, IDENTITY_HEADER_SIZE + 2));

    identity[40] = 0;
    identity[41] = 0;
    identity[42] = 0x20;
    identity[43] = 0;
    assert(identity_bounds_valid(identity, IDENTITY_FILE_LIMIT));
    identity[40] = 0;
    identity[41] = 0;
    identity[42] = 0x20;
    identity[43] = 1;
    assert(!identity_bounds_valid(identity, IDENTITY_FILE_LIMIT));
    identity[40] = 0;
    identity[41] = 0;
    identity[42] = 0;
    identity[43] = 1;
    identity[0] ^= 1;
    assert(!identity_bounds_valid(identity, IDENTITY_HEADER_SIZE + 1));
    assert(!identity_bounds_valid(identity, IDENTITY_FILE_LIMIT + 1));
}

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
static unsigned free_attempts;
static bool never_accept;
static bool pool_allocation_fails;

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
    if (pool_allocation_fails)
        return EFI_OUT_OF_RESOURCES;
    *result = malloc(bytes);
    return *result ? EFI_SUCCESS : EFI_OUT_OF_RESOURCES;
}

static EFI_STATUS EFIAPI fixture_free(void *buffer)
{
    ++free_attempts;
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

static EFI_STATUS locate_rng_status;
static EFI_STATUS get_rng_status;
static bool rng_returns_zero;
static bool rng_missing_interface;
static unsigned rng_calls;

static EFI_STATUS EFIAPI fixture_get_rng(EFI_RNG_PROTOCOL *protocol,
                                         const EFI_GUID *algorithm,
                                         size_t bytes, uint8_t *output)
{
    assert(protocol != NULL && algorithm == NULL && bytes == 32);
    ++rng_calls;
    if (get_rng_status != EFI_SUCCESS)
        return get_rng_status;
    memset(output, rng_returns_zero ? 0 : 0x5a, bytes);
    return EFI_SUCCESS;
}

static EFI_RNG_PROTOCOL rng_fixture_protocol = {.get_rng = fixture_get_rng};

static EFI_STATUS EFIAPI fixture_locate_rng(const EFI_GUID *guid,
                                            void *registration,
                                            void **interface)
{
    assert(guid != NULL && registration == NULL && interface != NULL);
    assert(guid->data1 == 0x3152bca5 && guid->data2 == 0xeade &&
           guid->data3 == 0x433d);
    if (locate_rng_status != EFI_SUCCESS)
        return locate_rng_status;
    *interface = rng_missing_interface ? NULL : &rng_fixture_protocol;
    return EFI_SUCCESS;
}

static void test_rng_seed_handoff(void)
{
    EFI_BOOT_SERVICES services = {.locate_protocol = fixture_locate_rng};
    uint8_t seed[32];

    locate_rng_status = EFI_SUCCESS;
    get_rng_status = EFI_SUCCESS;
    rng_returns_zero = false;
    rng_missing_interface = false;
    rng_calls = 0;
    memset(seed, 0, sizeof(seed));
    assert(get_rng_seed(&services, seed) == EFI_SUCCESS);
    assert(rng_calls == 1);
    for (size_t i = 0; i < sizeof(seed); ++i)
        assert(seed[i] == 0x5a);

    locate_rng_status = EFI_NOT_FOUND;
    unsigned calls_before_failure = rng_calls;
    memset(seed, 0x77, sizeof(seed));
    assert(get_rng_seed(&services, seed) != EFI_SUCCESS);
    assert(rng_calls == calls_before_failure);
    for (size_t i = 0; i < sizeof(seed); ++i)
        assert(seed[i] == 0);

    locate_rng_status = EFI_SUCCESS;
    rng_missing_interface = true;
    memset(seed, 0x77, sizeof(seed));
    assert(get_rng_seed(&services, seed) != EFI_SUCCESS);
    for (size_t i = 0; i < sizeof(seed); ++i)
        assert(seed[i] == 0);

    rng_missing_interface = false;
    EFI_RNG_PROTOCOL saved_rng = rng_fixture_protocol;
    rng_fixture_protocol.get_rng = NULL;
    memset(seed, 0x77, sizeof(seed));
    assert(get_rng_seed(&services, seed) != EFI_SUCCESS);
    for (size_t i = 0; i < sizeof(seed); ++i)
        assert(seed[i] == 0);
    rng_fixture_protocol = saved_rng;

    get_rng_status = EFI_UNSUPPORTED;
    memset(seed, 0x77, sizeof(seed));
    assert(get_rng_seed(&services, seed) != EFI_SUCCESS);
    for (size_t i = 0; i < sizeof(seed); ++i)
        assert(seed[i] == 0);

    get_rng_status = EFI_SUCCESS;
    /* UEFI reports an incomplete request as an error, never a short byte count. */
    get_rng_status = EFI_BUFFER_TOO_SMALL;
    memset(seed, 0x77, sizeof(seed));
    assert(get_rng_seed(&services, seed) != EFI_SUCCESS);
    for (size_t i = 0; i < sizeof(seed); ++i)
        assert(seed[i] == 0);

    get_rng_status = EFI_SUCCESS;
    rng_returns_zero = true;
    memset(seed, 0x77, sizeof(seed));
    assert(get_rng_seed(&services, seed) != EFI_SUCCESS);
    for (size_t i = 0; i < sizeof(seed); ++i)
        assert(seed[i] == 0);
}

int main(int argc, char **argv)
{
    assert(argc == 2 || argc == 3 || argc == 5);
    test_identity_bounds();
    test_elf();
    test_retry();
    test_rng_seed_handoff();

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

    if (argc >= 3) {
        FILE *packed_file = fopen(argv[2], "rb");
        assert(packed_file);
        assert(!fseek(packed_file, 0, SEEK_END));
        long packed_length = ftell(packed_file);
        assert(packed_length > (long)K18_KERNEL_PACK_HEADER_SIZE &&
               packed_length <= KERNEL_FILE_LIMIT);
        assert(!fseek(packed_file, 0, SEEK_SET));
        uint8_t *packed = malloc((size_t)packed_length);
        assert(packed);
        assert(fread(packed, 1, (size_t)packed_length, packed_file) == (size_t)packed_length);
        assert(fgetc(packed_file) == EOF && !ferror(packed_file));
        fclose(packed_file);

        uint32_t declared_size = get_le32(packed + 8);
        assert(declared_size && declared_size <= KERNEL_MAPPING_LIMIT);
        uint8_t *unpacked = malloc(declared_size);
        assert(unpacked);
        size_t unpacked_size = 0;
        assert(k18_kernel_unpack(packed, (size_t)packed_length, unpacked,
                                 declared_size, &unpacked_size));
        assert(unpacked_size == size && !memcmp(unpacked, actual, size));
        assert(elf_validate(unpacked, unpacked_size, &layout));

        EFI_BOOT_SERVICES services = {
            .allocate_pool = fixture_allocate,
            .free_pool = fixture_free,
        };
        void *loader_buffer = NULL;
        size_t loader_size = 0;
        assert(unpack_kernel(&services, packed, (size_t)packed_length,
                             &loader_buffer, &loader_size) == EFI_SUCCESS);
        assert(loader_size == size && !memcmp(loader_buffer, actual, size));
        fixture_free(loader_buffer);

        uint8_t *corrupt = malloc((size_t)packed_length);
        assert(corrupt);
        memcpy(corrupt, packed, (size_t)packed_length);
        corrupt[12] ^= 1;
        unsigned frees_before = free_attempts;
        loader_buffer = NULL;
        loader_size = 99;
        assert(unpack_kernel(&services, corrupt, (size_t)packed_length,
                             &loader_buffer, &loader_size) == EFI_COMPROMISED_DATA);
        assert(loader_buffer == NULL && loader_size == 0 &&
               free_attempts == frees_before + 1);

        memcpy(corrupt, packed, (size_t)packed_length);
        corrupt[8] = 1; corrupt[9] = 0; corrupt[10] = 0; corrupt[11] = 4;
        unsigned allocs_before = alloc_attempts;
        loader_buffer = NULL;
        loader_size = 99;
        assert(unpack_kernel(&services, corrupt, (size_t)packed_length,
                             &loader_buffer, &loader_size) == EFI_COMPROMISED_DATA);
        assert(loader_buffer == NULL && loader_size == 0 && alloc_attempts == allocs_before);

        memcpy(corrupt, packed, (size_t)packed_length);
        pool_allocation_fails = true;
        frees_before = free_attempts;
        loader_buffer = NULL;
        loader_size = 99;
        assert(unpack_kernel(&services, packed, (size_t)packed_length,
                             &loader_buffer, &loader_size) == EFI_OUT_OF_RESOURCES);
        pool_allocation_fails = false;
        assert(loader_buffer == NULL && loader_size == 0 && free_attempts == frees_before);

#ifdef K18_TEST_PIN_CHECK
        assert(argc == 5);
        test_artifact_pins(argv[2], argv[3], argv[4]);
#endif
        free(corrupt);
        free(unpacked);
        free(packed);
    }
    return 0;
}

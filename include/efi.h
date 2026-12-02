#ifndef K18_EFI_H
#define K18_EFI_H

#include <stddef.h>
#include <stdint.h>

/* AArch64 UEFI uses the platform AAPCS64 calling convention. */
#define EFIAPI
typedef uint64_t EFI_STATUS;
typedef void *EFI_HANDLE;
typedef uint16_t CHAR16;
typedef uint64_t EFI_PHYSICAL_ADDRESS;

#define EFI_SUCCESS 0
#define EFI_ERROR(code) ((UINT64_C(1) << 63) | (code))
#define EFI_INVALID_PARAMETER EFI_ERROR(2)
#define EFI_UNSUPPORTED EFI_ERROR(3)
#define EFI_BUFFER_TOO_SMALL EFI_ERROR(5)
#define EFI_LOAD_ERROR EFI_ERROR(1)
#define EFI_OUT_OF_RESOURCES EFI_ERROR(9)
#define EFI_NOT_FOUND EFI_ERROR(14)
#define EFI_COMPROMISED_DATA EFI_ERROR(33)
#define EFI_ALLOCATE_ANY_PAGES 0
#define EFI_LOADER_CODE 1
#define EFI_LOADER_DATA 2
#define EFI_FILE_MODE_READ 1
#define EFI_FILE_DIRECTORY 0x10

typedef struct {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t data4[8];
} EFI_GUID;

typedef struct {
    uint64_t signature;
    uint32_t revision;
    uint32_t header_size;
    uint32_t crc32;
    uint32_t reserved;
} EFI_TABLE_HEADER;

typedef struct {
    EFI_TABLE_HEADER header;
    void *raise_tpl;
    void *restore_tpl;
    EFI_STATUS (EFIAPI *allocate_pages)(uint32_t, uint32_t, size_t, EFI_PHYSICAL_ADDRESS *);
    EFI_STATUS (EFIAPI *free_pages)(EFI_PHYSICAL_ADDRESS, size_t);
    EFI_STATUS (EFIAPI *get_memory_map)(size_t *, void *, size_t *, size_t *, uint32_t *);
    EFI_STATUS (EFIAPI *allocate_pool)(uint32_t, size_t, void **);
    EFI_STATUS (EFIAPI *free_pool)(void *);
    void *event_and_protocol_services[9];
    EFI_STATUS (EFIAPI *handle_protocol)(EFI_HANDLE, const EFI_GUID *, void **);
    void *image_services[9];
    EFI_STATUS (EFIAPI *exit_boot_services)(EFI_HANDLE, size_t);
    /* Misc, driver-support, protocol, and library services through LocateHandleBuffer. */
    void *services_after_exit[10];
    EFI_STATUS (EFIAPI *locate_protocol)(const EFI_GUID *, void *, void **);
} EFI_BOOT_SERVICES;

typedef struct EFI_RNG_PROTOCOL EFI_RNG_PROTOCOL;

struct EFI_RNG_PROTOCOL {
    void *get_info;
    EFI_STATUS (EFIAPI *get_rng)(EFI_RNG_PROTOCOL *, const EFI_GUID *, size_t, uint8_t *);
};

typedef struct {
    EFI_GUID guid;
    void *table;
} EFI_CONFIGURATION_TABLE;

typedef struct {
    EFI_TABLE_HEADER header;
    CHAR16 *vendor;
    uint32_t revision;
    EFI_HANDLE console_in_handle;
    void *console_in;
    EFI_HANDLE console_out_handle;
    void *console_out;
    EFI_HANDLE standard_error_handle;
    void *standard_error;
    void *runtime_services;
    EFI_BOOT_SERVICES *boot_services;
    size_t table_count;
    EFI_CONFIGURATION_TABLE *tables;
} EFI_SYSTEM_TABLE;

typedef struct {
    uint32_t revision;
    EFI_HANDLE parent_handle;
    EFI_SYSTEM_TABLE *system_table;
    EFI_HANDLE device_handle;
} EFI_LOADED_IMAGE_PROTOCOL;

typedef struct {
    uint16_t year;
    uint8_t month, day, hour, minute, second, pad1;
    uint32_t nanosecond;
    int16_t time_zone;
    uint8_t daylight, pad2;
} EFI_TIME;

typedef struct {
    uint64_t size, file_size, physical_size;
    EFI_TIME create_time, last_access_time, modification_time;
    uint64_t attributes;
    CHAR16 name[1];
} EFI_FILE_INFO;

typedef struct EFI_FILE_PROTOCOL EFI_FILE_PROTOCOL;

struct EFI_FILE_PROTOCOL {
    uint64_t revision;
    EFI_STATUS (EFIAPI *open)(EFI_FILE_PROTOCOL *, EFI_FILE_PROTOCOL **, const CHAR16 *, uint64_t, uint64_t);
    EFI_STATUS (EFIAPI *close)(EFI_FILE_PROTOCOL *);
    void *delete_file;
    EFI_STATUS (EFIAPI *read)(EFI_FILE_PROTOCOL *, size_t *, void *);
    void *write;
    void *get_position;
    void *set_position;
    EFI_STATUS (EFIAPI *get_info)(EFI_FILE_PROTOCOL *, const EFI_GUID *, size_t *, void *);
};

typedef struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;

struct EFI_SIMPLE_FILE_SYSTEM_PROTOCOL {
    uint64_t revision;
    EFI_STATUS (EFIAPI *open_volume)(EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *, EFI_FILE_PROTOCOL **);
};

_Static_assert(offsetof(EFI_BOOT_SERVICES, handle_protocol) == 152, "UEFI HandleProtocol ABI");
_Static_assert(offsetof(EFI_BOOT_SERVICES, exit_boot_services) == 232, "UEFI ExitBootServices ABI");
_Static_assert(offsetof(EFI_BOOT_SERVICES, locate_protocol) == 320, "UEFI LocateProtocol ABI");
_Static_assert(offsetof(EFI_SYSTEM_TABLE, boot_services) == 96, "UEFI system table ABI");
_Static_assert(offsetof(EFI_FILE_INFO, name) == 80, "UEFI file information ABI");
_Static_assert(offsetof(EFI_FILE_PROTOCOL, get_info) == 64, "UEFI file GetInfo ABI");

#endif

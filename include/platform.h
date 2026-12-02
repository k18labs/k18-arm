#ifndef K18_PLATFORM_H
#define K18_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "boot_info.h"

#define PLATFORM_MAX_RANGES 8
#define PLATFORM_MAX_CPUS 4
#define PLATFORM_MAX_DEVICES 32

enum platform_psci_conduit { PLATFORM_PSCI_NONE=0, PLATFORM_PSCI_HVC=1, PLATFORM_PSCI_SMC=2 };
enum platform_cpu_enable_method {
    PLATFORM_CPU_ENABLE_UNKNOWN=0, PLATFORM_CPU_ENABLE_PSCI=1,
    PLATFORM_CPU_ENABLE_SPIN_TABLE=2, PLATFORM_CPU_ENABLE_UNSUPPORTED=3
};

struct platform_range { uint64_t base, size; };
struct platform_device { uint64_t base, size; uint32_t id; };
struct platform {
    struct platform_range ram[PLATFORM_MAX_RANGES];
    size_t ram_count;
    struct platform_device devices[PLATFORM_MAX_DEVICES];
    size_t device_count;
    uint64_t uart;
    uint64_t cpu_id[PLATFORM_MAX_CPUS];
    uint64_t cpu_release_addr[PLATFORM_MAX_CPUS];
    uint8_t cpu_enable_method[PLATFORM_MAX_CPUS];
    size_t cpu_count;
    enum platform_psci_conduit psci_conduit;
};

bool fdt_init(const void *blob, size_t bytes, struct platform *out);
bool memory_init(const struct boot_info *info);
void *memory_alloc(size_t size, size_t alignment);
bool mmu_init(const struct boot_info *info, const struct platform *platform);
bool mmu_verify(const struct boot_info *info, const struct platform *platform);
unsigned mmu_failure_reason(void);
uint64_t timer_now(void);
uint64_t timer_frequency(void);
uint64_t timer_ticks_from_ms_at_frequency(uint64_t frequency, uint64_t milliseconds);
uint64_t timer_ticks_from_ms(uint64_t milliseconds);
void vectors_install(void);

#endif

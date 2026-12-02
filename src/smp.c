#include "smp.h"
#ifdef SMP_HOST_TEST
#include <string.h>
#endif

enum { PSCI_CPU_ON_64 = 0xc4000003u };
#define MPIDR_AFFINITY_MASK UINT64_C(0x000000ff00ffffff)

struct __attribute__((aligned(64))) job_queue {
    uint32_t producer;
    uint8_t producer_pad[60];
    uint32_t consumer;
    uint8_t consumer_pad[60];
    struct smp_job slot[SMP_QUEUE_DEPTH];
};
struct __attribute__((aligned(64))) completion_queue {
    uint32_t producer;
    uint8_t producer_pad[60];
    uint32_t consumer;
    uint8_t consumer_pad[60];
    struct smp_completion slot[SMP_QUEUE_DEPTH];
};
static struct job_queue jobs[SMP_MAX_CPUS] __attribute__((aligned(64)));
static struct completion_queue completions[SMP_MAX_CPUS] __attribute__((aligned(64)));
static uint8_t queue_workers[SMP_MAX_CPUS];
static size_t queue_worker_count;
static unsigned queue_boot_cpu;
static uint32_t queue_ready;
static uint32_t completion_scan;
#ifndef SMP_HOST_TEST
static uint64_t smp_cpu_mpidr[SMP_MAX_CPUS];
static uint64_t read_mpidr(void);
#endif

static uint64_t affinity(uint64_t mpidr) { return mpidr & MPIDR_AFFINITY_MASK; }

static void copy_queue_bytes(void *destination, const void *source, size_t size)
{
    volatile uint8_t *dst = destination;
    const volatile uint8_t *src = source;
    while (size--) *dst++ = *src++;
}

static bool is_worker(unsigned cpu)
{
    for (size_t i = 0; i < queue_worker_count; ++i)
        if (queue_workers[i] == cpu) return true;
    return false;
}

static bool is_current_worker(unsigned cpu)
{
#ifdef SMP_HOST_TEST
    (void)cpu;
    return true;
#else
    return cpu < SMP_MAX_CPUS && cpu != queue_boot_cpu &&
           read_mpidr() == smp_cpu_mpidr[cpu];
#endif
}

static bool is_boot_cpu(void)
{
#ifdef SMP_HOST_TEST
    return true;
#else
    return queue_boot_cpu < SMP_MAX_CPUS && read_mpidr() == smp_cpu_mpidr[queue_boot_cpu];
#endif
}

unsigned smp_connection_worker(unsigned connection_slot)
{
    if (!__atomic_load_n(&queue_ready, __ATOMIC_ACQUIRE) || !queue_worker_count)
        return SMP_NO_WORKER;
    return queue_workers[connection_slot % queue_worker_count];
}

static bool queue_push_job(unsigned cpu, const struct smp_job *job)
{
    struct job_queue *q = &jobs[cpu];
    uint32_t producer = __atomic_load_n(&q->producer, __ATOMIC_RELAXED);
    uint32_t consumer = __atomic_load_n(&q->consumer, __ATOMIC_ACQUIRE);
    if ((uint32_t)(producer - consumer) >= SMP_QUEUE_DEPTH) return false;
    copy_queue_bytes(&q->slot[producer % SMP_QUEUE_DEPTH], job, sizeof(*job));
    __atomic_store_n(&q->producer, producer + 1, __ATOMIC_RELEASE);
    return true;
}

static bool queue_pop_job(unsigned cpu, struct smp_job *job)
{
    struct job_queue *q = &jobs[cpu];
    uint32_t consumer = __atomic_load_n(&q->consumer, __ATOMIC_RELAXED);
    uint32_t producer = __atomic_load_n(&q->producer, __ATOMIC_ACQUIRE);
    if (consumer == producer) return false;
    copy_queue_bytes(job, &q->slot[consumer % SMP_QUEUE_DEPTH], sizeof(*job));
    __atomic_store_n(&q->consumer, consumer + 1, __ATOMIC_RELEASE);
    return true;
}

static bool queue_push_completion(unsigned cpu, const struct smp_completion *item)
{
    struct completion_queue *q = &completions[cpu];
    uint32_t producer = __atomic_load_n(&q->producer, __ATOMIC_RELAXED);
    uint32_t consumer = __atomic_load_n(&q->consumer, __ATOMIC_ACQUIRE);
    if ((uint32_t)(producer - consumer) >= SMP_QUEUE_DEPTH) return false;
    copy_queue_bytes(&q->slot[producer % SMP_QUEUE_DEPTH], item, sizeof(*item));
    __atomic_store_n(&q->producer, producer + 1, __ATOMIC_RELEASE);
    return true;
}

static bool queue_pop_completion(unsigned cpu, struct smp_completion *item)
{
    struct completion_queue *q = &completions[cpu];
    uint32_t consumer = __atomic_load_n(&q->consumer, __ATOMIC_RELAXED);
    uint32_t producer = __atomic_load_n(&q->producer, __ATOMIC_ACQUIRE);
    if (consumer == producer) return false;
    copy_queue_bytes(item, &q->slot[consumer % SMP_QUEUE_DEPTH], sizeof(*item));
    __atomic_store_n(&q->consumer, consumer + 1, __ATOMIC_RELEASE);
    return true;
}

bool smp_submit_job(unsigned worker_cpu, const struct smp_job *job)
{
    if (!job || job->length > SMP_JOB_DATA_SIZE ||
        !__atomic_load_n(&queue_ready, __ATOMIC_ACQUIRE) || !is_worker(worker_cpu) ||
        !is_boot_cpu())
        return false;
    if (!queue_push_job(worker_cpu, job)) return false;
#ifndef SMP_HOST_TEST
    __asm__ volatile("sev" ::: "memory");
#endif
    return true;
}

bool smp_take_job(unsigned worker_cpu, struct smp_job *job)
{
    if (!job || worker_cpu >= SMP_MAX_CPUS || !is_worker(worker_cpu) ||
        !is_current_worker(worker_cpu) ||
        !__atomic_load_n(&queue_ready, __ATOMIC_ACQUIRE))
        return false;
    return queue_pop_job(worker_cpu, job);
}

bool smp_submit_completion(unsigned worker_cpu, const struct smp_completion *item)
{
    if (!item || item->length > SMP_JOB_DATA_SIZE ||
        !__atomic_load_n(&queue_ready, __ATOMIC_ACQUIRE) || !is_worker(worker_cpu) ||
        !is_current_worker(worker_cpu))
        return false;
    if (!queue_push_completion(worker_cpu, item)) return false;
#ifndef SMP_HOST_TEST
    __asm__ volatile("sev" ::: "memory");
#endif
    return true;
}

bool smp_take_completion(unsigned *worker_cpu, struct smp_completion *item)
{
    if (!worker_cpu || !item ||
        !__atomic_load_n(&queue_ready, __ATOMIC_ACQUIRE)) return false;
    if (!is_boot_cpu()) return false;
    for (size_t n = 0; n < queue_worker_count; ++n) {
        size_t i = (completion_scan + n) % queue_worker_count;
        unsigned cpu = queue_workers[i];
        if (queue_pop_completion(cpu, item)) {
            completion_scan = (uint32_t)(i + 1) % queue_worker_count;
            *worker_cpu = cpu;
            return true;
        }
    }
    return false;
}

void smp_wait_for_work(void)
{
#ifndef SMP_HOST_TEST
    __asm__ volatile("wfe" ::: "memory");
#endif
}

#ifdef SMP_HOST_TEST
void smp_test_queue_reset(unsigned boot_cpu, const unsigned *worker_cpus, size_t worker_count)
{
    memset(jobs, 0, sizeof(jobs));
    memset(completions, 0, sizeof(completions));
    memset(queue_workers, 0, sizeof(queue_workers));
    queue_ready = 0;
    completion_scan = 0;
    queue_worker_count = 0;
    queue_boot_cpu = boot_cpu;
    if (boot_cpu >= SMP_MAX_CPUS || worker_count > SMP_MAX_CPUS ||
        (!worker_cpus && worker_count)) return;
    for (size_t i = 0; i < worker_count; ++i) {
        if (worker_cpus[i] >= SMP_MAX_CPUS || worker_cpus[i] == boot_cpu) return;
        for (size_t j = 0; j < i; ++j) if (worker_cpus[j] == worker_cpus[i]) return;
        queue_workers[i] = (uint8_t)worker_cpus[i];
    }
    queue_worker_count = worker_count;
    __atomic_store_n(&queue_ready, 1, __ATOMIC_RELEASE);
}
#endif

bool smp_build_plan(const struct platform *platform, uint64_t current_mpidr,
                    struct smp_plan *out)
{
    if (!platform || !out || !platform->cpu_count ||
        platform->cpu_count > SMP_MAX_CPUS ||
        (current_mpidr & ~MPIDR_AFFINITY_MASK))
        return false;

    struct smp_plan plan = {0};
    uint64_t self = affinity(current_mpidr);
    bool found_self = false;
    for (size_t i = 0; i < platform->cpu_count; ++i) {
        uint64_t id = platform->cpu_id[i];
        if (id & ~MPIDR_AFFINITY_MASK)
            return false;
        for (size_t j = 0; j < i; ++j)
            if (affinity(platform->cpu_id[j]) == affinity(id))
                return false;
        if (affinity(id) == self) {
            if (found_self) return false;
            found_self = true;
            plan.boot_cpu_index = i;
            continue;
        }
        if (platform->cpu_enable_method[i] != PLATFORM_CPU_ENABLE_PSCI)
            return false; /* Never guess a spin-table or firmware-specific method. */
        plan.target_mpidr[plan.target_count] = affinity(id);
        plan.target_platform_index[plan.target_count] = (uint8_t)i;
        ++plan.target_count;
    }
    if (!found_self || (plan.target_count &&
                        platform->psci_conduit != PLATFORM_PSCI_HVC &&
                        platform->psci_conduit != PLATFORM_PSCI_SMC))
        return false;
    out->target_count = plan.target_count;
    out->boot_cpu_index = plan.boot_cpu_index;
    for (size_t i = 0; i < plan.target_count; ++i) {
        out->target_mpidr[i] = plan.target_mpidr[i];
        out->target_platform_index[i] = plan.target_platform_index[i];
    }
    return true;
}

#ifndef SMP_HOST_TEST

/* Assembly secondary entry reads these values before it enables the MMU. */
uint64_t smp_boot_ttbr0;
uint64_t smp_boot_tcr;
uint64_t smp_boot_mair;
uint64_t smp_boot_sctlr;
uint64_t smp_boot_vbar;
extern uint8_t smp_stacks[];
extern void smp_secondary_entry(void);
extern void k18_vectors(void);

static smp_worker_fn smp_worker;
static void *smp_context;
static uint32_t smp_gate;
static uint32_t smp_online[SMP_MAX_CPUS];
static uint32_t smp_online_total;
static uint32_t smp_initialized;

static uint64_t read_mpidr(void)
{
    uint64_t value;
    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(value));
    return value & MPIDR_AFFINITY_MASK;
}

static void clean_secondary_boot_state(void)
{
    const uintptr_t begin[] = {
        (uintptr_t)&smp_boot_ttbr0, (uintptr_t)&smp_boot_tcr,
        (uintptr_t)&smp_boot_mair, (uintptr_t)&smp_boot_sctlr,
        (uintptr_t)&smp_boot_vbar, (uintptr_t)&smp_worker,
        (uintptr_t)&smp_context, (uintptr_t)smp_cpu_mpidr,
        (uintptr_t)&smp_gate, (uintptr_t)&queue_boot_cpu,
        (uintptr_t)&queue_worker_count, (uintptr_t)queue_workers
    };
    const size_t sizes[] = {
        sizeof(smp_boot_ttbr0), sizeof(smp_boot_tcr), sizeof(smp_boot_mair),
        sizeof(smp_boot_sctlr), sizeof(smp_boot_vbar), sizeof(smp_worker),
        sizeof(smp_context), sizeof(smp_cpu_mpidr), sizeof(smp_gate),
        sizeof(queue_boot_cpu), sizeof(queue_worker_count), sizeof(queue_workers)
    };
    for (size_t i = 0; i < sizeof(begin) / sizeof(begin[0]); ++i) {
        uintptr_t at = begin[i] & ~(uintptr_t)63;
        uintptr_t end = begin[i] + sizes[i];
        while (at < end) {
            __asm__ volatile("dc cvac, %0" :: "r"(at) : "memory");
            at += 64;
        }
    }
    __asm__ volatile("dsb sy" ::: "memory");
}

static int64_t psci_cpu_on(enum platform_psci_conduit conduit, uint64_t target,
                           uint64_t entry, uint64_t context)
{
    register uint64_t x0 __asm__("x0") = PSCI_CPU_ON_64;
    register uint64_t x1 __asm__("x1") = target;
    register uint64_t x2 __asm__("x2") = entry;
    register uint64_t x3 __asm__("x3") = context;
    if (conduit == PLATFORM_PSCI_HVC)
        __asm__ volatile("hvc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3) : "memory");
    else if (conduit == PLATFORM_PSCI_SMC)
        __asm__ volatile("smc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3) : "memory");
    else
        return -1;
    return (int64_t)x0;
}

bool smp_start(const struct platform *platform, smp_worker_fn worker, void *context)
{
    struct smp_plan plan;
    if (!worker || !smp_build_plan(platform, read_mpidr(), &plan)) return false;
    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&smp_initialized, &expected, 1, false,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return false;

    uint64_t current;
    __asm__ volatile("mrs %0, ttbr0_el1" : "=r"(current)); smp_boot_ttbr0 = current;
    __asm__ volatile("mrs %0, tcr_el1" : "=r"(current)); smp_boot_tcr = current;
    __asm__ volatile("mrs %0, mair_el1" : "=r"(current)); smp_boot_mair = current;
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(current)); smp_boot_sctlr = current;
    smp_boot_vbar = (uintptr_t)k18_vectors;
    smp_worker = worker;
    smp_context = context;
    queue_boot_cpu = (unsigned)plan.boot_cpu_index;
    queue_worker_count = plan.target_count;
    completion_scan = 0;
    for (size_t i = 0; i < plan.target_count; ++i)
        queue_workers[i] = plan.target_platform_index[i];
    for (size_t i = 0; i < platform->cpu_count; ++i)
        smp_cpu_mpidr[i] = affinity(platform->cpu_id[i]);
    __atomic_store_n(&smp_online_total, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&smp_gate, 0, __ATOMIC_RELAXED);
    clean_secondary_boot_state();

    for (size_t i = 0; i < plan.target_count; ++i) {
        int64_t result = psci_cpu_on(platform->psci_conduit, plan.target_mpidr[i],
                                    (uintptr_t)smp_secondary_entry,
                                    plan.target_platform_index[i]);
        if (result != 0) {
            __atomic_store_n(&smp_gate, 2, __ATOMIC_RELEASE);
            __asm__ volatile("sev" ::: "memory");
            return false;
        }
    }
    __atomic_store_n(&smp_gate, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&queue_ready, 1, __ATOMIC_RELEASE);
    __asm__ volatile("sev" ::: "memory");
    return true;
}

void smp_secondary_main(unsigned cpu_index)
{
    if (cpu_index >= SMP_MAX_CPUS || cpu_index >= PLATFORM_MAX_CPUS ||
        smp_cpu_mpidr[cpu_index] != read_mpidr())
        for (;;) __asm__ volatile("wfe");

    __atomic_store_n(&smp_online[cpu_index], 1, __ATOMIC_RELEASE);
    for (;;) {
        uint32_t gate = __atomic_load_n(&smp_gate, __ATOMIC_ACQUIRE);
        if (gate == 1) break;
        if (gate == 2) {
            __atomic_store_n(&smp_online[cpu_index], 0, __ATOMIC_RELEASE);
            for (;;) __asm__ volatile("wfe");
        }
        __asm__ volatile("wfe" ::: "memory");
    }
    __atomic_add_fetch(&smp_online_total, 1, __ATOMIC_RELEASE);
    smp_worker(cpu_index, smp_context);
    __atomic_sub_fetch(&smp_online_total, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&smp_online[cpu_index], 0, __ATOMIC_RELEASE);
    for (;;) __asm__ volatile("wfe");
}

size_t smp_online_count(void)
{
    return __atomic_load_n(&smp_online_total, __ATOMIC_ACQUIRE);
}

#else

bool smp_start(const struct platform *platform, smp_worker_fn worker, void *context)
{
    (void)platform; (void)worker; (void)context;
    return false;
}

size_t smp_online_count(void) { return 0; }

#endif

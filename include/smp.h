#ifndef K18_SMP_H
#define K18_SMP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "platform.h"

#define SMP_MAX_CPUS PLATFORM_MAX_CPUS
#define SMP_STACK_SIZE 16384u
#define SMP_QUEUE_DEPTH 4u
#define SMP_JOB_DATA_SIZE 1024u
#define SMP_NO_WORKER 255u

struct smp_plan {
    uint64_t target_mpidr[SMP_MAX_CPUS];
    uint8_t target_platform_index[SMP_MAX_CPUS];
    size_t target_count;
    size_t boot_cpu_index;
};

typedef void (*smp_worker_fn)(unsigned cpu_index, void *context);

struct smp_job {
    uint16_t connection, generation, flags, length;
    uint8_t bytes[SMP_JOB_DATA_SIZE];
};

struct smp_completion {
    uint16_t connection, generation, status, length;
    uint8_t bytes[SMP_JOB_DATA_SIZE];
};

/* Build a fail-closed PSCI plan from validated FDT CPU data. */
bool smp_build_plan(const struct platform *platform, uint64_t current_mpidr,
                    struct smp_plan *out);

/* Start PSCI-enabled secondaries. Returns false if PSCI rejects any CPU_ON.
 * The worker runs on each started secondary only after all CPU_ON calls succeed.
 * Network/device workers must provide their own synchronization. */
bool smp_start(const struct platform *platform, smp_worker_fn worker, void *context);
size_t smp_online_count(void);
unsigned smp_connection_worker(unsigned connection_slot);
bool smp_submit_job(unsigned worker_cpu, const struct smp_job *job);
bool smp_take_job(unsigned worker_cpu, struct smp_job *job);
bool smp_submit_completion(unsigned worker_cpu, const struct smp_completion *completion);
bool smp_take_completion(unsigned *worker_cpu, struct smp_completion *completion);
/* Call after a worker observes an empty queue; producers send an event after publish. */
void smp_wait_for_work(void);

#ifdef SMP_HOST_TEST
void smp_test_queue_reset(unsigned boot_cpu, const unsigned *worker_cpus, size_t worker_count);
#endif

#endif

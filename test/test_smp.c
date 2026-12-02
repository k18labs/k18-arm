#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include "smp.h"

enum { QUEUE_ROUNDS = 20000 };

static void base(struct platform *p)
{
    memset(p, 0, sizeof(*p));
    p->cpu_count = 3;
    p->cpu_id[0] = 0;
    p->cpu_id[1] = 1;
    p->cpu_id[2] = 2;
    p->cpu_enable_method[0] = PLATFORM_CPU_ENABLE_PSCI;
    p->cpu_enable_method[1] = PLATFORM_CPU_ENABLE_PSCI;
    p->cpu_enable_method[2] = PLATFORM_CPU_ENABLE_PSCI;
    p->psci_conduit = PLATFORM_PSCI_HVC;
}

static uint32_t decode_sequence(const uint8_t bytes[4])
{ return (uint32_t)bytes[0] << 24 | (uint32_t)bytes[1] << 16 | (uint32_t)bytes[2] << 8 | bytes[3]; }

static void encode_sequence(uint8_t bytes[4], uint32_t value)
{ bytes[0]=(uint8_t)(value>>24);bytes[1]=(uint8_t)(value>>16);bytes[2]=(uint8_t)(value>>8);bytes[3]=(uint8_t)value; }

static void *queue_worker(void *unused)
{
    (void)unused;
    for (uint32_t expected = 0; expected < QUEUE_ROUNDS; ++expected) {
        struct smp_job job;
        while (!smp_take_job(1, &job)) sched_yield();
        assert(job.length == 4 && decode_sequence(job.bytes) == expected);
        struct smp_completion completion = {0};
        completion.connection=job.connection;
        completion.generation=job.generation;
        completion.length=4;
        encode_sequence(completion.bytes, expected);
        while (!smp_submit_completion(1, &completion)) sched_yield();
    }
    return NULL;
}

static void test_spsc_job_completion(void)
{
    const unsigned workers[] = {1};
    smp_test_queue_reset(0, workers, 1);
    assert(smp_connection_worker(0) == 1);
    assert(smp_connection_worker(1) == 1);
    assert(smp_connection_worker(2) == 1);
    struct smp_job job = {0};
    job.length=4;
    for (uint32_t i = 0; i < SMP_QUEUE_DEPTH; ++i) {
        encode_sequence(job.bytes, i);
        assert(smp_submit_job(1, &job));
    }
    assert(!smp_submit_job(1, &job)); /* bounded backpressure */
    assert(!smp_submit_job(2, &job)); /* only configured workers accept jobs */

    pthread_t thread;
    assert(!pthread_create(&thread, NULL, queue_worker, NULL));
    for (uint32_t i = SMP_QUEUE_DEPTH; i < QUEUE_ROUNDS; ++i) {
        encode_sequence(job.bytes, i);
        job.connection=(uint16_t)(i%4);job.generation=(uint16_t)(i>>2);
        while (!smp_submit_job(1, &job)) sched_yield();
        struct smp_completion completion;
        unsigned worker;
        while (!smp_take_completion(&worker, &completion)) sched_yield();
        assert(worker==1&&completion.length==4&&decode_sequence(completion.bytes)==i-SMP_QUEUE_DEPTH);
    }
    for (uint32_t i = 0; i < SMP_QUEUE_DEPTH; ++i) {
        struct smp_completion completion;unsigned worker;
        while (!smp_take_completion(&worker, &completion)) sched_yield();
        assert(worker==1&&completion.length==4&&decode_sequence(completion.bytes)==QUEUE_ROUNDS-SMP_QUEUE_DEPTH+i);
    }
    assert(!pthread_join(thread, NULL));
    smp_test_queue_reset(0, NULL, 0);
    assert(smp_connection_worker(0)==SMP_NO_WORKER);
}

int main(void)
{
    struct platform p;
    struct smp_plan plan;
    base(&p);
    assert(smp_build_plan(&p, 0, &plan));
    assert(plan.boot_cpu_index == 0 && plan.target_count == 2);
    assert(plan.target_mpidr[0] == 1 && plan.target_mpidr[1] == 2);
    assert(plan.target_platform_index[0] == 1 && plan.target_platform_index[1] == 2);

    p.psci_conduit = PLATFORM_PSCI_NONE;
    assert(!smp_build_plan(&p, 0, &plan));
    p.psci_conduit = PLATFORM_PSCI_SMC;
    p.cpu_enable_method[2] = PLATFORM_CPU_ENABLE_SPIN_TABLE;
    assert(!smp_build_plan(&p, 0, &plan));
    p.cpu_enable_method[2] = PLATFORM_CPU_ENABLE_PSCI;
    p.cpu_id[2] = p.cpu_id[1];
    assert(!smp_build_plan(&p, 0, &plan));
    base(&p);
    assert(!smp_build_plan(&p, 3, &plan)); /* current CPU must be in validated FDT */
    p.cpu_count = SMP_MAX_CPUS + 1;
    assert(!smp_build_plan(&p, 0, &plan));
    base(&p);
    p.cpu_id[2] = UINT64_C(1) << 40;
    assert(!smp_build_plan(&p, 0, &plan));

    struct platform one = {0};
    one.cpu_count = 1; one.cpu_id[0] = 0;
    assert(smp_build_plan(&one, 0, &plan) && plan.target_count == 0);
    test_spsc_job_completion();
    puts("SMP PSCI topology-plan tests passed");
    return 0;
}

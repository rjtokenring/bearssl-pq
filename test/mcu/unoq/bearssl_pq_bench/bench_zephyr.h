#ifndef BENCH_ZEPHYR_H__
#define BENCH_ZEPHYR_H__

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Jobs: 0..NOPS-1 run that operation once (for its stack). */
#define JOB_SETUP    -1
#define JOB_TIMING   -2

/* Run a job in a thread with a painted stack; returns the stack used. */
uint32_t bench_run_job(int job);

#ifdef __cplusplus
}
#endif

#endif

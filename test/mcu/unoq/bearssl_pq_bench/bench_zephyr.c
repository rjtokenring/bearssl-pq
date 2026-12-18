/*
 * Zephyr side of the benchmark: every job runs in a thread whose stack
 * is painted first, so its high-water mark can be read afterwards.
 */
#include <string.h>
#include <zephyr/kernel.h>
#include "bench.h"
#include "bench_zephyr.h"

#define STACK_SIZE   32768

K_THREAD_STACK_DEFINE(job_stack, STACK_SIZE);
static struct k_thread job_thread;

static void
job_entry(void *p1, void *p2, void *p3)
{
	int job = (int)(intptr_t)p1;
	int op, i;

	(void)p2;
	(void)p3;
	if (job == JOB_SETUP) {
		bench_setup();
		return;
	}
	if (job == JOB_TIMING) {
		/* One warm-up round, then NSAMP rounds of every operation. */
		for (i = -1; i < NSAMP; i ++) {
			for (op = 0; op < NOPS; op ++) {
				uint32_t t0, t1;
				int ok;

				t0 = k_cycle_get_32();
				ok = bench_op(op);
				t1 = k_cycle_get_32();
				if (!ok && B.fail[0] == 0) {
					strncpy(B.fail, bench_op_names[op],
						sizeof B.fail - 1);
				}
				if (i >= 0) {
					B.cyc[op][i] = t1 - t0;
				}
			}
		}
		return;
	}
	if (!bench_op(job) && B.fail[0] == 0) {
		strncpy(B.fail, bench_op_names[job], sizeof B.fail - 1);
	}
}

uint32_t
bench_run_job(int job)
{
	unsigned char *buf;
	size_t size, unused;
	k_tid_t tid;

	/*
	 * Paint the whole stack, run the job, then count the bytes at the
	 * low end (the stack grows down) that are still untouched.
	 */
	buf = (unsigned char *)K_THREAD_STACK_BUFFER(job_stack);
	size = K_THREAD_STACK_SIZEOF(job_stack);
	memset(buf, 0xAA, size);
	tid = k_thread_create(&job_thread, job_stack, size, job_entry,
		(void *)(intptr_t)job, NULL, NULL,
		K_PRIO_PREEMPT(5), 0, K_NO_WAIT);
	k_thread_join(tid, K_FOREVER);
	for (unused = 0; unused < size && buf[unused] == 0xAA; unused ++);
	return (uint32_t)(size - unused);
}

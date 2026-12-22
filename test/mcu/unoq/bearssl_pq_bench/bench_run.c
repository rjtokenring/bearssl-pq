/*
 * Benchmark jobs: each runs in a thread whose stack is painted first
 * (port.h), so its high-water mark can be read afterwards.
 */
#include <string.h>
#include "bench.h"
#include "bench_run.h"
#include "port.h"

static void
job_entry(int job)
{
	int op, i;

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

				t0 = port_clock();
				ok = bench_op(op);
				t1 = port_clock();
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
	return port_run_job(job_entry, job);
}

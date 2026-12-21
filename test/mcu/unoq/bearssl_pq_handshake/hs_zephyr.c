/*
 * Zephyr side of the handshake replay: every job runs in a thread
 * whose stack is painted first, so its high-water mark can be read
 * afterwards. Client contexts and buffers are static, outside of it.
 */
#include <stdio.h>
#include <string.h>
#include <zephyr/kernel.h>
#include "hs.h"
#include "hs_zephyr.h"

#define STACK_SIZE   32768
#define JOB_TIMING   (-1)

struct hs_results R;

K_THREAD_STACK_DEFINE(job_stack, STACK_SIZE);
static struct k_thread job_thread;
static hs_client client;

static uint32_t
cycles(void)
{
	return k_cycle_get_32();
}

static int
replay(int k, uint32_t t[3])
{
	char msg[120];

	if (hs_replay(&client, &hs_cases[k], cycles, t, msg, sizeof msg)) {
		return 1;
	}
	if (R.fail[0] == 0) {
		snprintf(R.fail, sizeof R.fail, "%s: %s",
			hs_cases[k].name, msg);
	}
	return 0;
}

static void
job_entry(void *p1, void *p2, void *p3)
{
	int job = (int)(intptr_t)p1;
	uint32_t t[3];
	int i, k;

	(void)p2;
	(void)p3;
	if (job != JOB_TIMING) {
		replay(job, t);
		return;
	}
	/* One warm-up round, then NSAMP rounds of every case. */
	for (i = -1; i < NSAMP; i ++) {
		for (k = 0; k < (int)hs_ncases; k ++) {
			if (!replay(k, t) || i < 0) {
				continue;
			}
			R.cyc[k][PH_HELLO][i] = t[1] - t[0];
			R.cyc[k][PH_FLIGHT][i] = t[2] - t[1];
			R.cyc[k][PH_TOTAL][i] = t[2] - t[0];
		}
	}
}

static uint32_t
run_job(int job)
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

static void
sort_u32(uint32_t *v, int n)
{
	int i, j;

	for (i = 1; i < n; i ++) {
		uint32_t x = v[i];

		for (j = i - 1; j >= 0 && v[j] > x; j --) {
			v[j + 1] = v[j];
		}
		v[j + 1] = x;
	}
}

void
hs_run_all(void)
{
	int k, p;

	R.hz = (uint32_t)sys_clock_hw_cycles_per_sec();
	if (hs_ncases > HS_MAXCASES) {
		snprintf(R.fail, sizeof R.fail, "more than %d cases",
			HS_MAXCASES);
		return;
	}
	for (k = 0; k < (int)hs_ncases; k ++) {
		R.stack_used[k] = run_job(k);
	}
	run_job(JOB_TIMING);
	for (k = 0; k < (int)hs_ncases; k ++) {
		for (p = 0; p < 3; p ++) {
			sort_u32(R.cyc[k][p], NSAMP);
		}
	}
}

/*
 * Handshake replay jobs: each runs in a thread whose stack is painted
 * first (port.h), so its high-water mark can be read afterwards. Client
 * contexts and buffers are static, outside of it.
 */
#include <stdio.h>
#include <string.h>
#include "hs.h"
#include "hs_run.h"
#include "port.h"

#define JOB_TIMING   (-1)

struct hs_results R;

static hs_client client;

static int
replay(int k, uint32_t t[3])
{
	char msg[120];

	if (hs_replay(&client, &hs_cases[k], port_clock, t, msg, sizeof msg)) {
		return 1;
	}
	if (R.fail[0] == 0) {
		snprintf(R.fail, sizeof R.fail, "%s: %s",
			hs_cases[k].name, msg);
	}
	return 0;
}

static void
job_entry(int job)
{
	uint32_t t[3];
	int i, k;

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

	R.hz = port_clock_hz();
	if (hs_ncases > HS_MAXCASES) {
		snprintf(R.fail, sizeof R.fail, "more than %d cases",
			HS_MAXCASES);
		return;
	}
	for (k = 0; k < (int)hs_ncases; k ++) {
		R.stack_used[k] = port_run_job(job_entry, k);
	}
	port_run_job(job_entry, JOB_TIMING);
	for (k = 0; k < (int)hs_ncases; k ++) {
		for (p = 0; p < 3; p ++) {
			sort_u32(R.cyc[k][p], NSAMP);
		}
	}
}

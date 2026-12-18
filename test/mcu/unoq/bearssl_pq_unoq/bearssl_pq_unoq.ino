/*
 * bearssl-pq on the Arduino UNO Q MCU (STM32U585, Cortex-M33, 160 MHz,
 * Zephyr): SHA-3 and ML-KEM-768 correctness, timing and stack usage.
 * Results are printed with Monitor (read them on the Linux side from the
 * router monitor proxy, 127.0.0.1:7500), and repeated every 10 seconds.
 * Build and run with test/mcu/unoq/run.sh.
 */
#include <Arduino_RouterBridge.h>
#include "mcu_tests.h"

/*
 * Baud rate of the MCU link: it must match the --serial-baudrate of
 * arduino-router on the Linux side (run.sh reads it from the board).
 */
#ifndef BRIDGE_BAUD
#define BRIDGE_BAUD   115200
#endif

static const char *const job_names[NJOBS] = {
	"sha3 KAT", "mlkem vectors", "mlkem accumulated x100", "mlkem timing",
	"mlkem keygen", "mlkem encaps", "mlkem decaps"
};

static int rc[NJOBS];
static bool done = false;

static void sort_u32(uint32_t *v, int n)
{
	for (int i = 1; i < n; i ++) {
		uint32_t x = v[i];
		int j = i - 1;
		while (j >= 0 && v[j] > x) {
			v[j + 1] = v[j];
			j --;
		}
		v[j + 1] = x;
	}
}

static void report()
{
	static const char *const op[3] = { "keygen", "encaps", "decaps" };
	char line[160];

	Monitor.println("=== bearssl-pq UNO Q MCU report ===");
	snprintf(line, sizeof line, "result: %s",
		R.fail[0] ? R.fail : "ALL PASS");
	Monitor.println(line);
	snprintf(line, sizeof line, "sha3 vectors ok: %d/6, mlkem fixed vectors ok: %d, accumulated: %d/100",
		R.sha3_ok, R.vectors_ok, R.acc_done);
	Monitor.println(line);
	for (int i = 0; i < NJOBS; i ++) {
		snprintf(line, sizeof line, "job %-24s rc=%d stack_used=%lu B time=%lu us",
			job_names[i], rc[i], (unsigned long)R.stack_used[i],
			(unsigned long)(R.job_cycles[i] / 160));
		Monitor.println(line);
	}
	for (int k = 0; k < 3; k ++) {
		uint32_t *v = R.cyc[k];
		snprintf(line, sizeof line,
			"%s cycles (n=%d): min=%lu p5=%lu p50=%lu p95=%lu max=%lu  p50=%lu us",
			op[k], NSAMP, (unsigned long)v[0], (unsigned long)v[NSAMP * 5 / 100],
			(unsigned long)v[NSAMP / 2], (unsigned long)v[NSAMP * 95 / 100],
			(unsigned long)v[NSAMP - 1], (unsigned long)(v[NSAMP / 2] / 160));
		Monitor.println(line);
	}
	Monitor.println("=== end ===");
}

void setup()
{
	Bridge.begin(BRIDGE_BAUD);
	Monitor.begin();
	delay(2000);
	for (int i = 0; i < mcu_num_jobs(); i ++) {
		rc[i] = mcu_run_job(i);
	}
	for (int k = 0; k < 3; k ++) {
		sort_u32(R.cyc[k], NSAMP);
	}
	done = true;
}

void loop()
{
	if (done) {
		report();
	}
	delay(10000);
}

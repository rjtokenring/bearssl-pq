/*
 * bearssl-pq on a microcontroller: SHA-3 and ML-KEM-768 correctness,
 * timing and stack usage. The report is repeated every 10 seconds.
 * Build and run with:
 *   Arduino UNO Q (STM32U585, Cortex-M33, Zephyr):
 *     test/mcu/unoq/run.sh bearssl_pq_unoq
 *   Arduino Nano RP2040 Connect (RP2040, Cortex-M0+, Mbed OS):
 *     test/mcu/rp2040/run.sh bearssl_pq_unoq
 */
#include "mcu_tests.h"
#include "port.h"
#include "port_serial.h"

static uint32_t us(uint32_t ticks)
{
	return (uint32_t)((uint64_t)ticks * 1000000u / port_clock_hz());
}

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

	PORT_OUT.println("=== bearssl-pq " PORT_BOARD " report ===");
	snprintf(line, sizeof line, "result: %s",
		R.fail[0] ? R.fail : "ALL PASS");
	PORT_OUT.println(line);
	snprintf(line, sizeof line, "sha3 vectors ok: %d/6, mlkem fixed vectors ok: %d, accumulated: %d/100",
		R.sha3_ok, R.vectors_ok, R.acc_done);
	PORT_OUT.println(line);
	for (int i = 0; i < NJOBS; i ++) {
		snprintf(line, sizeof line, "job %-24s rc=%d stack_used=%lu B time=%lu us",
			job_names[i], rc[i], (unsigned long)R.stack_used[i],
			(unsigned long)us(R.job_cycles[i]));
		PORT_OUT.println(line);
	}
	for (int k = 0; k < 3; k ++) {
		uint32_t *v = R.cyc[k];
		snprintf(line, sizeof line,
			"%s ticks (n=%d): min=%lu p5=%lu p50=%lu p95=%lu max=%lu  p50=%lu us",
			op[k], NSAMP, (unsigned long)v[0], (unsigned long)v[NSAMP * 5 / 100],
			(unsigned long)v[NSAMP / 2], (unsigned long)v[NSAMP * 95 / 100],
			(unsigned long)v[NSAMP - 1], (unsigned long)us(v[NSAMP / 2]));
		PORT_OUT.println(line);
	}
	PORT_OUT.println("=== end ===");
}

void setup()
{
	port_serial_begin();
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

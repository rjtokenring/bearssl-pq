/*
 * bearssl-pq on the Arduino UNO Q MCU (STM32U585, Cortex-M33, 160 MHz,
 * Zephyr): cycles and stack of the TLS client key exchange and
 * authentication primitives, classic and ML-KEM-768. Results are printed
 * with Monitor, repeated every 10 seconds.
 * Build and run with: test/mcu/unoq/run.sh bearssl_pq_bench
 */
#include <Arduino_RouterBridge.h>
#include "bench.h"
#include "bench_zephyr.h"

/* Must match the --serial-baudrate of arduino-router (run.sh reads it). */
#ifndef BRIDGE_BAUD
#define BRIDGE_BAUD   115200
#endif

static uint32_t stack_setup;
static uint32_t ms_timing;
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
	char line[200];
	uintptr_t code, rodata, data;

	Monitor.println("=== bearssl-pq UNO Q MCU report ===");
	snprintf(line, sizeof line, "result: %s",
		B.fail[0] ? B.fail : "ALL PASS");
	Monitor.println(line);
	bench_addresses(&code, &rodata, &data);
	snprintf(line, sizeof line,
		"defaults ec_all_m31/ecdsa_i31/rsa_i31: %s; code@%08lx rodata@%08lx data@%08lx; setup stack %lu B; timing %lu ms",
		B.defaults_match ? "yes" : "NO", (unsigned long)code,
		(unsigned long)rodata, (unsigned long)data,
		(unsigned long)stack_setup, (unsigned long)ms_timing);
	Monitor.println(line);
	Monitor.println("op | stack B | cycles p5 | p50 | p95 | p50 us");
	for (int k = 0; k < NOPS; k ++) {
		uint32_t *v = B.cyc[k];
		snprintf(line, sizeof line, "%s | %lu | %lu | %lu | %lu | %lu",
			bench_op_names[k], (unsigned long)B.stack_used[k],
			(unsigned long)v[NSAMP * 5 / 100],
			(unsigned long)v[NSAMP / 2],
			(unsigned long)v[NSAMP * 95 / 100],
			(unsigned long)(v[NSAMP / 2] / 160));
		Monitor.println(line);
	}
	Monitor.println("=== end ===");
}

void setup()
{
	Bridge.begin(BRIDGE_BAUD);
	Monitor.begin();
	delay(2000);
	stack_setup = bench_run_job(JOB_SETUP);
	for (int k = 0; k < NOPS; k ++) {
		B.stack_used[k] = bench_run_job(k);
	}
	uint32_t t0 = millis();
	bench_run_job(JOB_TIMING);
	ms_timing = millis() - t0;
	for (int k = 0; k < NOPS; k ++) {
		sort_u32(B.cyc[k], NSAMP);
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

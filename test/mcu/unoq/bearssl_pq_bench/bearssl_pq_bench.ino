/*
 * bearssl-pq on a microcontroller: time and stack of the TLS client key
 * exchange and authentication primitives, classic and ML-KEM-768. The
 * report is repeated every 10 seconds. Build and run with:
 *   Arduino UNO Q (STM32U585, Cortex-M33, Zephyr):
 *     test/mcu/unoq/run.sh bearssl_pq_bench
 *   Arduino Nano RP2040 Connect (RP2040, Cortex-M0+, Mbed OS):
 *     test/mcu/rp2040/run.sh bearssl_pq_bench
 */
#include "bench.h"
#include "bench_run.h"
#include "port.h"
#include "port_serial.h"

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
	char line[240];
	uintptr_t code, rodata, data;

	PORT_OUT.println("=== bearssl-pq " PORT_BOARD " report ===");
	snprintf(line, sizeof line, "result: %s",
		B.fail[0] ? B.fail : "ALL PASS");
	PORT_OUT.println(line);
	bench_addresses(&code, &rodata, &data);
	snprintf(line, sizeof line,
		"defaults %s; CPU %lu Hz; clock %lu Hz; code@%08lx rodata@%08lx data@%08lx; setup stack %lu B; timing %lu ms",
		bench_impl(), (unsigned long)port_cpu_hz(),
		(unsigned long)port_clock_hz(), (unsigned long)code,
		(unsigned long)rodata, (unsigned long)data,
		(unsigned long)stack_setup, (unsigned long)ms_timing);
	PORT_OUT.println(line);
	PORT_OUT.println("op | stack B | ticks p5 | p50 | p95 | p50 us");
	for (int k = 0; k < NOPS; k ++) {
		uint32_t *v = B.cyc[k];
		snprintf(line, sizeof line, "%s | %lu | %lu | %lu | %lu | %lu",
			bench_op_names[k], (unsigned long)B.stack_used[k],
			(unsigned long)v[NSAMP * 5 / 100],
			(unsigned long)v[NSAMP / 2],
			(unsigned long)v[NSAMP * 95 / 100],
			(unsigned long)((uint64_t)v[NSAMP / 2] * 1000000u
				/ port_clock_hz()));
		PORT_OUT.println(line);
	}
	PORT_OUT.println("=== end ===");
}

void setup()
{
	port_serial_begin();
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

/*
 * bearssl-pq on a microcontroller: time and stack of whole TLS client
 * handshakes, replayed from recordings of OpenSSL servers
 * (test/mcu/handshake/record.sh), with the full client profile. The
 * client must send the recorded bytes, its Finished included. The
 * report is repeated every 10 seconds. Build and run with:
 *   Arduino UNO Q (STM32U585, Cortex-M33, Zephyr):
 *     test/mcu/unoq/run.sh bearssl_pq_handshake
 *   Arduino Nano RP2040 Connect (RP2040, Cortex-M0+, Mbed OS):
 *     test/mcu/rp2040/run.sh bearssl_pq_handshake
 */
#include "hs.h"
#include "hs_run.h"
#include "port.h"
#include "port_serial.h"

static uint32_t ms_run;
static bool done = false;

/* Cycles to milliseconds, as "123.4". */
static const char *ms(char *buf, size_t len, uint32_t cyc)
{
	uint64_t us = (uint64_t)cyc * 1000000u / R.hz;

	snprintf(buf, len, "%lu.%lu", (unsigned long)(us / 1000),
		(unsigned long)(us % 1000 / 100));
	return buf;
}

static void report()
{
	char line[200], a[16], b[16], c[16], d[16], e[16];

	PORT_OUT.println("=== bearssl-pq " PORT_BOARD " handshake report ===");
	snprintf(line, sizeof line, "result: %s",
		R.fail[0] ? R.fail : "ALL PASS");
	PORT_OUT.println(line);
	snprintf(line, sizeof line,
		"CPU %lu Hz; clock %lu Hz; %d rounds after one warm-up; run %lu ms",
		(unsigned long)port_cpu_hz(), (unsigned long)R.hz, NSAMP, (unsigned long)ms_run);
	PORT_OUT.println(line);
	PORT_OUT.println("case | version group suite | stack B"
		" | hello p50 ms | rest p50 ms | total p5 | p50 | p95 ms");
	for (size_t k = 0; k < hs_ncases; k ++) {
		const hs_case *hc = &hs_cases[k];
		uint32_t *h = R.cyc[k][PH_HELLO];
		uint32_t *f = R.cyc[k][PH_FLIGHT];
		uint32_t *t = R.cyc[k][PH_TOTAL];

		snprintf(line, sizeof line,
			"%s | %04x %04x %04x | %lu | %s | %s | %s | %s | %s",
			hc->name, hc->version, hc->group, hc->suite,
			(unsigned long)R.stack_used[k],
			ms(a, sizeof a, h[NSAMP / 2]),
			ms(b, sizeof b, f[NSAMP / 2]),
			ms(c, sizeof c, t[NSAMP * 5 / 100]),
			ms(d, sizeof d, t[NSAMP / 2]),
			ms(e, sizeof e, t[NSAMP * 95 / 100]));
		PORT_OUT.println(line);
	}
	PORT_OUT.println("=== end ===");
}

void setup()
{
	port_serial_begin();
	delay(2000);
	uint32_t t0 = millis();
	hs_run_all();
	ms_run = millis() - t0;
	done = true;
}

void loop()
{
	if (done) {
		report();
	}
	delay(10000);
}

/*
 * port.h for Mbed OS (Arduino mbed cores). The clock is the microsecond
 * timer: a Cortex-M0+ has no cycle counter.
 */
#ifdef ARDUINO_ARCH_MBED

#include <string.h>
#include <Arduino.h>
#include <mbed.h>
#ifdef TARGET_RP2040
#include <hardware/clocks.h>
#endif
#include "port.h"

static MBED_ALIGN(8) unsigned char job_stack[PORT_STACK_SIZE];

uint32_t
port_run_job(void (*entry)(int job), int job)
{
	size_t unused;

	/*
	 * Mbed OS writes its own pattern (and a guard word at the low end)
	 * in the stack of a new thread: the job paints the part below its
	 * own frame instead, then runs. Its priority is below the one of the
	 * USB events, so that a long job does not block an upload.
	 */
	rtos::Thread th(osPriorityBelowNormal, sizeof job_stack, job_stack,
		"job");
	th.start([entry, job]() {
		unsigned char *p = job_stack + 16;
		unsigned char *sp = (unsigned char *)__builtin_frame_address(0)
			- 128;

		while (p < sp) {
			*(volatile unsigned char *)p ++ = PORT_STACK_PAINT;
		}
		entry(job);
	});
	th.join();
	for (unused = 16; unused < sizeof job_stack
		&& job_stack[unused] == PORT_STACK_PAINT; unused ++);
	return (uint32_t)(sizeof job_stack - unused);
}

uint32_t
port_clock(void)
{
	return us_ticker_read();
}

uint32_t
port_clock_hz(void)
{
	return 1000000;
}

uint32_t
port_cpu_hz(void)
{
#ifdef TARGET_RP2040
	/* Measured against the crystal oscillator. */
	return 1000 * frequency_count_khz(
		CLOCKS_FC0_SRC_VALUE_CLK_SYS);
#else
	return SystemCoreClock;
#endif
}

#endif

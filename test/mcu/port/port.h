/*
 * Platform side of the MCU sketches: run a job in a thread with a
 * painted stack, and a clock. One implementation per platform
 * (port_zephyr.c, port_mbed.cpp), empty on the others.
 */
#ifndef PORT_H__
#define PORT_H__

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Run entry(job) to its end in a thread whose stack is painted first;
   returns the stack high-water mark, in bytes. */
uint32_t port_run_job(void (*entry)(int job), int job);

/* Free-running clock, and its frequency. It may be slower than the CPU,
   whose frequency is port_cpu_hz(). */
uint32_t port_clock(void);
uint32_t port_clock_hz(void);
uint32_t port_cpu_hz(void);

/* Stack of the job thread, and the value it is painted with. */
#define PORT_STACK_SIZE    32768
#define PORT_STACK_PAINT   0xAA

#ifdef __cplusplus
}
#endif

#endif

/*
 * port.h for Zephyr. The clock counts CPU cycles.
 */
#ifdef __ZEPHYR__

#include <string.h>
#include <zephyr/kernel.h>
#include "port.h"

K_THREAD_STACK_DEFINE(job_stack, PORT_STACK_SIZE);
static struct k_thread job_thread;

static void
job_main(void *p1, void *p2, void *p3)
{
	void (*entry)(int);

	(void)p3;
	entry = (void (*)(int))p1;
	entry((int)(intptr_t)p2);
}

uint32_t
port_run_job(void (*entry)(int job), int job)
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
	memset(buf, PORT_STACK_PAINT, size);
	tid = k_thread_create(&job_thread, job_stack, size, job_main,
		(void *)entry, (void *)(intptr_t)job, NULL,
		K_PRIO_PREEMPT(5), 0, K_NO_WAIT);
	k_thread_join(tid, K_FOREVER);
	for (unused = 0; unused < size && buf[unused] == PORT_STACK_PAINT;
		unused ++);
	return (uint32_t)(size - unused);
}

uint32_t
port_clock(void)
{
	return k_cycle_get_32();
}

uint32_t
port_clock_hz(void)
{
	return (uint32_t)sys_clock_hw_cycles_per_sec();
}

uint32_t
port_cpu_hz(void)
{
	return (uint32_t)sys_clock_hw_cycles_per_sec();
}

#endif

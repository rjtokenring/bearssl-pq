#ifndef MCU_TESTS_H
#define MCU_TESTS_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef NSAMP
#define NSAMP   100
#endif
#define NJOBS   7

struct mcu_results {
	char fail[64];
	int sha3_ok;
	int vectors_ok;
	int acc_done;
	/* In ticks of port_clock(). */
	uint32_t cyc[3][NSAMP];
	uint32_t job_cycles[NJOBS];
	uint32_t stack_used[NJOBS];
};

extern struct mcu_results R;

int mcu_run_job(int idx);
int mcu_num_jobs(void);

#ifdef __cplusplus
}
#endif

#endif

#ifndef HS_RUN_H__
#define HS_RUN_H__

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Timed rounds; each round replays every case once. */
#ifndef NSAMP
#define NSAMP        30
#endif
#define HS_MAXCASES  16

/* Phases: br_ssl_client_reset() (ClientHello), the rest, both. */
#define PH_HELLO   0
#define PH_FLIGHT  1
#define PH_TOTAL   2

struct hs_results {
	/* In ticks of port_clock(), hz per second. */
	uint32_t cyc[HS_MAXCASES][3][NSAMP];
	uint32_t stack_used[HS_MAXCASES];
	uint32_t hz;
	char fail[200];
};

extern struct hs_results R;

/* Replay every case once in a thread with a painted stack, recording
   its stack high-water mark, then NSAMP timed rounds after one warm-up
   round. Each sample row is sorted. */
void hs_run_all(void);

#ifdef __cplusplus
}
#endif

#endif

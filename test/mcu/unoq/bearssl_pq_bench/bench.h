#ifndef BENCH_H__
#define BENCH_H__

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Operations measured; names in bench_op_names[]. */
#define NOPS    11
/* Timed rounds; each round runs every operation once. */
#ifndef NSAMP
#define NSAMP   100
#endif

struct bench_results {
	/* In ticks of port_clock(). */
	uint32_t cyc[NOPS][NSAMP];
	uint32_t stack_used[NOPS];
	char fail[80];
};

extern struct bench_results B;
extern const char *const bench_op_names[NOPS];

/* Default implementations for the target: "m31/i31", "m15/i15", or
   "other" if they are not of the same family. */
const char *bench_impl(void);

/* Keys and signatures for the operations; 0 on success. */
int bench_setup(void);

/* Run operation 'op' once; 1 on success. */
int bench_op(int op);

/* Addresses of some code, constant data and RAM data of the sketch. */
void bench_addresses(uintptr_t *code, uintptr_t *rodata, uintptr_t *data);

#ifdef __cplusplus
}
#endif

#endif

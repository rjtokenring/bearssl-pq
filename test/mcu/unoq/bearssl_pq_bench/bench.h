#ifndef BENCH_H__
#define BENCH_H__

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Operations measured; names in bench_op_names[]. */
#define NOPS    11
/* Timed rounds; each round runs every operation once. */
#define NSAMP   100

struct bench_results {
	uint32_t cyc[NOPS][NSAMP];
	uint32_t stack_used[NOPS];
	char fail[80];
	int defaults_match;
};

extern struct bench_results B;
extern const char *const bench_op_names[NOPS];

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

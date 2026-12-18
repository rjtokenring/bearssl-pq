/*
 * On-target checks of the bearssl-pq SHA-3 and ML-KEM-768 code
 * (Zephyr, Arduino UNO Q MCU). Each job runs in its own thread with a
 * freshly painted stack, so its stack high-water mark can be read.
 */
#include <string.h>
#include <zephyr/kernel.h>
#include "bearssl.h"
#include "mcu_tests.h"
#include "mlkem_vectors.h"   /* copied from test/ by run.sh */

#define STACK_SIZE   32768

/*
 * Stack bound of one ML-KEM operation, the work buffer being elsewhere
 * (about 2 kB measured; 12 to 20 kB when everything was on the stack).
 */
#define MLKEM_STACK_MAX   4096

K_THREAD_STACK_DEFINE(job_stack, STACK_SIZE);
static struct k_thread job_thread;

struct mcu_results R;

static unsigned char ek[BR_MLKEM768_EK_SIZE];
static unsigned char dk[BR_MLKEM768_DK_SIZE];
static unsigned char ct[BR_MLKEM768_CT_SIZE];
static unsigned char ct_rnd[BR_MLKEM768_CT_SIZE];
/* Outside of the job stacks: their high-water mark is the stack alone. */
static unsigned char mlkem_work[BR_MLKEM768_TMP_WORK_BUFFER_SIZE];

static int
hexval(int c)
{
	return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10;
}

static size_t
t_hex2bin(unsigned char *dst, const char *src)
{
	size_t n = 0;

	while (src[0] && src[1]) {
		dst[n ++] = (unsigned char)((hexval(src[0]) << 4) | hexval(src[1]));
		src += 2;
	}
	return n;
}

static void
fail(const char *what)
{
	if (R.fail[0] == 0) {
		strncpy(R.fail, what, sizeof R.fail - 1);
	}
}

static void
check(const char *what, const void *a, const void *b, size_t len)
{
	if (memcmp(a, b, len) != 0) {
		fail(what);
	}
}

static void
sha256_check(const char *what, const void *data, size_t len,
	const unsigned char *ref)
{
	br_sha256_context hc;
	unsigned char out[32];

	br_sha256_init(&hc);
	br_sha256_update(&hc, data, len);
	br_sha256_out(&hc, out);
	check(what, out, ref, 32);
}

/* SHA-3: FIPS 202 "abc" examples, and lengths around the rate. */
static void
job_sha3(void)
{
	static const struct {
		int size;
		size_t len;
		int abc;
		const char *ref;
	} kat[] = {
		{ 256, 3, 1, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532" },
		{ 512, 3, 1, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
			  "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0" },
		/* Python hashlib, message byte j = (j * 0x2F + 0x11) mod 256. */
		{ 256, 135, 0, "dccfad067b3d792213a73e1fc4a409ed8853c81f824f098d814b814b5b38f37b" },
		{ 256, 136, 0, "1d7a92a74b3d6f160054413e9aabff8d24297131b7d1c1540865f76701f6c9d8" },
		{ 512, 71, 0, "3e4bd5175157f305029759368172ce594fdb8bcc99356323b8b88ebc4f4d5337"
			  "a65fe603f5b718649cd6dbdc6249b1ecf9331c762d0df2ebb9a228bc389f9553" },
		{ 512, 72, 0, "4c5c5d149d8b3880066b4fbfeec4f9d93de02c07faf9e6eaee039e1a5e060137"
			  "6eea2184b435c541becc3cceed6db3d40fedba5acf171304893bb6b0f48f1a3e" },
	};
	unsigned char msg[200], out[64], ref[64];
	size_t u, v;

	for (u = 0; u < sizeof kat / sizeof kat[0]; u ++) {
		br_sha3_context cc;

		if (kat[u].abc) {
			memcpy(msg, "abc", 3);
		} else {
			for (v = 0; v < kat[u].len; v ++) {
				msg[v] = (unsigned char)(v * 0x2F + 0x11);
			}
		}
		t_hex2bin(ref, kat[u].ref);
		br_sha3_init(&cc, kat[u].size);
		for (v = 0; v < kat[u].len; v ++) {
			br_sha3_update(&cc, msg + v, 1);
		}
		br_sha3_out(&cc, out);
		check("SHA3 KAT", out, ref, (size_t)kat[u].size >> 3);
		R.sha3_ok ++;
	}
}

/* 100 accumulated vectors as in Go's crypto/mlkem TestAccumulated (-short). */
static void
job_accumulated(void)
{
	unsigned char seed[64], m[32], k[32], k_dec[32], k_rnd[32], out[32], ref[32];
	br_shake_context rng, acc;
	int i;

	br_shake_init(&rng, 128);
	br_shake_flip(&rng);
	br_shake_init(&acc, 128);
	for (i = 0; i < 100; i ++) {
		br_shake_produce(&rng, seed, sizeof seed);
		br_shake_produce(&rng, m, sizeof m);
		br_shake_produce(&rng, ct_rnd, sizeof ct_rnd);
		if (!br_mlkem768_keygen(ek, dk, seed,
				mlkem_work, sizeof mlkem_work)
			|| !br_mlkem768_encaps(ct, k, ek, m,
					mlkem_work, sizeof mlkem_work)
			|| !br_mlkem768_decaps(k_dec, ct, dk,
					mlkem_work, sizeof mlkem_work)
			|| !br_mlkem768_decaps(k_rnd, ct_rnd, dk,
					mlkem_work, sizeof mlkem_work))
		{
			fail("accumulated: call failed");
			return;
		}
		check("accumulated: decaps", k_dec, k, 32);
		br_shake_inject(&acc, ek, sizeof ek);
		br_shake_inject(&acc, ct, sizeof ct);
		br_shake_inject(&acc, k, sizeof k);
		br_shake_inject(&acc, k_rnd, sizeof k_rnd);
		R.acc_done ++;
	}
	br_shake_flip(&acc);
	br_shake_produce(&acc, out, sizeof out);
	t_hex2bin(ref, "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415");
	check("accumulated: hash", out, ref, 32);
}

/* OpenSSL key generation, CCTV unlucky and strcmp vectors. */
static void
job_vectors(void)
{
	unsigned char k[32], k_dec[32];

	if (!br_mlkem768_keygen(ek, dk, mlkem_keygen_seed,
			mlkem_work, sizeof mlkem_work)) {
		fail("keygen vector: call failed");
	}
	sha256_check("keygen vector: ek", ek, sizeof ek, mlkem_keygen_ek_sha256);
	sha256_check("keygen vector: dk", dk, sizeof dk, mlkem_keygen_dk_sha256);
	if (!br_mlkem768_encaps(ct, k, mlkem_unlucky_dk + 1152, mlkem_unlucky_m,
			mlkem_work, sizeof mlkem_work)
		|| !br_mlkem768_decaps(k_dec, ct, mlkem_unlucky_dk,
				mlkem_work, sizeof mlkem_work))
	{
		fail("unlucky: call failed");
	}
	sha256_check("unlucky: ct", ct, sizeof ct, mlkem_unlucky_c_sha256);
	check("unlucky: K", k, mlkem_unlucky_K, 32);
	check("unlucky: decaps", k_dec, mlkem_unlucky_K, 32);
	if (!br_mlkem768_decaps(k_dec, mlkem_strcmp_c, mlkem_strcmp_dk,
			mlkem_work, sizeof mlkem_work))
	{
		fail("strcmp: call failed");
	}
	check("strcmp: K", k_dec, mlkem_strcmp_K, 32);
	R.vectors_ok = 1;
}

/* Timing: NSAMP calls of each operation, cycles per call. */
static void
job_timing(void)
{
	unsigned char seed[64], m[32], k[32];
	int i;

	memset(seed, 'T', sizeof seed);
	memset(m, 'M', sizeof m);
	br_mlkem768_keygen(ek, dk, seed, mlkem_work, sizeof mlkem_work);
	br_mlkem768_encaps(ct, k, ek, m, mlkem_work, sizeof mlkem_work);
	for (i = 0; i < NSAMP; i ++) {
		uint32_t t0, t1, t2, t3;

		seed[0] = (unsigned char)i;
		m[0] = (unsigned char)i;
		t0 = k_cycle_get_32();
		br_mlkem768_keygen(ek, dk, seed, mlkem_work, sizeof mlkem_work);
		t1 = k_cycle_get_32();
		br_mlkem768_encaps(ct, k, ek, m, mlkem_work, sizeof mlkem_work);
		t2 = k_cycle_get_32();
		br_mlkem768_decaps(k, ct, dk, mlkem_work, sizeof mlkem_work);
		t3 = k_cycle_get_32();
		R.cyc[0][i] = t1 - t0;
		R.cyc[1][i] = t2 - t1;
		R.cyc[2][i] = t3 - t2;
	}
}

/* One operation per job, for the stack high-water mark. */
static void
job_keygen(void)
{
	unsigned char seed[64];

	memset(seed, 1, sizeof seed);
	br_mlkem768_keygen(ek, dk, seed, mlkem_work, sizeof mlkem_work);
}

static void
job_encaps(void)
{
	unsigned char m[32], k[32];

	memset(m, 2, sizeof m);
	br_mlkem768_encaps(ct, k, ek, m, mlkem_work, sizeof mlkem_work);
}

static void
job_decaps(void)
{
	unsigned char k[32];

	br_mlkem768_decaps(k, ct, dk, mlkem_work, sizeof mlkem_work);
}

static void (*const jobs[])(void) = {
	job_sha3, job_vectors, job_accumulated, job_timing,
	job_keygen, job_encaps, job_decaps
};

static void
job_entry(void *p1, void *p2, void *p3)
{
	(void)p2;
	(void)p3;
	jobs[(int)(intptr_t)p1]();
}

int
mcu_run_job(int idx)
{
	unsigned char *buf;
	size_t size, unused;
	k_tid_t tid;
	uint32_t t0;

	/*
	 * Paint the whole stack, run the job, then count the bytes at the
	 * low end (the stack grows down) that are still untouched.
	 */
	buf = (unsigned char *)K_THREAD_STACK_BUFFER(job_stack);
	size = K_THREAD_STACK_SIZEOF(job_stack);
	memset(buf, 0xAA, size);
	t0 = k_cycle_get_32();
	tid = k_thread_create(&job_thread, job_stack, size, job_entry,
		(void *)(intptr_t)idx, NULL, NULL,
		K_PRIO_PREEMPT(5), 0, K_NO_WAIT);
	k_thread_join(tid, K_FOREVER);
	R.job_cycles[idx] = k_cycle_get_32() - t0;
	for (unused = 0; unused < size && buf[unused] == 0xAA; unused ++);
	R.stack_used[idx] = (uint32_t)(size - unused);
	if ((jobs[idx] == job_keygen || jobs[idx] == job_encaps
		|| jobs[idx] == job_decaps) && R.stack_used[idx] > MLKEM_STACK_MAX)
	{
		fail("mlkem stack over 4096 B");
	}
	return unused > 0 ? 0 : -1;
}

int
mcu_num_jobs(void)
{
	return (int)(sizeof jobs / sizeof jobs[0]);
}

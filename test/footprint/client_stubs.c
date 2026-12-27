/*
 * Environment of client_min.c for a bare link: entry point, network
 * stubs, one trust anchor and the few C library functions BearSSL calls.
 * Its size is the same for every profile.
 */
#include <stddef.h>
#include "bearssl.h"

int fp_client(const char *host, unsigned char *data, size_t len);

static unsigned char ta_dn[] = { 0x30, 0x00 };
static unsigned char ta_q[65] = { 0x04 };

const br_x509_trust_anchor fp_tas[] = {
	{ { ta_dn, sizeof ta_dn }, BR_X509_TA_CA,
		{ BR_KEYTYPE_EC, { .ec = { BR_EC_secp256r1, ta_q, sizeof ta_q } } } }
};
const size_t fp_tas_num = 1;

volatile int fp_net;

int
fp_sock_read(void *ctx, unsigned char *buf, size_t len)
{
	(void)ctx;
	if (len > 0) {
		buf[0] = (unsigned char)fp_net;
	}
	return fp_net;
}

int
fp_sock_write(void *ctx, const unsigned char *buf, size_t len)
{
	(void)ctx;
	fp_net = buf[0];
	return (int)len;
}

void *
memcpy(void *d, const void *s, size_t n)
{
	unsigned char *dd = d;
	const unsigned char *ss = s;

	while (n -- > 0) {
		*dd ++ = *ss ++;
	}
	return d;
}

void *
memmove(void *d, const void *s, size_t n)
{
	unsigned char *dd = d;
	const unsigned char *ss = s;

	if (dd < ss) {
		while (n -- > 0) {
			*dd ++ = *ss ++;
		}
	} else {
		while (n -- > 0) {
			dd[n] = ss[n];
		}
	}
	return d;
}

void *
memset(void *d, int c, size_t n)
{
	unsigned char *dd = d;

	while (n -- > 0) {
		*dd ++ = (unsigned char)c;
	}
	return d;
}

int
memcmp(const void *a, const void *b, size_t n)
{
	const unsigned char *aa = a, *bb = b;

	for (; n > 0; n --, aa ++, bb ++) {
		if (*aa != *bb) {
			return *aa - *bb;
		}
	}
	return 0;
}

size_t
strlen(const char *s)
{
	size_t n = 0;

	while (s[n]) {
		n ++;
	}
	return n;
}

void
fp_entry(void)
{
	static unsigned char data[64];

	fp_client("example.com", data, sizeof data);
}

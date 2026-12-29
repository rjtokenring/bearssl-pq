/*
 * Seed recorder for fuzz_client13.
 *
 * Connects the client of fuzz_client13 (fz_client13_setup(), with the
 * real record protection) to a TLS server on 127.0.0.1, typically
 * 'openssl s_server', and records what the server sends. The client is
 * deterministic: the harness sends the same ClientHello, so the recorded
 * bytes take it through the same handshake. Each protected record is
 * then rewritten with the null protection (fz_set_null13()) around the
 * plaintext that the client decrypted. Last, the seed is replayed with
 * fz_run_engine() in a fresh null-protection client, as the harness
 * does: it must reach the application data with no error.
 *
 * Usage: rec_tls13 port seed_file
 * Exit status: 0 if the seed was written and replays to the end.
 */

#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "fuzz_common.h"

typedef struct {
	unsigned char *buf;
	size_t len, cap;
} bytes;

static void
add(bytes *b, const void *data, size_t len)
{
	if (b->len + len > b->cap) {
		b->cap = (b->len + len) * 2;
		b->buf = realloc(b->buf, b->cap);
		if (b->buf == NULL) {
			abort();
		}
	}
	memcpy(b->buf + b->len, data, len);
	b->len += len;
}

/* What the server sent, the decrypted records (each one preceded by
   its length on two bytes), in order, and the seed. Global, so that
   LeakSanitizer sees them as reachable at exit. */
static bytes raw, plain, seed;
static size_t plain_count;

static void
log_plain(const unsigned char *p, size_t len)
{
	unsigned char h[2];

	h[0] = (unsigned char)(len >> 8);
	h[1] = (unsigned char)len;
	add(&plain, h, 2);
	add(&plain, p, len);
	plain_count ++;
}

/*
 * Decryption classes that call the real TLS 1.3 ones and log the
 * plaintext of each record they accept.
 */
static const br_sslrec_in_gcm_class log_in_gcm;
static const br_sslrec_in_chapol_class log_in_chapol;

static int
gcm_check_length(const br_sslrec_in_class *const *ctx, size_t rlen)
{
	return br_sslrec_in_gcm13_vtable.inner.check_length(ctx, rlen);
}

static unsigned char *
gcm_decrypt(const br_sslrec_in_class **ctx,
	int record_type, unsigned version, void *data, size_t *data_len)
{
	unsigned char *p;

	p = br_sslrec_in_gcm13_vtable.inner.decrypt(ctx,
		record_type, version, data, data_len);
	if (p != NULL) {
		log_plain(p, *data_len);
	}
	return p;
}

static void
gcm_init(const br_sslrec_in_gcm_class **ctx,
	const br_block_ctr_class *bc_impl, const void *key, size_t key_len,
	br_ghash gh_impl, const void *iv)
{
	br_sslrec_in_gcm13_vtable.init(ctx, bc_impl, key, key_len,
		gh_impl, iv);
	*ctx = &log_in_gcm;
}

static int
chapol_check_length(const br_sslrec_in_class *const *ctx, size_t rlen)
{
	return br_sslrec_in_chapol13_vtable.inner.check_length(ctx, rlen);
}

static unsigned char *
chapol_decrypt(const br_sslrec_in_class **ctx,
	int record_type, unsigned version, void *data, size_t *data_len)
{
	unsigned char *p;

	p = br_sslrec_in_chapol13_vtable.inner.decrypt(ctx,
		record_type, version, data, data_len);
	if (p != NULL) {
		log_plain(p, *data_len);
	}
	return p;
}

static void
chapol_init(const br_sslrec_in_chapol_class **ctx,
	br_chacha20_run ichacha, br_poly1305_run ipoly,
	const void *key, const void *iv)
{
	br_sslrec_in_chapol13_vtable.init(ctx, ichacha, ipoly, key, iv);
	*ctx = &log_in_chapol;
}

static const br_sslrec_in_gcm_class log_in_gcm = {
	{
		sizeof(br_sslrec_gcm13_context),
		&gcm_check_length,
		&gcm_decrypt
	},
	&gcm_init
};

static const br_sslrec_in_chapol_class log_in_chapol = {
	{
		sizeof(br_sslrec_chapol_context),
		&chapol_check_length,
		&chapol_decrypt
	},
	&chapol_init
};

/*
 * Run the engine over the socket, in the same order of operations as
 * fz_run_engine(). Stops at the end of the connection, or after 5
 * seconds without data from the server.
 */
static void
run_socket(br_ssl_engine_context *eng, int fd)
{
	static const char req[] = "GET / HTTP/1.0\r\n\r\n";
	int sent_app;

	sent_app = 0;
	for (;;) {
		unsigned st;
		unsigned char *buf;
		size_t blen;
		ssize_t n;
		struct pollfd pf;

		st = br_ssl_engine_current_state(eng);
		if (st == BR_SSL_CLOSED) {
			return;
		}
		if (st & BR_SSL_SENDREC) {
			buf = br_ssl_engine_sendrec_buf(eng, &blen);
			/* As in the harness, the bytes count as sent even
			   if the server is gone. */
			if (write(fd, buf, blen) < 0) {
				/* ignored */
			}
			br_ssl_engine_sendrec_ack(eng, blen);
			continue;
		}
		if (st & BR_SSL_RECVAPP) {
			br_ssl_engine_recvapp_buf(eng, &blen);
			br_ssl_engine_recvapp_ack(eng, blen);
			continue;
		}
		if ((st & BR_SSL_SENDAPP) && !sent_app) {
			buf = br_ssl_engine_sendapp_buf(eng, &blen);
			if (blen > sizeof req - 1) {
				blen = sizeof req - 1;
			}
			memcpy(buf, req, blen);
			br_ssl_engine_sendapp_ack(eng, blen);
			br_ssl_engine_flush(eng, 0);
			sent_app = 1;
			continue;
		}
		if (st & BR_SSL_RECVREC) {
			pf.fd = fd;
			pf.events = POLLIN;
			pf.revents = 0;
			if (poll(&pf, 1, 5000) <= 0) {
				return;
			}
			buf = br_ssl_engine_recvrec_buf(eng, &blen);
			n = read(fd, buf, blen);
			if (n <= 0) {
				return;
			}
			add(&raw, buf, (size_t)n);
			br_ssl_engine_recvrec_ack(eng, (size_t)n);
			continue;
		}
		return;
	}
}

/*
 * Rewrite the recorded stream: every complete record of type 23
 * (protected) gets the next decrypted plaintext, with a zero tag; the
 * other records are copied. Stops at the first protected record that
 * the client did not decrypt. Returns the number of protected records.
 */
static size_t
convert(bytes *out)
{
	static const unsigned char tag[16] = { 0 };
	size_t off, poff, k;

	off = 0;
	poff = 0;
	k = 0;
	while (raw.len - off >= 5) {
		const unsigned char *r;
		size_t rlen;

		r = raw.buf + off;
		rlen = ((size_t)r[3] << 8) | r[4];
		if (raw.len - off < 5 + rlen) {
			break;
		}
		if (r[0] == 23) {
			unsigned char hdr[5];
			size_t plen;

			if (k == plain_count) {
				break;
			}
			plen = ((size_t)plain.buf[poff] << 8)
				| plain.buf[poff + 1];
			hdr[0] = 23;
			hdr[1] = r[1];
			hdr[2] = r[2];
			hdr[3] = (unsigned char)((plen + 16) >> 8);
			hdr[4] = (unsigned char)(plen + 16);
			add(out, hdr, 5);
			add(out, plain.buf + poff + 2, plen);
			add(out, tag, sizeof tag);
			poff += 2 + plen;
			k ++;
		} else {
			add(out, r, 5 + rlen);
		}
		off += 5 + rlen;
	}
	return k;
}

static fz_client cl;

int
main(int argc, char *argv[])
{
	struct sockaddr_in sa;
	br_ssl_engine_context *eng;
	size_t nprot;
	int fd, err, got;
	FILE *f;

	if (argc != 3) {
		fprintf(stderr, "usage: %s port seed_file\n", argv[0]);
		return EXIT_FAILURE;
	}
	signal(SIGPIPE, SIG_IGN);

	/* Record, with the real record protection. */
	if (!fz_client13_setup(&cl, 0, 0)) {
		fprintf(stderr, "client setup failed\n");
		return EXIT_FAILURE;
	}
	eng = &cl.sc.eng;
	br_ssl_engine_set_gcm13(eng, &log_in_gcm, &br_sslrec_out_gcm13_vtable);
	br_ssl_engine_set_chapol13(eng,
		&log_in_chapol, &br_sslrec_out_chapol13_vtable);
	fd = socket(AF_INET, SOCK_STREAM, 0);
	memset(&sa, 0, sizeof sa);
	sa.sin_family = AF_INET;
	sa.sin_port = htons((unsigned short)atoi(argv[1]));
	if (fd < 0 || inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr) != 1
		|| connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0)
	{
		perror("connect");
		return EXIT_FAILURE;
	}
	run_socket(eng, fd);
	close(fd);
	err = br_ssl_engine_last_error(eng);
	if (err != BR_ERR_OK) {
		fprintf(stderr, "%s: recording failed, client error %d\n",
			argv[2], err);
		return EXIT_FAILURE;
	}

	/* Null protection, and replay as in the harness. */
	nprot = convert(&seed);
	if (!fz_client13_setup(&cl, 0, 1)) {
		fprintf(stderr, "client setup failed\n");
		return EXIT_FAILURE;
	}
	got = fz_run_engine(&cl.sc.eng, seed.buf, seed.len);
	err = br_ssl_engine_last_error(&cl.sc.eng);
	if (!got || err != BR_ERR_OK) {
		fprintf(stderr, "%s: replay failed: client error %d,"
			" application data: %s\n", argv[2], err,
			got ? "yes" : "no");
		return EXIT_FAILURE;
	}

	f = fopen(argv[2], "wb");
	if (f == NULL || fwrite(seed.buf, 1, seed.len, f) != seed.len
		|| fclose(f) != 0)
	{
		perror(argv[2]);
		return EXIT_FAILURE;
	}
	printf("%s: %lu bytes, %lu protected records\n", argv[2],
		(unsigned long)seed.len, (unsigned long)nprot);
	return EXIT_SUCCESS;
}

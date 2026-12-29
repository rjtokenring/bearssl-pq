/*
 * Seed generator for fuzz_client, fuzz_server and fuzz_server13.
 *
 * Runs in-memory handshakes between a BearSSL client and a BearSSL
 * server (configurations from tls_common.c) and records each direction:
 *   - what the server sends to the harness client (flavor 0) is written
 *     to <client_dir>/hs-sN, one file per server flavor N;
 *   - what a client sends to the harness server (flavor 0) is written
 *     to <server_dir>/hs-cN, one file per client flavor N.
 *   - what the TLS 1.3 clients send to the TLS 1.3 servers, with null
 *     records, is written to <server13_dir>/hs-sN-cM, for the server
 *     flavor N (also the first byte of the file) and client flavor M.
 * Since RNGs and time are fixed, replaying a seed in the harness goes
 * through the complete handshake and into application data.
 *
 * Usage: gen_seeds <client_dir> <server_dir> <server13_dir>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz_common.h"

typedef struct {
	unsigned char *buf;
	size_t len, cap;
} recbuf;

static void
rec_add(recbuf *r, const void *data, size_t len)
{
	if (r->len + len > r->cap) {
		r->cap = (r->len + len) * 2;
		r->buf = realloc(r->buf, r->cap);
		if (r->buf == NULL) {
			abort();
		}
	}
	memcpy(r->buf + r->len, data, len);
	r->len += len;
}

/*
 * Move as many bytes as possible from 'src' to 'dst', recording them.
 */
static int
transfer(br_ssl_engine_context *src, br_ssl_engine_context *dst, recbuf *r)
{
	unsigned char *s, *d;
	size_t slen, dlen;

	s = br_ssl_engine_sendrec_buf(src, &slen);
	if (s == NULL) {
		return 0;
	}
	d = br_ssl_engine_recvrec_buf(dst, &dlen);
	if (d == NULL) {
		return 0;
	}
	if (dlen > slen) {
		dlen = slen;
	}
	memcpy(d, s, dlen);
	rec_add(r, s, dlen);
	br_ssl_engine_sendrec_ack(src, dlen);
	br_ssl_engine_recvrec_ack(dst, dlen);
	return 1;
}

static int
app_step(br_ssl_engine_context *eng, const char *msg, int *sent, int *got)
{
	unsigned char *buf;
	size_t len;
	int progress;

	progress = 0;
	buf = br_ssl_engine_recvapp_buf(eng, &len);
	if (buf != NULL) {
		br_ssl_engine_recvapp_ack(eng, len);
		*got = 1;
		progress = 1;
	}
	if (msg != NULL && !*sent) {
		buf = br_ssl_engine_sendapp_buf(eng, &len);
		if (buf != NULL) {
			size_t mlen = strlen(msg);

			if (mlen > len) {
				mlen = len;
			}
			memcpy(buf, msg, mlen);
			br_ssl_engine_sendapp_ack(eng, mlen);
			br_ssl_engine_flush(eng, 0);
			*sent = 1;
			progress = 1;
		}
	}
	return progress;
}

static int
run_pair(fz_client *c, fz_server *s, recbuf *c2s, recbuf *s2c)
{
	br_ssl_engine_context *ce, *se;
	int c_sent, c_got, s_sent, s_got, closing, i;

	ce = &c->sc.eng;
	se = &s->sc.eng;
	c_sent = c_got = s_sent = s_got = closing = 0;
	for (i = 0; i < 100000; i ++) {
		int progress;

		progress = 0;
		progress |= transfer(ce, se, c2s);
		progress |= transfer(se, ce, s2c);
		progress |= app_step(ce, "GET / HTTP/1.0\r\n\r\n",
			&c_sent, &c_got);
		progress |= app_step(se, s_got
			? "HTTP/1.0 200 OK\r\n\r\nhello\n" : NULL,
			&s_sent, &s_got);
		if (c_got && !closing) {
			br_ssl_engine_close(ce);
			closing = 1;
			progress = 1;
		}
		if (br_ssl_engine_current_state(ce) == BR_SSL_CLOSED
			&& br_ssl_engine_current_state(se) == BR_SSL_CLOSED)
		{
			break;
		}
		if (!progress) {
			break;
		}
	}
	if (br_ssl_engine_last_error(ce) != BR_ERR_OK
		|| br_ssl_engine_last_error(se) != BR_ERR_OK || !c_got)
	{
		fprintf(stderr, "handshake failed: client err=%d"
			" server err=%d got=%d\n",
			br_ssl_engine_last_error(ce),
			br_ssl_engine_last_error(se), c_got);
		return 0;
	}
	return 1;
}

/*
 * Replay a seed of fuzz_server13 as the harness does: it must reach the
 * application data, with no error.
 */
static int
replay13(fz_server *s, const recbuf *r)
{
	return fz_server13_setup(s, r->buf[0])
		&& fz_run_engine(&s->sc.eng, r->buf + 1, r->len - 1)
		&& br_ssl_engine_last_error(&s->sc.eng) == BR_ERR_OK;
}

static void
write_file(const char *dir, const char *name, const recbuf *r)
{
	char path[1024];
	FILE *f;

	snprintf(path, sizeof path, "%s/%s", dir, name);
	f = fopen(path, "wb");
	if (f == NULL || fwrite(r->buf, 1, r->len, f) != r->len) {
		perror(path);
		exit(EXIT_FAILURE);
	}
	fclose(f);
	printf("%s: %zu bytes\n", path, r->len);
}

static fz_client cl;
static fz_server sv;

int
main(int argc, char *argv[])
{
	int f, ok;
	char name[32];

	if (argc != 4) {
		fprintf(stderr, "usage: %s client_dir server_dir"
			" server13_dir\n", argv[0]);
		return EXIT_FAILURE;
	}
	ok = 1;
	for (f = 0; f < FZ_SERVER_FLAVORS; f ++) {
		recbuf c2s = { 0 }, s2c = { 0 };

		fz_client_setup(&cl, 0);
		fz_server_setup(&sv, f);
		if (run_pair(&cl, &sv, &c2s, &s2c)) {
			snprintf(name, sizeof name, "hs-s%d", f);
			write_file(argv[1], name, &s2c);
		} else {
			fprintf(stderr, "  (server flavor %d)\n", f);
			ok = 0;
		}
		free(c2s.buf);
		free(s2c.buf);
	}
	for (f = 0; f < FZ_CLIENT_FLAVORS; f ++) {
		recbuf c2s = { 0 }, s2c = { 0 };

		fz_client_setup(&cl, f);
		fz_server_setup(&sv, 0);
		if (run_pair(&cl, &sv, &c2s, &s2c)) {
			snprintf(name, sizeof name, "hs-c%d", f);
			write_file(argv[2], name, &c2s);
		} else {
			fprintf(stderr, "  (client flavor %d)\n", f);
			ok = 0;
		}
		free(c2s.buf);
		free(s2c.buf);
	}
	for (f = 0; f < FZ_SERVER13_FLAVORS * FZ_CLIENT13_FLAVORS; f ++) {
		recbuf c2s = { 0 }, s2c = { 0 };
		int sf, cf, hrr;
		unsigned char h;

		sf = f / FZ_CLIENT13_FLAVORS;
		cf = f % FZ_CLIENT13_FLAVORS;
		h = (unsigned char)sf;
		rec_add(&c2s, &h, 1);
		fz_client13_setup(&cl, cf, 1);
		fz_server13_setup(&sv, sf);
		hrr = (sf & 2) != 0;
		if (run_pair(&cl, &sv, &c2s, &s2c)
			&& (cl.sc.tls13_hrr != 0) == hrr
			&& replay13(&sv, &c2s))
		{
			snprintf(name, sizeof name, "hs-s%d-c%d", sf, cf);
			write_file(argv[3], name, &c2s);
		} else {
			fprintf(stderr, "  (TLS 1.3, server flavor %d,"
				" client flavor %d)\n", sf, cf);
			ok = 0;
		}
		free(c2s.buf);
		free(s2c.buf);
	}
	return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}

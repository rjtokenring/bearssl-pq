/*
 * Recorder of the handshake replay cases (see
 * test/mcu/unoq/bearssl_pq_handshake/hs.h).
 *
 * Connects the deterministic client of hs_client_config() to a TLS
 * server on 127.0.0.1, typically 'openssl s_server', and records the
 * bytes of both directions until the client completes the handshake.
 * The recording is then replayed with hs_replay() in a fresh client,
 * as the MCU sketch does. On success, prints a C fragment for
 * hs_records.h: the two byte arrays and NAME_CASE, the hs_case
 * initializer.
 *
 * Usage: record NAME FLAGS PORT
 *   NAME    C identifier of the case ('_' printed as '-' in its name)
 *   FLAGS   letters: m (HS_MLKEM), 2 (HS_TLS12), c (HS_CERT), or -
 * Exit status: 0 if the case was recorded and replays.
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

#include "hs.h"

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

/* Global, so that LeakSanitizer sees them as reachable at exit. */
static bytes s2c, c2s;
static hs_client cl;

/*
 * Run the engine over the socket, in the order of operations of
 * hs_replay(), until the client completes the handshake. Returns 1 on
 * success.
 */
static int
run_socket(br_ssl_engine_context *eng, int fd)
{
	for (;;) {
		unsigned st;
		unsigned char *buf;
		size_t len;
		ssize_t n;
		struct pollfd pf;

		st = br_ssl_engine_current_state(eng);
		if (st == BR_SSL_CLOSED) {
			return 0;
		}
		if (st & BR_SSL_SENDREC) {
			buf = br_ssl_engine_sendrec_buf(eng, &len);
			if (write(fd, buf, len) != (ssize_t)len) {
				return 0;
			}
			add(&c2s, buf, len);
			br_ssl_engine_sendrec_ack(eng, len);
			continue;
		}
		if (st & BR_SSL_SENDAPP) {
			return 1;
		}
		if (st & BR_SSL_RECVREC) {
			pf.fd = fd;
			pf.events = POLLIN;
			pf.revents = 0;
			if (poll(&pf, 1, 5000) <= 0) {
				return 0;
			}
			buf = br_ssl_engine_recvrec_buf(eng, &len);
			n = read(fd, buf, len);
			if (n <= 0) {
				return 0;
			}
			add(&s2c, buf, (size_t)n);
			br_ssl_engine_recvrec_ack(eng, (size_t)n);
			continue;
		}
		return 0;
	}
}

static void
print_array(const char *id, const char *dir, const bytes *b)
{
	size_t u;

	printf("static const unsigned char %s_%s[] = {", id, dir);
	for (u = 0; u < b->len; u ++) {
		printf("%s0x%02X%s", u % 12 == 0 ? "\n\t" : "", b->buf[u],
			u + 1 < b->len ? (u % 12 == 11 ? "," : ", ") : "");
	}
	printf("\n};\n");
}

int
main(int argc, char *argv[])
{
	struct sockaddr_in sa;
	br_ssl_engine_context *eng;
	hs_case k;
	char name[64], msg[160];
	const char *p;
	unsigned flags, v;
	int fd, ok;
	size_t u;

	if (argc != 4 || strlen(argv[1]) >= sizeof name) {
		fprintf(stderr, "usage: %s NAME FLAGS PORT\n", argv[0]);
		return EXIT_FAILURE;
	}
	flags = 0;
	for (p = argv[2]; *p; p ++) {
		switch (*p) {
		case 'm': flags |= HS_MLKEM; break;
		case '2': flags |= HS_TLS12; break;
		case 'c': flags |= HS_CERT; break;
		case '-': break;
		default:
			fprintf(stderr, "unknown flag '%c'\n", *p);
			return EXIT_FAILURE;
		}
	}
	for (u = 0; argv[1][u]; u ++) {
		name[u] = argv[1][u] == '_' ? '-' : argv[1][u];
	}
	name[u] = 0;
	signal(SIGPIPE, SIG_IGN);

	hs_client_config(&cl, flags);
	eng = &cl.sc.eng;
	if (!br_ssl_client_reset(&cl.sc, HS_SERVER_NAME, 0)) {
		fprintf(stderr, "%s: reset failed\n", name);
		return EXIT_FAILURE;
	}
	fd = socket(AF_INET, SOCK_STREAM, 0);
	memset(&sa, 0, sizeof sa);
	sa.sin_family = AF_INET;
	sa.sin_port = htons((unsigned short)atoi(argv[3]));
	if (fd < 0 || inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr) != 1
		|| connect(fd, (struct sockaddr *)&sa, sizeof sa) < 0)
	{
		perror("connect");
		return EXIT_FAILURE;
	}
	ok = run_socket(eng, fd);
	close(fd);
	if (!ok) {
		fprintf(stderr, "%s: recording failed, client error %d\n",
			name, br_ssl_engine_last_error(eng));
		return EXIT_FAILURE;
	}

	memset(&k, 0, sizeof k);
	k.name = name;
	k.flags = flags;
	k.version = v = br_ssl_engine_get_version(eng);
	k.group = v == BR_TLS13 ? br_ssl_engine_get_tls13_group(eng)
		: (unsigned)br_ssl_engine_get_ecdhe_curve(eng);
	k.suite = eng->session.cipher_suite;
	k.s2c = s2c.buf;
	k.s2c_len = s2c.len;
	k.c2s = c2s.buf;
	k.c2s_len = c2s.len;
	if (!hs_replay(&cl, &k, NULL, NULL, msg, sizeof msg)) {
		fprintf(stderr, "%s: replay failed: %s\n", name, msg);
		return EXIT_FAILURE;
	}

	printf("\n/* %s: %lu bytes from the server, %lu from the client */\n",
		name, (unsigned long)s2c.len, (unsigned long)c2s.len);
	print_array(argv[1], "s2c", &s2c);
	print_array(argv[1], "c2s", &c2s);
	printf("#define %s_CASE { \"%s\", 0x%02X, 0x%04X, 0x%04X, 0x%04X, \\\n"
		"\t%s_s2c, sizeof %s_s2c, %s_c2s, sizeof %s_c2s }\n",
		argv[1], name, flags, k.version, k.group, k.suite,
		argv[1], argv[1], argv[1], argv[1]);
	fprintf(stderr, "%s: version 0x%04X group 0x%04X suite 0x%04X,"
		" %lu + %lu bytes\n", name, k.version, k.group, k.suite,
		(unsigned long)s2c.len, (unsigned long)c2s.len);
	return EXIT_SUCCESS;
}

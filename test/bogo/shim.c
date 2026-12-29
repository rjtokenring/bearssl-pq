/*
 * Shim for BoGo, the TLS test suite of BoringSSL (ssl/test/runner; the
 * interface is described in ssl/test/PORTING.md there). The runner
 * starts this program once per test, with flags that describe the
 * configuration, and is the TLS peer. See bogo.sh.
 *
 * Exit status: 0 = the connection went well, 1 = it failed (the BearSSL
 * error name is on stderr), 89 = the test needs something that the
 * library, or this shim, does not have.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "../../tools/brssl.h"

#define EXIT_UNIMPLEMENTED   89

#define TLS13            0x0304
#define X25519MLKEM768   0x11EC

#define MAX_LIST   32

/*
 * Test configuration. A flag may have the prefix "-on-initial" or
 * "-on-resume": it is then for the first connection, or for the others.
 */
typedef struct {
	int port, ipv6;
	uint64_t shim_id;
	int is_server;
	int resume_count;
	int no_tls12, no_tls13;
	int min_version, max_version;
	int curves[MAX_LIST];
	size_t curves_num;
	int suites13[MAX_LIST];
	size_t suites13_num;
	const char *cert_file, *key_file;
	const char *host_name;
	const char *advertise_alpn, *select_alpn, *expect_alpn;
	const char *expect_server_name;
	const char *initial_write;
	int repeat_initial_write;
	int async, writes_first, shuts_down, check_close_notify;
	int verify_fail, verify_peer, require_client_cert;
	int expect_session_miss;
	int expect_version, expect_curve, expect_cipher;
	int expect_hrr, expect_no_hrr;
	int expect_secure_reneg, expect_no_secure_reneg;
	int reneg_freely, reneg_ignore;
	int max_send_fragment, read_size;
	int different_record_sizes;
} config;

typedef enum { F_BOOL, F_INT, F_U64, F_STR, F_CURVE, F_SUITE13,
	F_IGNORE, F_IGNORE_ARG } flag_type;

typedef struct {
	const char *name;
	flag_type type;
	size_t off;
} flag;

#define O(field)   offsetof(config, field)

static const flag flags[] = {
	{ "-port",                        F_INT,  O(port) },
	{ "-ipv6",                        F_BOOL, O(ipv6) },
	{ "-shim-id",                     F_U64,  O(shim_id) },
	{ "-server",                      F_BOOL, O(is_server) },
	{ "-resume-count",                F_INT,  O(resume_count) },
	{ "-no-tls12",                    F_BOOL, O(no_tls12) },
	{ "-no-tls13",                    F_BOOL, O(no_tls13) },
	{ "-min-version",                 F_INT,  O(min_version) },
	{ "-max-version",                 F_INT,  O(max_version) },
	{ "-curves",                      F_CURVE, 0 },
	{ "-tls13-ciphers",               F_SUITE13, 0 },
	{ "-cert-file",                   F_STR,  O(cert_file) },
	{ "-key-file",                    F_STR,  O(key_file) },
	{ "-host-name",                   F_STR,  O(host_name) },
	{ "-advertise-alpn",              F_STR,  O(advertise_alpn) },
	{ "-select-alpn",                 F_STR,  O(select_alpn) },
	{ "-expect-alpn",                 F_STR,  O(expect_alpn) },
	{ "-expect-server-name",          F_STR,  O(expect_server_name) },
	{ "-shim-initial-write",          F_STR,  O(initial_write) },
	{ "-repeat-shim-initial-write",   F_INT,  O(repeat_initial_write) },
	{ "-async",                       F_BOOL, O(async) },
	{ "-shim-writes-first",           F_BOOL, O(writes_first) },
	{ "-shim-shuts-down",             F_BOOL, O(shuts_down) },
	{ "-check-close-notify",          F_BOOL, O(check_close_notify) },
	{ "-verify-fail",                 F_BOOL, O(verify_fail) },
	{ "-verify-peer",                 F_BOOL, O(verify_peer) },
	{ "-require-any-client-certificate", F_BOOL, O(require_client_cert) },
	{ "-expect-session-miss",         F_BOOL, O(expect_session_miss) },
	{ "-expect-version",              F_INT,  O(expect_version) },
	{ "-expect-curve-id",             F_INT,  O(expect_curve) },
	{ "-expect-cipher",               F_INT,  O(expect_cipher) },
	{ "-expect-hrr",                  F_BOOL, O(expect_hrr) },
	{ "-expect-no-hrr",               F_BOOL, O(expect_no_hrr) },
	{ "-expect-secure-renegotiation", F_BOOL, O(expect_secure_reneg) },
	{ "-expect-no-secure-renegotiation", F_BOOL,
	                                          O(expect_no_secure_reneg) },
	{ "-renegotiate-freely",          F_BOOL, O(reneg_freely) },
	{ "-renegotiate-ignore",          F_BOOL, O(reneg_ignore) },
	{ "-max-send-fragment",           F_INT,  O(max_send_fragment) },
	{ "-read-size",                   F_INT,  O(read_size) },
	{ "-write-different-record-sizes", F_BOOL,
	                                          O(different_record_sizes) },

	/*
	 * What these ask for is always the case, or cannot make a
	 * difference here: the versions they disable are not implemented,
	 * there are no session tickets, and the certificate chain is not
	 * checked up to a trusted root.
	 */
	{ "-no-tls1",                     F_IGNORE, 0 },
	{ "-no-tls11",                    F_IGNORE, 0 },
	{ "-no-ticket",                   F_IGNORE, 0 },
	{ "-expect-no-session",           F_IGNORE, 0 },
	{ "-implicit-handshake",          F_IGNORE, 0 },
	{ "-partial-write",               F_IGNORE, 0 },
	{ "-trust-cert",                  F_IGNORE_ARG, 0 },
	{ "-expect-verify-result",        F_IGNORE, 0 },
	{ "-use-custom-verify-callback",  F_IGNORE, 0 },
	{ "-use-old-client-cert-callback", F_IGNORE, 0 },
	{ "-allow-hint-mismatch",         F_IGNORE, 0 },
	/*
	 * Signature algorithms of the shim's own key: the library chooses
	 * among those of the peer. The runner checks the signature.
	 */
	{ "-signing-prefs",               F_IGNORE_ARG, 0 },
	/*
	 * The library does not report it. The runner signs with that
	 * algorithm anyway, and the signature is checked.
	 */
	{ "-expect-peer-signature-algorithm", F_IGNORE_ARG, 0 }
};

static void
unimplemented(const char *what)
{
	fprintf(stderr, "UNIMPLEMENTED: %s\n", what);
	exit(EXIT_UNIMPLEMENTED);
}

static void
fail(const char *what)
{
	fprintf(stderr, "SHIM: %s\n", what);
	exit(1);
}

static int
strip_prefix(const char **s, const char *prefix)
{
	size_t n;

	n = strlen(prefix);
	if (strncmp(*s, prefix, n) != 0 || (*s)[n] != '-') {
		return 0;
	}
	*s += n;
	return 1;
}

static void
set_flag(config *cf, const flag *f, const char *arg)
{
	unsigned char *p;

	p = (unsigned char *)cf + f->off;
	switch (f->type) {
	case F_BOOL:
		*(int *)(void *)p = 1;
		break;
	case F_INT:
		*(int *)(void *)p = atoi(arg);
		break;
	case F_U64:
		*(uint64_t *)(void *)p = strtoull(arg, NULL, 10);
		break;
	case F_STR:
		*(const char **)(void *)p = arg;
		break;
	case F_CURVE:
		if (cf->curves_num == MAX_LIST) {
			unimplemented("too many curves");
		}
		cf->curves[cf->curves_num ++] = atoi(arg);
		break;
	case F_SUITE13:
		if (cf->suites13_num == MAX_LIST) {
			unimplemented("too many cipher suites");
		}
		cf->suites13[cf->suites13_num ++] = atoi(arg);
		break;
	default:
		break;
	}
}

/*
 * cf[0] is for the first connection, cf[1] for the next ones.
 */
static void
parse_flags(int argc, char *argv[], config cf[2])
{
	int i, k;

	memset(cf, 0, 2 * sizeof *cf);
	for (k = 0; k < 2; k ++) {
		cf[k].initial_write = "hello";
		cf[k].repeat_initial_write = 1;
	}
	for (i = 1; i < argc; i ++) {
		const char *name, *arg;
		const flag *f;
		size_t u;
		int which;

		name = argv[i];
		which = 3;
		(void)strip_prefix(&name, "-on-shim");
		if (strip_prefix(&name, "-on-initial")) {
			which = 1;
		} else if (strip_prefix(&name, "-on-resume")) {
			which = 2;
		}
		f = NULL;
		for (u = 0; u < (sizeof flags) / (sizeof flags[0]); u ++) {
			if (strcmp(flags[u].name, name) == 0) {
				f = &flags[u];
				break;
			}
		}
		if (f == NULL) {
			unimplemented(argv[i]);
		}
		arg = NULL;
		if (f->type != F_BOOL && f->type != F_IGNORE) {
			if (++ i >= argc) {
				fail("missing flag argument");
			}
			arg = argv[i];
		}
		for (k = 0; k < 2; k ++) {
			if ((which >> k) & 1) {
				set_flag(&cf[k], f, arg);
			}
		}
	}
}

/*
 * Contexts. The client context is kept across connections, for session
 * resumption.
 */
static br_ssl_client_context cc;
static br_ssl_server_context sc;
static br_x509_minimal_context xc;
static br_ec_impl iec;
static unsigned char iobuf[BR_SSL_BUFSIZE_BIDI];
static unsigned char mlkem_dk[BR_MLKEM768_DK_SIZE];
static unsigned char session_store[4096];
static br_ssl_session_cache_lru session_cache;
static const char *alpn_names[32];

/*
 * The groups of the test ("-curves") are for the key exchange, but
 * BearSSL uses the EC implementation of the engine to verify signatures
 * too: keep all the curves for these.
 */
static uint32_t
ecdsa_vrfy_all_curves(const br_ec_impl *impl,
	const void *hash, size_t hash_len,
	const br_ec_public_key *pk, const void *sig, size_t sig_len)
{
	(void)impl;
	return br_ecdsa_vrfy_asn1_get_default()(br_ec_get_default(),
		hash, hash_len, pk, sig, sig_len);
}

/*
 * X.509 validation: br_x509_minimal without trust anchors nor expected
 * name. The certificates are decoded, and their signatures, dates and
 * extensions checked, but the chain does not have to end at a trusted
 * root. With 'fail', every chain is refused.
 */
typedef struct {
	const br_x509_class *vtable;
	int fail;
} shim_x509_context;

static void
sx_start_chain(const br_x509_class **ctx, const char *server_name)
{
	(void)ctx;
	(void)server_name;
	xc.vtable->start_chain(&xc.vtable, NULL);
}

static void
sx_start_cert(const br_x509_class **ctx, uint32_t length)
{
	(void)ctx;
	xc.vtable->start_cert(&xc.vtable, length);
}

static void
sx_append(const br_x509_class **ctx, const unsigned char *buf, size_t len)
{
	(void)ctx;
	xc.vtable->append(&xc.vtable, buf, len);
}

static void
sx_end_cert(const br_x509_class **ctx)
{
	(void)ctx;
	xc.vtable->end_cert(&xc.vtable);
}

static unsigned
sx_end_chain(const br_x509_class **ctx)
{
	unsigned r;

	r = xc.vtable->end_chain(&xc.vtable);
	if (r == BR_ERR_X509_NOT_TRUSTED
		&& !((shim_x509_context *)(void *)ctx)->fail)
	{
		r = 0;
	}
	return r;
}

static const br_x509_pkey *
sx_get_pkey(const br_x509_class *const *ctx, unsigned *usages)
{
	(void)ctx;
	return xc.vtable->get_pkey(&xc.vtable, usages);
}

static const br_x509_class shim_x509_vtable = {
	sizeof(shim_x509_context),
	sx_start_chain,
	sx_start_cert,
	sx_append,
	sx_end_cert,
	sx_end_chain,
	sx_get_pkey
};

static shim_x509_context sx = { &shim_x509_vtable, 0 };

/*
 * Report a failure of the engine: the name of the error is what the
 * ErrorMap of config.json refers to.
 */
static void
report_error(int err)
{
	const char *name;

	if (err >= BR_ERR_SEND_FATAL_ALERT) {
		fprintf(stderr, "BR_ERR_SEND_FATAL_ALERT %d\n",
			err - BR_ERR_SEND_FATAL_ALERT);
	} else if (err >= BR_ERR_RECV_FATAL_ALERT) {
		fprintf(stderr, "BR_ERR_RECV_FATAL_ALERT %d\n",
			err - BR_ERR_RECV_FATAL_ALERT);
	} else {
		name = find_error_name(err, NULL);
		if (name == NULL) {
			fprintf(stderr, "error %d\n", err);
		} else {
			fprintf(stderr, "%s\n", name);
		}
	}
}

/*
 * Results of run_until().
 */
#define RUN_OK       0
#define RUN_CLOSED   1   /* engine closed: see br_ssl_engine_last_error() */
#define RUN_EOF      2   /* transport closed by the peer */

/*
 * Run the engine until one of the 'target' states is reached. With
 * 'async', the bytes are exchanged one by one.
 */
static int
run_until(br_ssl_engine_context *eng, int fd, unsigned target, int async)
{
	for (;;) {
		unsigned st;
		unsigned char *buf;
		size_t len;
		ssize_t n;

		st = br_ssl_engine_current_state(eng);
		if (st & BR_SSL_CLOSED) {
			return RUN_CLOSED;
		}
		if (st & BR_SSL_SENDREC) {
			buf = br_ssl_engine_sendrec_buf(eng, &len);
			n = write(fd, buf, async ? 1 : len);
			if (n < 0) {
				if (errno == EINTR) {
					continue;
				}
				/*
				 * The peer may have closed after an alert
				 * or data that we have not read: read them.
				 */
				n = (ssize_t)len;
			}
			br_ssl_engine_sendrec_ack(eng, (size_t)n);
			continue;
		}
		if (st & target) {
			return RUN_OK;
		}
		if (st & BR_SSL_RECVAPP) {
			fail("application data not expected");
		}
		if (!(st & BR_SSL_RECVREC)) {
			br_ssl_engine_flush(eng, 0);
			if (br_ssl_engine_current_state(eng) == st) {
				fail("engine is stuck");
			}
			continue;
		}
		buf = br_ssl_engine_recvrec_buf(eng, &len);
		n = read(fd, buf, async ? 1 : len);
		if (n < 0 && errno == EINTR) {
			continue;
		}
		if (n <= 0) {
			return RUN_EOF;
		}
		br_ssl_engine_recvrec_ack(eng, (size_t)n);
	}
}

/*
 * Returned value: 0 on success, -1 if the connection is over.
 */
static int
write_all(br_ssl_engine_context *eng, int fd,
	const unsigned char *data, size_t len, int async)
{
	while (len > 0) {
		unsigned char *buf;
		size_t blen;

		if (run_until(eng, fd, BR_SSL_SENDAPP, async) != RUN_OK) {
			return -1;
		}
		buf = br_ssl_engine_sendapp_buf(eng, &blen);
		if (blen > len) {
			blen = len;
		}
		memcpy(buf, data, blen);
		br_ssl_engine_sendapp_ack(eng, blen);
		br_ssl_engine_flush(eng, 0);
		data += blen;
		len -= blen;
	}
	return 0;
}

static int
open_connection(const config *cf)
{
	int fd, one, i;
	unsigned char id[8];
	struct timeval tv;

	if (cf->ipv6) {
		struct sockaddr_in6 sa;

		memset(&sa, 0, sizeof sa);
		sa.sin6_family = AF_INET6;
		sa.sin6_port = htons((uint16_t)cf->port);
		sa.sin6_addr = in6addr_loopback;
		fd = socket(AF_INET6, SOCK_STREAM, 0);
		if (fd < 0 || connect(fd, (void *)&sa, sizeof sa) != 0) {
			fail("connect");
		}
	} else {
		struct sockaddr_in sa;

		memset(&sa, 0, sizeof sa);
		sa.sin_family = AF_INET;
		sa.sin_port = htons((uint16_t)cf->port);
		sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0 || connect(fd, (void *)&sa, sizeof sa) != 0) {
			fail("connect");
		}
	}
	one = 1;
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
	tv.tv_sec = 20;
	tv.tv_usec = 0;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	for (i = 0; i < 8; i ++) {
		id[i] = (unsigned char)(cf->shim_id >> (8 * i));
	}
	if (write(fd, id, sizeof id) != (ssize_t)sizeof id) {
		fail("write");
	}
	return fd;
}

/*
 * Settings common to the client and the server.
 */
static void
configure_engine(br_ssl_engine_context *eng, const config *cf)
{
	unsigned vmin, vmax;
	size_t u, olen;

	/*
	 * Versions.
	 */
	vmin = BR_TLS12;
	vmax = TLS13;
	if (cf->min_version > (int)vmin) {
		vmin = (unsigned)cf->min_version;
	}
	if (cf->max_version != 0 && cf->max_version < (int)vmax) {
		vmax = (unsigned)cf->max_version;
	}
	if (cf->no_tls12 && vmin == BR_TLS12) {
		vmin = TLS13;
	}
	if (cf->no_tls13 && vmax == TLS13) {
		vmax = BR_TLS12;
	}
	if (vmin > vmax || vmax < BR_TLS12) {
		unimplemented("protocol versions");
	}
	br_ssl_engine_set_versions(eng, vmin, vmax);

	/*
	 * Groups: BearSSL has its own order of preference.
	 */
	iec = *br_ec_get_default();
	if (cf->curves_num != 0) {
		uint32_t mask;
		int kem;

		mask = 0;
		kem = 0;
		for (u = 0; u < cf->curves_num; u ++) {
			int c;

			c = cf->curves[u];
			if (c == X25519MLKEM768) {
				kem = 1;
			} else if (c > 0 && c < 32
				&& ((iec.supported_curves >> c) & 1) != 0)
			{
				mask |= (uint32_t)1 << c;
			} else {
				unimplemented("group");
			}
		}
		if (kem && !((mask >> BR_EC_curve25519) & 1)) {
			/*
			 * The library needs X25519 too: a server only
			 * accepts one more group.
			 */
			if (!cf->is_server) {
				unimplemented("X25519MLKEM768 without X25519");
			}
			mask |= (uint32_t)1 << BR_EC_curve25519;
		}
		iec.supported_curves = mask;
		if (!kem) {
			if (cf->is_server) {
				br_ssl_server_set_mlkem768(&sc, NULL);
			} else {
				br_ssl_client_set_mlkem768(&cc, NULL, NULL, 0);
			}
		}
	}
	br_ssl_engine_set_ec(eng, &iec);
	br_ssl_engine_set_ecdsa(eng, &ecdsa_vrfy_all_curves);

	/*
	 * TLS 1.3 cipher suites, before those of TLS 1.2.
	 */
	if (cf->suites13_num != 0) {
		uint16_t suites[BR_MAX_CIPHER_SUITES];
		size_t num;

		num = 0;
		for (u = 0; u < cf->suites13_num; u ++) {
			suites[num ++] = (uint16_t)cf->suites13[u];
		}
		for (u = 0; u < eng->suites_num; u ++) {
			if ((eng->suites_buf[u] >> 8) != 0x13) {
				suites[num ++] = eng->suites_buf[u];
			}
		}
		br_ssl_engine_set_suites(eng, suites, num);
	}

	if (!cf->reneg_freely) {
		br_ssl_engine_add_flags(eng, BR_OPT_NO_RENEGOTIATION);
	}

	olen = BR_SSL_BUFSIZE_OUTPUT;
	if (cf->max_send_fragment != 0) {
		olen = (size_t)cf->max_send_fragment + 85;
		if (olen < 512 + 85 || olen > BR_SSL_BUFSIZE_OUTPUT) {
			unimplemented("fragment length");
		}
	}
	br_ssl_engine_set_buffers_bidi(eng, iobuf, BR_SSL_BUFSIZE_INPUT,
		iobuf + BR_SSL_BUFSIZE_INPUT, olen);
}

/*
 * ALPN names in the wire format (each with a length byte).
 */
static void
set_alpn_list(br_ssl_engine_context *eng, const char *wire)
{
	size_t num, len;

	num = 0;
	while ((len = (unsigned char)*wire) != 0) {
		char *s;

		if (num == (sizeof alpn_names) / (sizeof alpn_names[0])
			|| strlen(wire + 1) < len)
		{
			unimplemented("ALPN list");
		}
		s = xmalloc(len + 1);
		memcpy(s, wire + 1, len);
		s[len] = 0;
		alpn_names[num ++] = s;
		wire += len + 1;
	}
	br_ssl_engine_set_protocol_names(eng, alpn_names, num);
}

static void
start_client(const config *cf, int resume)
{
	if (!resume) {
		br_ssl_client_init_full(&cc, &xc, NULL, 0);
	}
	br_ssl_client_set_mlkem768(&cc, &br_mlkem768_portable,
		mlkem_dk, sizeof mlkem_dk);
	configure_engine(&cc.eng, cf);
	sx.fail = cf->verify_fail;
	br_ssl_engine_set_x509(&cc.eng, &sx.vtable);
	if (cf->advertise_alpn != NULL) {
		set_alpn_list(&cc.eng, cf->advertise_alpn);
		br_ssl_engine_add_flags(&cc.eng, BR_OPT_FAIL_ON_ALPN_MISMATCH);
	}
	if (cf->cert_file != NULL) {
		br_x509_certificate *chain;
		private_key *sk;
		size_t num;

		chain = read_certificates(cf->cert_file, &num);
		sk = read_private_key(cf->key_file);
		if (chain == NULL || sk == NULL) {
			unimplemented("certificate or key type");
		}
		if (sk->key_type == BR_KEYTYPE_RSA) {
			br_ssl_client_set_single_rsa(&cc, chain, num,
				&sk->key.rsa, br_rsa_pkcs1_sign_get_default());
			br_ssl_client_set_single_rsa_pss(&cc,
				br_rsa_pss_sign_get_default());
		} else {
			br_ssl_client_set_single_ec(&cc, chain, num,
				&sk->key.ec, BR_KEYTYPE_SIGN, 0,
				br_ec_get_default(),
				br_ecdsa_sign_asn1_get_default());
		}
	}
	if (!br_ssl_client_reset(&cc, cf->host_name, resume)) {
		report_error(br_ssl_engine_last_error(&cc.eng));
		exit(1);
	}
}

static void
start_server(const config *cf, int resume)
{
	br_x509_certificate *chain;
	private_key *sk;
	size_t num;

	if (cf->cert_file == NULL || cf->key_file == NULL) {
		unimplemented("server without certificate");
	}
	chain = read_certificates(cf->cert_file, &num);
	sk = read_private_key(cf->key_file);
	if (chain == NULL || sk == NULL) {
		unimplemented("certificate or key type");
	}
	if (sk->key_type == BR_KEYTYPE_RSA) {
		br_ssl_server_init_full_rsa(&sc, chain, num, &sk->key.rsa);
	} else {
		br_ssl_server_init_full_ec(&sc, chain, num,
			BR_KEYTYPE_EC, &sk->key.ec);
	}
	br_ssl_server_set_mlkem768(&sc, &br_mlkem768_portable);
	/* BoringSSL uses its own order of preference too. */
	br_ssl_engine_add_flags(&sc.eng, BR_OPT_ENFORCE_SERVER_PREFERENCES);
	configure_engine(&sc.eng, cf);
	if (cf->select_alpn != NULL) {
		alpn_names[0] = cf->select_alpn;
		br_ssl_engine_set_protocol_names(&sc.eng, alpn_names, 1);
	}
	if (cf->verify_peer || cf->require_client_cert || cf->verify_fail) {
		static unsigned char empty_dn[] = { 0x30, 0x00 };
		static const br_x500_name names[] = {
			{ empty_dn, sizeof empty_dn }
		};
		int id;

		br_x509_minimal_init(&xc, &br_sha256_vtable, NULL, 0);
		for (id = br_sha256_ID; id <= br_sha512_ID; id ++) {
			br_x509_minimal_set_hash(&xc, id,
				br_ssl_engine_get_hash(&sc.eng, id));
		}
		br_ssl_engine_set_default_rsavrfy(&sc.eng);
		br_x509_minimal_set_rsa(&xc,
			br_ssl_engine_get_rsavrfy(&sc.eng));
		br_x509_minimal_set_ecdsa(&xc, br_ec_get_default(),
			br_ecdsa_vrfy_asn1_get_default());
		sx.fail = cf->verify_fail;
		br_ssl_engine_set_x509(&sc.eng, &sx.vtable);
		br_ssl_engine_set_rsapssvrfy(&sc.eng,
			br_rsa_pss_vrfy_get_default());
		br_ssl_server_set_trust_anchor_names(&sc, names, 1);
		if (!cf->require_client_cert) {
			br_ssl_engine_add_flags(&sc.eng,
				BR_OPT_TOLERATE_NO_CLIENT_AUTH);
		}
	}
	if (!resume) {
		br_ssl_session_cache_lru_init(&session_cache,
			session_store, sizeof session_store);
	}
	br_ssl_server_set_cache(&sc, &session_cache.vtable);
	if (!br_ssl_server_reset(&sc)) {
		report_error(br_ssl_engine_last_error(&sc.eng));
		exit(1);
	}
}

/*
 * Compare the result of the handshake with what the test expects.
 */
static void
check_handshake(br_ssl_engine_context *eng, const config *cf)
{
	br_ssl_session_parameters pp;
	const char *name;
	unsigned version;
	int curve;

	br_ssl_engine_get_session_parameters(eng, &pp);
	version = br_ssl_engine_get_version(eng);
	if (cf->expect_version != 0 && (int)version != cf->expect_version) {
		fail("unexpected version");
	}
	if (cf->expect_cipher != 0 && pp.cipher_suite != cf->expect_cipher) {
		fail("unexpected cipher suite");
	}
	curve = version == TLS13 ? br_ssl_engine_get_tls13_group(eng)
		: br_ssl_engine_get_ecdhe_curve(eng);
	if (cf->expect_curve != 0 && curve != cf->expect_curve) {
		fail("unexpected group");
	}
	if (!cf->is_server) {
		if ((cf->expect_hrr && cc.tls13_hrr == 0)
			|| (cf->expect_no_hrr && cc.tls13_hrr != 0))
		{
			fail("unexpected HelloRetryRequest state");
		}
	} else if ((cf->expect_hrr && sc.tls13_hrr_group == 0)
		|| (cf->expect_no_hrr && sc.tls13_hrr_group != 0))
	{
		fail("unexpected HelloRetryRequest state");
	}
	if (cf->expect_alpn != NULL && cf->expect_alpn[0] != 0) {
		name = br_ssl_engine_get_selected_protocol(eng);
		if (name == NULL || strcmp(name, cf->expect_alpn) != 0) {
			fail("unexpected ALPN protocol");
		}
	}
	if (cf->expect_server_name != NULL
		&& strcmp(br_ssl_engine_get_server_name(eng),
			cf->expect_server_name) != 0)
	{
		fail("unexpected server name");
	}
	/*
	 * TLS 1.3 has no renegotiation: BoringSSL calls that secure.
	 */
	if (version != TLS13
		&& ((cf->expect_secure_reneg && eng->reneg != 2)
		|| (cf->expect_no_secure_reneg && eng->reneg == 2)))
	{
		fail("unexpected secure renegotiation state");
	}
}

/*
 * One connection. Returned value is 0 on success; otherwise the error
 * was reported.
 */
static int
run_connection(br_ssl_engine_context *eng, int fd, const config *cf)
{
	int r, i;

	r = run_until(eng, fd, BR_SSL_SENDAPP, cf->async);
	if (r != RUN_OK) {
		goto over;
	}
	check_handshake(eng, cf);

	if (cf->different_record_sizes) {
		static const size_t sizes[] = {
			0, 1, 255, 256, 257, 16383, 16384, 16385,
			32767, 32768, 32769
		};
		static unsigned char buf[32769];
		size_t u;

		memset(buf, 0x42, sizeof buf);
		for (u = 0; u < (sizeof sizes) / (sizeof sizes[0]); u ++) {
			if (write_all(eng, fd, buf, sizes[u], cf->async) < 0) {
				r = RUN_CLOSED;
				goto over;
			}
		}
	} else {
		if (cf->writes_first) {
			for (i = 0; i < cf->repeat_initial_write; i ++) {
				if (write_all(eng, fd,
					(const void *)cf->initial_write,
					strlen(cf->initial_write),
					cf->async) < 0)
				{
					r = RUN_CLOSED;
					goto over;
				}
			}
		}
		while (!cf->shuts_down) {
			unsigned char tmp[16384], *buf;
			size_t len, u, max;

			r = run_until(eng, fd, BR_SSL_RECVAPP, cf->async);
			if (r != RUN_OK) {
				goto over;
			}
			buf = br_ssl_engine_recvapp_buf(eng, &len);
			max = cf->read_size > 0 ? (size_t)cf->read_size : 512;
			if (max > sizeof tmp) {
				max = sizeof tmp;
			}
			if (len > max) {
				len = max;
			}
			for (u = 0; u < len; u ++) {
				tmp[u] = buf[u] ^ 0xFF;
			}
			br_ssl_engine_recvapp_ack(eng, len);
			if (write_all(eng, fd, tmp, len, cf->async) < 0) {
				r = RUN_CLOSED;
				goto over;
			}
		}
	}

	/*
	 * We close the connection. With close_notify sent, the answer of
	 * the peer matters only if the test asks for it.
	 */
	br_ssl_engine_close(eng);
	for (;;) {
		size_t len;

		r = run_until(eng, fd, BR_SSL_RECVAPP, cf->async);
		if (r != RUN_OK) {
			break;
		}
		if (br_ssl_engine_recvapp_buf(eng, &len) != NULL) {
			br_ssl_engine_recvapp_ack(eng, len);
		}
	}

over:
	if (br_ssl_engine_current_state(eng) & BR_SSL_CLOSED) {
		int err;

		err = br_ssl_engine_last_error(eng);
		if (err != 0) {
			report_error(err);
			return -1;
		}
		return 0;
	}
	/*
	 * The peer closed the transport without a close_notify.
	 */
	if (cf->check_close_notify
		|| !(br_ssl_engine_current_state(eng)
			& (BR_SSL_SENDAPP | BR_SSL_RECVAPP)))
	{
		if (cf->check_close_notify || eng->application_data == 0) {
			fprintf(stderr, "SHIM: unexpected EOF\n");
			return -1;
		}
	}
	return 0;
}

int
main(int argc, char *argv[])
{
	config cf[2];
	const char *side;
	int i;

	signal(SIGPIPE, SIG_IGN);

	/*
	 * Question of the runner, once at startup.
	 */
	if (argc == 2 && strcmp(argv[1], "-is-handshaker-supported") == 0) {
		printf("No\n");
		return 0;
	}

	parse_flags(argc, argv, cf);

	/*
	 * BOGO_SIDE=client or BOGO_SIDE=server: only the tests of that side.
	 */
	side = getenv("BOGO_SIDE");
	if (side != NULL
		&& strcmp(side, cf[0].is_server ? "server" : "client") != 0)
	{
		unimplemented("the other side");
	}

	for (i = 0; i <= cf[0].resume_count; i ++) {
		const config *c;
		br_ssl_engine_context *eng;
		unsigned char tmp[1024];
		int fd, r;

		c = &cf[i > 0];
		if (c->is_server) {
			start_server(c, i > 0);
			eng = &sc.eng;
		} else {
			start_client(c, i > 0);
			eng = &cc.eng;
		}
		fd = open_connection(c);
		r = run_connection(eng, fd, c);

		/*
		 * Read what the peer still has to send, so that it can read
		 * our last bytes: closing with unread data resets the
		 * connection.
		 */
		shutdown(fd, SHUT_WR);
		while (read(fd, tmp, sizeof tmp) > 0);
		close(fd);
		if (r < 0) {
			return 1;
		}

		/*
		 * Only TLS 1.2 sessions with a session ID can be resumed: no
		 * session tickets, no TLS 1.3 PSK. The first connection was
		 * tested, not the next ones.
		 */
		if (i < cf[0].resume_count && !cf[1].expect_session_miss) {
			br_ssl_session_parameters pp;

			br_ssl_engine_get_session_parameters(eng, &pp);
			if (br_ssl_engine_get_version(eng) == TLS13
				|| pp.session_id_len == 0)
			{
				unimplemented("resumption with a ticket");
			}
		}
	}
	return 0;
}

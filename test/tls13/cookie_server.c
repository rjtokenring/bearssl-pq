/*
 * TLS 1.3 server for interop.sh: answers the first ClientHello of every
 * connection with a HelloRetryRequest that carries a cookie, and needs
 * the cookie back (SSL_stateless() of OpenSSL). When the server accepts
 * one of the client's key shares, the HelloRetryRequest has a cookie and
 * no key_share extension. 'openssl s_server -stateless' cannot be used:
 * it closes the connection instead.
 *
 * Usage: cookie_server port groups cert key chain
 *
 * Serves one connection: reads a request, answers with a small page that
 * gives the key exchange group.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

static const unsigned char COOKIE[] = "bearssl-pq cookie";

static int
make_cookie(SSL *ssl, unsigned char *cookie, size_t *len)
{
	(void)ssl;
	memcpy(cookie, COOKIE, sizeof COOKIE);
	*len = sizeof COOKIE;
	return 1;
}

static int
check_cookie(SSL *ssl, const unsigned char *cookie, size_t len)
{
	(void)ssl;
	return len == sizeof COOKIE && memcmp(cookie, COOKIE, len) == 0;
}

static void
fail(const char *what)
{
	fprintf(stderr, "cookie_server: %s\n", what);
	ERR_print_errors_fp(stderr);
	exit(EXIT_FAILURE);
}

int
main(int argc, char *argv[])
{
	SSL_CTX *ctx;
	SSL *ssl;
	struct sockaddr_in sa;
	char buf[1024];
	int ls, fd, one, r, retries, len;

	if (argc != 6) {
		fprintf(stderr,
			"usage: cookie_server port groups cert key chain\n");
		return EXIT_FAILURE;
	}
	ctx = SSL_CTX_new(TLS_server_method());
	if (ctx == NULL
		|| !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION)
		|| !SSL_CTX_set1_groups_list(ctx, argv[2])
		|| SSL_CTX_use_certificate_file(ctx, argv[3],
			SSL_FILETYPE_PEM) != 1
		|| SSL_CTX_use_PrivateKey_file(ctx, argv[4],
			SSL_FILETYPE_PEM) != 1)
	{
		fail("configuration");
	}
	/* The CA certificate to send with the server's own. */
	{
		BIO *b = BIO_new_file(argv[5], "r");
		X509 *x = b == NULL ? NULL
			: PEM_read_bio_X509(b, NULL, NULL, NULL);

		if (x == NULL || !SSL_CTX_add_extra_chain_cert(ctx, x)) {
			fail("chain");
		}
		BIO_free(b);
	}
	SSL_CTX_set_stateless_cookie_generate_cb(ctx, make_cookie);
	SSL_CTX_set_stateless_cookie_verify_cb(ctx, check_cookie);

	ls = socket(AF_INET, SOCK_STREAM, 0);
	one = 1;
	setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
	memset(&sa, 0, sizeof sa);
	sa.sin_family = AF_INET;
	sa.sin_port = htons((unsigned short)atoi(argv[1]));
	inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
	if (bind(ls, (struct sockaddr *)&sa, sizeof sa) < 0
		|| listen(ls, 1) < 0)
	{
		fail("listen");
	}
	printf("ACCEPT\n");
	fflush(stdout);
	fd = accept(ls, NULL, NULL);
	if (fd < 0) {
		fail("accept");
	}

	ssl = SSL_new(ctx);
	if (ssl == NULL || !SSL_set_fd(ssl, fd)) {
		fail("SSL_new");
	}
	/* 0: HelloRetryRequest sent; 1: valid cookie received. */
	retries = 0;
	while ((r = SSL_stateless(ssl)) == 0) {
		if (++ retries > 1) {
			fail("second ClientHello without a valid cookie");
		}
	}
	if (r != 1 || SSL_accept(ssl) != 1) {
		fail("handshake");
	}
	if (retries != 1) {
		fail("no HelloRetryRequest");
	}
	if (SSL_read(ssl, buf, sizeof buf) <= 0) {
		fail("request");
	}
	len = snprintf(buf, sizeof buf, "HTTP/1.0 200 ok\r\n\r\n"
		"Cookie accepted, group: %s\n",
		SSL_group_to_name(ssl, SSL_get_negotiated_group(ssl)));
	if (SSL_write(ssl, buf, len) != len) {
		fail("answer");
	}
	SSL_shutdown(ssl);
	SSL_free(ssl);
	close(fd);
	close(ls);
	SSL_CTX_free(ctx);
	return EXIT_SUCCESS;
}

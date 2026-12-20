#! /bin/sh
#
# Record the seeds of fuzz_client13: TLS 1.3 handshakes of OpenSSL
# servers (3.5 or later: X25519MLKEM768) with the harness client, with
# the null record protection (see rec_tls13.c). Every seed must replay
# into the application data, or the script fails. Called by
# fuzz/build.sh.
#
#   fuzz/tls13_seeds.sh REC_TLS13 OUT_DIR
#
# Environment: OPENSSL (default: openssl).

REC=$1
OUT=$2
if [ ! -x "$REC" ] || [ ! -d "$OUT" ]; then
	echo "usage: $0 rec_tls13 out_dir" >&2
	exit 2
fi
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OPENSSL=${OPENSSL:-openssl}
S=$ROOT/samples
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

EC="-cert $S/cert-ee-ec.pem -key $S/key-ee-ec.pem -cert_chain $S/cert-ica-ec.pem"
RSA="-cert $S/cert-ee-rsa.pem -key $S/key-ee-rsa.pem -cert_chain $S/cert-ica-rsa.pem"
# Client certificate required: the harness client sends the EC chain.
MTLS="-Verify 2 -verify_return_error -CAfile $S/cert-root-ec.pem"

# Run a command with a time limit (no 'timeout' on macOS).
limit() {
	perl -e 'alarm shift; exec @ARGV or die "exec: $!"' "$@"
}

FAILED=0

# seed NAME "S_SERVER-ARGS" [INPUT]
# Without INPUT, the server answers the client's request with its -www
# page; with INPUT, a shell command whose output is the server's
# standard input (s_server commands, then text sent to the client).
seed() {
	name=$1; args=$2; input=$3
	port=$((20000 + $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % 20000))
	# shellcheck disable=SC2086
	if [ -n "$input" ]; then
		sh -c "$input" | limit 20 "$OPENSSL" s_server \
			-accept "127.0.0.1:$port" -naccept 1 -tls1_3 $args \
			> "$WORK/$name.srv" 2>&1 &
	else
		limit 20 "$OPENSSL" s_server -accept "127.0.0.1:$port" \
			-www -naccept 1 -tls1_3 $args < /dev/null \
			> "$WORK/$name.srv" 2>&1 &
	fi
	pid=$!
	i=0
	while ! grep -q ACCEPT "$WORK/$name.srv" 2>/dev/null; do
		i=$((i + 1))
		if [ $i -gt 50 ]; then break; fi
		perl -e 'select(undef, undef, undef, 0.1)'
	done
	if ! "$REC" "$port" "$OUT/$name"; then
		sed 's/^/    server: /' "$WORK/$name.srv" | tail -5
		FAILED=$((FAILED + 1))
	fi
	kill $pid 2>/dev/null
	wait $pid 2>/dev/null
}

# Key exchange: X25519MLKEM768 (OpenSSL's choice), X25519 alone,
# HelloRetryRequest to P-256, P-384, P-521.
seed mlkem-ec "$EC"
seed x25519-aes128 "$EC -groups X25519 -ciphersuites TLS_AES_128_GCM_SHA256"
seed hrr-p256 "$EC -groups P-256"
seed hrr-p384-rsa "$RSA -groups P-384"
seed hrr-p521 "$EC -groups P-521"
# Cipher suites and signatures: ChaCha20, RSA-PSS with SHA-384.
seed mlkem-rsa-chacha "$RSA -ciphersuites TLS_CHACHA20_POLY1305_SHA256"
seed mlkem-rsa-pss384 "$RSA -sigalgs RSA-PSS+SHA384"
# Client certificate requested: CertificateRequest, then the client's
# Certificate and CertificateVerify; also after a HelloRetryRequest.
seed mtls "$EC $MTLS"
seed mtls-rsa-server "$RSA $MTLS"
seed mtls-hrr "$EC -groups P-256 $MTLS"
# Handshake records of at most 512 bytes, four tickets; ALPN.
seed frag-tickets "$EC -max_send_frag 512 -num_tickets 4"
seed alpn "$EC -alpn http/1.1"
# KeyUpdate from the server (update requested), then data under the new
# keys, then the end of the connection.
seed keyupdate "$EC" 'sleep 2; echo K; sleep 1; echo hello; sleep 1; echo Q'

[ $FAILED -eq 0 ]

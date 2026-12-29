#! /bin/sh
#
# Interoperability tests: 'openssl s_client' (OpenSSL 3.5 or later)
# against 'brssl server', with the certificates of samples/.
#
#   test/tls13/interop_server.sh            run all cases
#   test/tls13/interop_server.sh NAME...    run the named cases
#   OPENSSL=/path/to/openssl test/tls13/interop_server.sh
#   PORTS="20000 5000" test/tls13/interop_server.sh
#                                    ports 20000 to 24999 only: runs in
#                                    parallel need separate ranges
#
# Each case starts a server on a free local port and connects to it. The
# client verifies the server certificate. Both sides then send lines of
# text, which must arrive; the regular expression of the case must match
# the output of the client or of the server. Exit status is the number of failed cases.

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BRSSL="${BRSSL:-$ROOT/build/brssl}"
OPENSSL=${OPENSSL:-openssl}
S="$ROOT/samples"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

cat "$S/cert-ee-ec.pem" "$S/cert-ica-ec.pem" > "$WORK/chain-ec.pem"
cat "$S/cert-ee-rsa.pem" "$S/cert-ica-rsa.pem" > "$WORK/chain-rsa.pem"
EC12="-cert $WORK/chain-ec.pem -key $S/key-ee-ec.pem"
EC="$EC12 -vmax tls13"
RSA="-cert $WORK/chain-rsa.pem -key $S/key-ee-rsa.pem -vmax tls13"
# The sample chains are also valid for clients. s_client sends its
# intermediate CA with -cert_chain.
EC_CLI="-cert $S/cert-ee-ec.pem -key $S/key-ee-ec.pem -cert_chain $S/cert-ica-ec.pem"
RSA_CLI="-cert $S/cert-ee-rsa.pem -key $S/key-ee-rsa.pem -cert_chain $S/cert-ica-rsa.pem"
EC_ROOT="-CA $S/cert-root-ec.pem"
RSA_ROOT="-CA $S/cert-root-rsa.pem"

ONLY="$*"
FAILED=0
PASSED=0

# Random port in the range PORTS (first, number).
PORTS=${PORTS:-20000 20000}
pick_port() {
	r=$(od -An -N2 -tu2 /dev/urandom | tr -d ' ')
	echo $((${PORTS% *} + r % ${PORTS#* }))
}

# Run a command with a time limit (no 'timeout' on macOS).
limit() {
	perl -e 'alarm shift; exec @ARGV' "$@"
}

nap() {
	perl -e "select(undef, undef, undef, $1)"
}

# Wait until file $1 matches $2, 10 seconds at most. 'closed' in file $3
# ends the wait.
wait_for() {
	i=0
	while ! grep -qs "$2" "$1" && [ $i -lt 100 ]; do
		if [ -n "$3" ] && grep -qs "closed\|error" "$3"; then
			return
		fi
		i=$((i + 1))
		nap 0.1
	done
}

# Lines sent by each side: a short one, or with BULK=1, 40 lines of 1000
# bytes before it (several records of the maximum size).
BULK=
lines() {
	if [ -n "$BULK" ]; then
		perl -e 'print "x" x 999, "\n" for 1..40'
	fi
	echo "$1"
}

# run NAME "SERVER-ARGS" "CLIENT-ARGS" [KEYUPDATE]: files NAME.srv and
# NAME.cli in $WORK. The server and the client get the lines once the
# handshake is done. With KEYUPDATE (K or k), s_client first sends a
# KeyUpdate.
run() {
	name=$1; sargs=$2; cargs=$3; ku=$4
	srv="$WORK/$name.srv"
	cli="$WORK/$name.cli"
	port=$(pick_port)
	(
		wait_for "$srv" 'Handshake completed' "$srv"
		if [ -n "$ku" ]; then
			wait_for "$srv" 'client-line'
		fi
		lines server-line
		wait_for "$srv" 'closed\|error'
	) | (
		# The PID file is that of brssl: only exec from here.
		# shellcheck disable=SC2016,SC2086
		exec sh -c 'echo $$ > "$0"; exec "$@"' "$WORK/pid" \
			perl -e 'alarm shift; exec @ARGV' 20 \
			"$BRSSL" server -b 127.0.0.1 -p "$port" $sargs \
			> "$srv" 2>&1
	) &
	wait_for "$srv" 'bound'
	(
		wait_for "$cli" 'Verify return code' "$cli"
		if [ -n "$ku" ]; then
			nap 0.3
			echo "$ku"
			nap 0.3
		fi
		lines client-line
		wait_for "$cli" 'server-line' "$cli"
		nap 0.3
	) | (
		# shellcheck disable=SC2086
		limit 15 "$OPENSSL" s_client -connect "127.0.0.1:$port" \
			-servername localhost -verify_return_error \
			-CAfile "$WORK/roots.pem" $cargs > "$cli" 2>&1
	)
	# The server waits for another client: stop it.
	kill "$(cat "$WORK/pid")" 2>/dev/null
	wait 2>/dev/null
}
cat "$S/cert-root-ec.pem" "$S/cert-root-rsa.pem" > "$WORK/roots.pem"

result() {
	if [ "$1" = 0 ]; then
		echo "PASS  $name"
		PASSED=$((PASSED + 1))
		return
	fi
	echo "FAIL  $name   (expected: $2)"
	cut -c1-120 "$cli" | grep -v '^x*$' | sed 's/^/        cli: /' | tail -8
	cut -c1-120 "$srv" | grep -v '^x*$' | sed 's/^/        srv: /' | tail -8
	FAILED=$((FAILED + 1))
}

selected() {
	[ -z "$ONLY" ] || echo " $ONLY " | grep -q " $1 "
}

# ok_case NAME REGEX "SERVER-ARGS" "CLIENT-ARGS" [KEYUPDATE]: the
# connection works, and one of the outputs matches.
ok_case() {
	selected "$1" || return
	run "$1" "$3" "$4" "$5"
	grep -q 'server-line' "$cli" && grep -q 'client-line' "$srv" \
		&& cat "$cli" "$srv" | grep -E -q "$2"
	result $? "$2"
}

# ko_case NAME REGEX "SERVER-ARGS" "CLIENT-ARGS": no connection, and
# one of the outputs matches.
ko_case() {
	selected "$1" || return
	run "$1" "$3" "$4"
	! grep -q 'server-line' "$cli" && ! grep -q 'client-line' "$srv" \
		&& cat "$cli" "$srv" | grep -E -q "$2"
	result $? "$2"
}

# Cipher suites and key types.
for c in TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 \
	TLS_CHACHA20_POLY1305_SHA256
do
	n=$(echo "$c" | sed 's/^TLS_//; s/_SHA.*//' | tr 'A-Z_' 'a-z-')
	ok_case "ec-$n" "TLSv1.3, Cipher is $c" "$EC" "-ciphersuites $c"
	ok_case "rsa-$n" "TLSv1.3, Cipher is $c" "$RSA" "-ciphersuites $c"
done
ok_case rsa-pss-sha512 'signature type: rsa_pss_rsae_sha512' "$RSA" \
	"-sigalgs rsa_pss_rsae_sha256:rsa_pss_rsae_sha512"

# Groups: the first one of the list has a key share. The server prints
# the group.
ok_case default-group 'group: +X25519MLKEM768$' "$EC" ""
ok_case group-x25519 'group: +Curve25519$' "$EC" "-groups X25519"
ok_case group-p256 'group: +secp256r1 ' "$EC" "-groups P-256"
ok_case group-p384 'group: +secp384r1 ' "$EC" "-groups P-384"
ok_case group-p521 'group: +secp521r1 ' "$EC" "-groups P-521"
# Shared I/O buffer: X25519MLKEM768 is not possible, and X25519 is used.
ok_case mono-buffer 'group: +Curve25519$' "$EC -mono" ""

# HelloRetryRequest: key share for a group that the server does not have.
ok_case hrr-hybrid 'group: +X25519MLKEM768$' "$EC" "-groups X448:X25519MLKEM768"
ok_case hrr-x25519 'group: +Curve25519$' "$RSA" "-groups X448:X25519"
ok_case hrr-p384 'group: +secp384r1 ' "$EC" "-groups X448:P-384"
ok_case hrr-sha384 'Cipher is TLS_AES_256_GCM_SHA384' "$EC" \
	"-groups X448:P-521 -ciphersuites TLS_AES_256_GCM_SHA384"
ko_case no-common-group 'handshake failure' "$EC" "-groups X448"

# Client certificates.
ok_case mtls-ec 'Verification: OK' "$EC $EC_ROOT" "$EC_CLI"
ok_case mtls-rsa 'Verification: OK' "$EC $RSA_ROOT" "$RSA_CLI"
ok_case mtls-hrr 'Verification: OK' "$RSA $EC_ROOT" "$EC_CLI -groups X448:P-256"
ok_case mtls-optional 'Acceptable client certificate CA names' \
	"$EC $EC_ROOT -anon_ok" ""
ko_case mtls-missing 'BR_ERR_NO_CLIENT_AUTH|error 38' "$EC $EC_ROOT" ""
ko_case mtls-untrusted 'BR_ERR_X509_NOT_TRUSTED|error 62' \
	"$EC $EC_ROOT" "$RSA_CLI"

# KeyUpdate from the client: with a request for ours (K), or not (k).
ok_case keyupdate-requested 'KEYUPDATE' "$EC" "" K
ok_case keyupdate 'KEYUPDATE' "$EC" "" k

# Extensions, records.
ok_case alpn 'ALPN protocol: two' "$EC -alpn two" "-alpn one,two"
ko_case alpn-strict 'no application protocol' \
	"$EC -alpn three -strictalpn" "-alpn one,two"
ok_case small-records 'group: +X25519MLKEM768$' "$EC" "-maxfraglen 512"
ok_case no-middlebox 'TLSv1.3' "$EC" "-no_middlebox"
BULK=1
ok_case bulk-chacha20 'TLSv1.3' "$EC" "-ciphersuites TLS_CHACHA20_POLY1305_SHA256"
ok_case bulk-aes128 'TLSv1.3' "$RSA" "-ciphersuites TLS_AES_128_GCM_SHA256"
ok_case bulk-small-records 'TLSv1.3' "$EC" "-maxfraglen 1024"
BULK=

# Versions.
ok_case tls12-client 'TLSv1.2, Cipher is ECDHE' "$EC" "-tls1_2"
ok_case tls12-client-rsa 'TLSv1.2, Cipher is ECDHE' "$RSA" "-tls1_2"
ok_case tls12-server 'TLSv1.2, Cipher is ECDHE' "$EC12" ""
ok_case tls12-mtls 'TLSv1.2, Cipher is ECDHE' "$EC $EC_ROOT" "-tls1_2 $EC_CLI"
ko_case tls13-only 'protocol version' "$EC -vmin tls13" "-tls1_2"

echo "$PASSED passed, $FAILED failed"
exit $FAILED

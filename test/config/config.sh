#! /bin/sh
#
# Compile-time algorithm selection (BR_ENABLE_* flags, src/config.h).
# For each configuration: build the library without warnings, link
# samples/client_basic.c (br_ssl_client_init_full()) with it, then check
# that
#   - it connects to the servers it should support, and not to the others
#     (openssl s_server, OpenSSL 3.5 or later, certificates of samples/);
#   - the code of the disabled algorithms is not linked.
#
#   test/config/config.sh            run all configurations
#   test/config/config.sh NAME...    run the named configurations
#   OPENSSL=/path/to/openssl test/config/config.sh
#
# Exit status is 0 if everything passed.

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OPENSSL=${OPENSSL:-openssl}
CC=${CC:-cc}
JOBS=${JOBS:-8}
S="$ROOT/samples"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
ONLY="$*"
FAILED=0
PASSED=0
WARN="-Os -W -Wall -Werror"

# Run a command with a time limit (no 'timeout' on macOS).
limit() {
	perl -e 'alarm shift; exec @ARGV' "$@"
}

# The same for a command in the background: it replaces the subshell, so
# that $! is the command itself, and 'kill' stops it.
limit_bg() {
	exec perl -e 'alarm shift; exec @ARGV' "$@"
}

result() {
	if [ "$1" = 0 ]; then
		echo "PASS  $2"
		PASSED=$((PASSED + 1))
	else
		echo "FAIL  $2"
		FAILED=$((FAILED + 1))
	fi
}

# try yes|no KEY "SERVER-ARGS": connection to a server with a KEY (ec or
# rsa) certificate, which must succeed or not.
try() {
	want=$1; key=$2; sargs=$3
	# Another port if the server does not start: it may be in use.
	for t in 1 2 3; do
		port=$((40000 + $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % 5000))
		# Before the server starts: the redirection below is done by
		# the background process, the output of the previous case
		# would be read.
		rm -f "$WORK/srv"
		# shellcheck disable=SC2086
		limit_bg 20 "$OPENSSL" s_server -accept "127.0.0.1:$port" -www \
			-cert "$S/cert-ee-$key.pem" -key "$S/key-ee-$key.pem" \
			-cert_chain "$S/cert-ica-$key.pem" $sargs \
			> "$WORK/srv" 2>&1 &
		spid=$!
		i=0
		while ! grep -qs ACCEPT "$WORK/srv" && [ $i -lt 50 ] \
			&& kill -0 $spid 2>/dev/null; do
			i=$((i + 1))
			perl -e 'select(undef, undef, undef, 0.1)'
		done
		if grep -qs ACCEPT "$WORK/srv"; then
			break
		fi
		kill $spid 2>/dev/null
		wait $spid 2>/dev/null
		spid=
	done
	if [ -z "$spid" ]; then
		result 1 "$name: $key $sargs: server not started"
		sed 's/^/	/' "$WORK/srv" | tail -8
		return
	fi
	limit 10 "$WORK/$name/client" localhost "$port" \
		> "$WORK/out" 2> "$WORK/err"
	kill $spid 2>/dev/null
	wait $spid 2>/dev/null
	got=no
	if grep -q 'Ciphers supported in s_server' "$WORK/out"; then
		got=yes
	fi
	[ $got = "$want" ]
	st=$?
	result $st "$name: $key $sargs: connects=$want"
	if [ $st != 0 ]; then
		sed 's/^/	/' "$WORK/srv" "$WORK/err" | tail -8
	fi
}

# build NAME "FLAGS": library and client; 1 if the configuration is not
# to be run.
build() {
	name=$1; flags=$2
	if [ -n "$ONLY" ] && ! echo " $ONLY " | grep -q " $name "; then
		return 1
	fi
	mkdir "$WORK/$name"
	if ! make -C "$ROOT" -s -j"$JOBS" lib BUILD="$WORK/$name" CC="$CC" \
		LD="$CC" CFLAGS="$WARN $2" > "$WORK/log" 2>&1 \
		|| ! "$CC" -Os -I"$ROOT/inc" -o "$WORK/$name/client" \
		"$S/client_basic.c" "$WORK/$name/libbearssl.a" >> "$WORK/log" 2>&1
	then
		result 1 "$name: build"
		tail -20 "$WORK/log"
		return 1
	fi
	nm "$WORK/$name/client" | sed 's/.* _*//' > "$WORK/$name/sym"
	result 0 "$name: build"
}

# absent REGEX: no symbol of the client matches. To detect a regex that
# matches nothing at all, each of its alternatives must match a symbol
# of the default configuration.
absent() {
	found=$(grep -E "^($1)" "$WORK/$name/sym" | tr '\n' ' ')
	[ -z "$found" ]
	result $? "$name: not linked: $1 $found"
	if [ -f "$WORK/default/sym" ]; then
		for r in $(echo "$1" | tr '|' ' '); do
			grep -qE "^$r" "$WORK/default/sym" \
				|| result 1 "$name: no symbol $r in 'default'"
		done
	fi
}

# interop PREFIX: the cases of test/tls13/interop.sh whose names start
# with PREFIX, with brssl on this library, 4 groups in parallel. They
# cover the whole handshake: client certificates, HelloRetryRequest,
# hybrid key exchange, KeyUpdate, bulk data.
interop() {
	if ! make -C "$ROOT" -s -j"$JOBS" tools BUILD="$WORK/$name" \
		CC="$CC" LD="$CC" CFLAGS="$WARN $flags" > "$WORK/log" 2>&1
	then
		result 1 "$name: build brssl"
		tail -20 "$WORK/log"
		return
	fi
	grep -oE "[a-z]+_case +$1[a-z0-9-]+" "$ROOT/test/tls13/interop.sh" \
		| awk '{ print $2 }' | grep -vE "${2:-^$}" > "$WORK/cases"
	pids=
	for g in 0 1 2 3; do
		# shellcheck disable=SC2046
		BRSSL="$WORK/$name/brssl" OPENSSL="$OPENSSL" \
			PORTS="$((20000 + g * 5000)) 5000" sh "$ROOT/test/tls13/interop.sh" \
			$(awk "NR % 4 == $g" "$WORK/cases") > "$WORK/i$g" 2>&1 &
		pids="$pids $!"
	done
	# shellcheck disable=SC2086
	wait $pids
	grep -hv '^PASS\|passed' "$WORK"/i[0-3]
	n=$(cat "$WORK"/i[0-3] | grep -c '^PASS\|^SKIP')
	[ "$n" -gt 0 ] && [ "$n" = "$(wc -l < "$WORK/cases" | tr -d ' ')" ]
	result $? "$name: interop.sh $1*: $n cases"
}

# interop_server CASE...: these cases of test/tls13/interop_server.sh,
# with the brssl built by interop().
interop_server() {
	BRSSL="$WORK/$name/brssl" OPENSSL="$OPENSSL" \
		sh "$ROOT/test/tls13/interop_server.sh" "$@" > "$WORK/is" 2>&1
	grep -v '^PASS\|passed' "$WORK/is"
	[ "$(grep -c '^PASS' "$WORK/is")" = $# ]
	result $? "$name: interop_server.sh: $# cases"
}

T12=-tls1_2
T13=-tls1_3
NO_CBC="-DBR_ENABLE_AES_CBC=0"
NO_CCM="-DBR_ENABLE_AES_CCM=0"
NO_CHAPOL="-DBR_ENABLE_CHACHA20_POLY1305=0"
NO_GCM="-DBR_ENABLE_AES_GCM=0"
NO_P384P521="-DBR_ENABLE_SECP384R1=0 -DBR_ENABLE_SECP521R1=0"

if build default ""; then
	try yes ec $T13
	try yes rsa $T13
	try yes ec "$T12 -cipher ECDHE-ECDSA-AES128-SHA"
	try yes rsa $T12
fi

# ECDSA P-256, AES-128-GCM and SHA-256 only: what the client profile of
# ArduinoIoTCloud selects.
P256="-DBR_ENABLE_RSA=0 $NO_P384P521 -DBR_ENABLE_X25519=0 $NO_CHAPOL
	$NO_CCM $NO_CBC -DBR_ENABLE_SHA384=0 -DBR_ENABLE_SHA512=0"
P256=$(echo "$P256" | tr -s '\n\t' ' ')
P256_ABSENT="br_rsa_|br_ec_prime_|br_ec_c25519_|br_chacha20|br_poly1305"
P256_ABSENT="$P256_ABSENT|br_sslrec_in_ccm|br_sslrec_in_cbc|br_aes_.*cbcdec"
P256_ABSENT="$P256_ABSENT|br_sha384|br_sha512|br_sha1_|br_secp384r1|br_secp521r1"
if build p256 "$P256"; then
	try yes ec $T13
	try yes ec $T12
	try no rsa $T13
	try no rsa $T12
	try no ec "$T13 -groups X25519"
	try no ec "$T13 -ciphersuites TLS_AES_256_GCM_SHA384"
	try no ec "$T12 -cipher ECDHE-ECDSA-AES128-SHA"
	absent "$P256_ABSENT"
fi

# The same, selected by a bearssl_config.h in the include path.
mkdir "$WORK/inc"
for f in $P256; do
	echo "$f" | sed 's/^-D\(.*\)=0$/#define \1   0/'
done > "$WORK/inc/bearssl_config.h"
if build p256-header "-I$WORK/inc"; then
	try yes ec $T13
	absent "$P256_ABSENT"
fi

if build tls12 "-DBR_ENABLE_TLS13=0"; then
	try yes ec $T12
	try yes rsa $T12
	try no ec $T13
	absent "br_sslrec_in_gcm13|br_sslrec_in_chapol13|br_rsa_i.*_pss|br_tls13_"
	interop tls12- rsa-pss
	interop_server tls12-client tls12-client-rsa tls12-server tls12-mtls
fi

if build tls13 "-DBR_ENABLE_TLS12=0"; then
	try yes ec $T13
	try yes rsa $T13
	try no ec $T12
	absent "br_sslrec_in_ccm|br_sslrec_in_cbc|br_aes_.*cbcdec|br_sha1_"
	absent "br_sslrec_in_gcm_|br_sslrec_in_chapol_|br_tls_phash|br_tls12_"
	interop tls13-
	interop_server ec-aes-128-gcm rsa-chacha20-poly1305 default-group \
		hrr-hybrid mtls-ec mtls-missing keyupdate-requested alpn \
		tls13-only
fi

if build rsa "-DBR_ENABLE_ECDSA=0 $NO_P384P521 -DBR_ENABLE_SECP256R1=0"; then
	try yes rsa $T13
	try yes rsa $T12
	try no ec $T13
	try no ec $T12
	try no rsa "$T13 -groups P-256"
	absent "br_ecdsa_|br_ec_p256_|br_ec_prime_"
fi

# P-384 and P-521 are the only groups: no HelloRetryRequest with P-384.
if build p384p521 "-DBR_ENABLE_X25519=0 -DBR_ENABLE_SECP256R1=0"; then
	try yes rsa "$T13 -groups P-384"
	try yes rsa "$T13 -groups P-521"
	try yes rsa "$T12 -groups P-384"
	try no rsa "$T13 -groups X25519:P-256"
	absent "br_ec_p256_|br_ec_c25519_"
fi

if build chapol "$NO_GCM $NO_CCM $NO_CBC"; then
	try yes ec $T13
	try yes rsa $T12
	try no ec "$T13 -ciphersuites TLS_AES_128_GCM_SHA256"
	absent "br_aes_|br_ghash_|br_sslrec_in_gcm"
fi

if build cbc "-DBR_ENABLE_TLS13=0 $NO_GCM $NO_CCM $NO_CHAPOL"; then
	try yes ec "$T12"
	try no ec "$T12 -cipher ECDHE-ECDSA-AES128-GCM-SHA256"
	absent "br_ghash_|br_chacha20|br_sslrec_in_gcm|br_sslrec_in_ccm"
fi

# Combinations that cannot work must not compile.
reject() {
	if [ -n "$ONLY" ] && ! echo " $ONLY " | grep -q " reject "; then
		return
	fi
	echo '#include "inner.h"' > "$WORK/r.c"
	# shellcheck disable=SC2086
	if "$CC" -I"$ROOT/src" -I"$ROOT/inc" $1 -c -o "$WORK/r.o" \
		"$WORK/r.c" 2> "$WORK/err"
	then
		result 1 "reject: $1"
	else
		grep -q '#error.*BR_ENABLE_.*need\|error: .*BR_ENABLE_.*need' "$WORK/err"
		result $? "reject: $1"
	fi
}
reject "-DBR_ENABLE_TLS12=0 -DBR_ENABLE_TLS13=0"
reject "-DBR_ENABLE_RSA=0 -DBR_ENABLE_ECDSA=0"
reject "$NO_P384P521 -DBR_ENABLE_SECP256R1=0"
reject "-DBR_ENABLE_ECDSA=0 $NO_P384P521 -DBR_ENABLE_X25519=0 -DBR_ENABLE_SECP256R1=0"
reject "-DBR_ENABLE_TLS12=0 $NO_GCM $NO_CHAPOL"
reject "$NO_GCM $NO_CHAPOL"
reject "-DBR_ENABLE_TLS13=0 -DBR_ENABLE_ECDSA=0 $NO_GCM $NO_CHAPOL $NO_CBC"

echo "$PASSED passed, $FAILED failed"
[ $FAILED = 0 ]

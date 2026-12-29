#! /bin/sh
#
# Interoperability tests: 'brssl client' against 'openssl s_server'
# (OpenSSL 3.5 or later), with the certificates of samples/.
#
#   test/tls13/interop.sh            run all cases
#   test/tls13/interop.sh NAME...    run the named cases
#   OPENSSL=/path/to/openssl test/tls13/interop.sh
#   PORTS="20000 5000" test/tls13/interop.sh
#                                    ports 20000 to 24999 only: runs in
#                                    parallel need separate ranges
#
# Each case starts a server on a free local port, connects with brssl,
# sends an HTTP request and checks the output: the version and cipher
# suite that brssl reports once the handshake completes, or the server
# page (application data). Exit status is the number of failed cases.
#
# The tls13-cookie-* cases need cookie_server.c, built here with cc and
# the headers of the same OpenSSL (Debian: libssl-dev). They are skipped
# if it does not build, or fail with NO_SKIP=1 (CI).

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BRSSL="${BRSSL:-$ROOT/build/brssl}"
OPENSSL=${OPENSSL:-openssl}
S="$ROOT/samples"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

EC_SRV="-cert $S/cert-ee-ec.pem -key $S/key-ee-ec.pem -cert_chain $S/cert-ica-ec.pem"
RSA_SRV="-cert $S/cert-ee-rsa.pem -key $S/key-ee-rsa.pem -cert_chain $S/cert-ica-rsa.pem"
EC_CA="-CA $S/cert-root-ec.pem"
# Client certificates (mTLS): the sample chains, also valid as clients.
# The client sends its intermediate CA; the server checks the chain up to
# the root (-verify_return_error: s_server otherwise only logs the
# verification errors).
cat "$S/cert-ee-ec.pem" "$S/cert-ica-ec.pem" > "$WORK/chain-ec.pem"
cat "$S/cert-ee-rsa.pem" "$S/cert-ica-rsa.pem" > "$WORK/chain-rsa.pem"
EC_CLI="-cert $WORK/chain-ec.pem -key $S/key-ee-ec.pem"
RSA_CLI="-cert $WORK/chain-rsa.pem -key $S/key-ee-rsa.pem"
VFY="-verify_return_error"
RSA_CA="-CA $S/cert-root-rsa.pem"

# Random port in the range PORTS (first, number). The relay of the
# fragmented cases uses the next one.
PORTS=${PORTS:-20000 20000}
pick_port() {
	r=$(od -An -N2 -tu2 /dev/urandom | tr -d ' ')
	echo $((${PORTS% *} + r % (${PORTS#* } - 1)))
}

# Run a command with a time limit (no 'timeout' on macOS).
limit() {
	perl -e 'alarm shift; exec @ARGV' "$@"
}

# Relay between the client and the server: listens on port $1, connects
# to the server on port $2, and splits each plaintext handshake record
# of the server (before its change_cipher_spec or first encrypted record)
# into records of at most $3 bytes. The client then receives the
# ServerHello in many records, with its key share spread over them.
cat > "$WORK/relay.pl" <<'EOF'
use strict;
use IO::Socket::INET;
use IO::Select;
my ($lport, $sport, $frag) = @ARGV;
my $l = IO::Socket::INET->new(LocalAddr => '127.0.0.1',
	LocalPort => $lport, Listen => 1, ReuseAddr => 1) or die "listen";
print "ACCEPT\n";
STDOUT->flush;
my $c = $l->accept or die "accept";
my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1',
	PeerPort => $sport) or die "connect";
my $sel = IO::Select->new($c, $s);
my ($buf, $plain) = ('', 1);
LOOP: while (1) {
	for my $h ($sel->can_read) {
		my $n = sysread($h, my $d, 65536);
		last LOOP unless $n;
		if ($h == $c) {
			syswrite($s, $d);
			next;
		}
		$buf .= $d;
		while (length($buf) >= 5) {
			my ($t, $v, $len) = unpack('C n n', $buf);
			last if length($buf) < 5 + $len;
			my $p = substr($buf, 5, $len);
			$buf = substr($buf, 5 + $len);
			$plain = 0 if $t != 22;
			if ($plain) {
				for (my $o = 0; $o < $len; $o += $frag) {
					my $f = substr($p, $o, $frag);
					syswrite($c, pack('C n n', $t, $v,
						length $f) . $f);
				}
			} else {
				syswrite($c, pack('C n n', $t, $v, $len) . $p);
			}
		}
	}
}
EOF

# case NAME EXPECTED-REGEX "SERVER-ARGS" "CLIENT-ARGS" [FRAGMENT]
# With FRAGMENT, the client goes through the relay above. With
# COOKIE_GROUPS set, the server is cookie_server with these groups, and
# SERVER-ARGS is not used.
FAILED=0
PASSED=0
SKIPPED=0
COOKIE_GROUPS=
run_case() {
	name=$1; expect=$2; sargs=$3; cargs=$4; frag=$5
	if [ -n "$ONLY" ] && ! echo " $ONLY " | grep -q " $name "; then
		return
	fi
	port=$(pick_port)
	if [ -n "$COOKIE_GROUPS" ]; then
		limit 20 "$WORK/cookie_server" $port "$COOKIE_GROUPS" \
			"$S/cert-ee-ec.pem" "$S/key-ee-ec.pem" \
			"$S/cert-ica-ec.pem" > "$WORK/$name.srv" 2>&1 &
	else
		# shellcheck disable=SC2086
		limit 20 "$OPENSSL" s_server -accept "127.0.0.1:$port" -www \
			-naccept 1 $sargs > "$WORK/$name.srv" 2>&1 &
	fi
	spid=$!
	i=0
	# s_server prints ACCEPT once listening.
	while ! grep -q ACCEPT "$WORK/$name.srv" 2>/dev/null; do
		i=$((i + 1))
		if [ $i -gt 50 ]; then break; fi
		perl -e 'select(undef, undef, undef, 0.1)'
	done
	cport=$port
	if [ -n "$frag" ]; then
		cport=$((port + 1))
		limit 20 perl "$WORK/relay.pl" $cport $port "$frag" \
			> "$WORK/$name.relay" 2>&1 &
		rpid=$!
		i=0
		while ! grep -q ACCEPT "$WORK/$name.relay" 2>/dev/null; do
			i=$((i + 1))
			if [ $i -gt 50 ]; then break; fi
			perl -e 'select(undef, undef, undef, 0.1)'
		done
	fi
	# shellcheck disable=SC2086
	# Keep stdin open for a moment, so that the server page (sent
	# with the application keys) is received.
	(printf 'GET / HTTP/1.0\r\n\r\n'; perl -e 'select(undef, undef, undef, 1)') \
		| limit 10 "$BRSSL" client \
		"127.0.0.1:$cport" -sni localhost $cargs > "$WORK/$name.cli" 2>&1
	kill $spid 2>/dev/null
	wait $spid 2>/dev/null
	if [ -n "$frag" ]; then
		kill $rpid 2>/dev/null
		wait $rpid 2>/dev/null
	fi
	if grep -E -q "$expect" "$WORK/$name.cli"; then
		echo "PASS  $name"
		PASSED=$((PASSED + 1))
	else
		echo "FAIL  $name   (expected: $expect)"
		sed 's/^/        cli: /' "$WORK/$name.cli" | tail -6
		sed 's/^/        srv: /' "$WORK/$name.srv" | tail -4
		FAILED=$((FAILED + 1))
	fi
}

# KeyUpdate case: interactive s_server (no -www); after the handshake
# the server sends a KeyUpdate ('K': update requested, 'k': not
# requested) then a line of text; the client sends a line before and
# one after. Both late lines must arrive: the client decrypted the
# server's records under the updated keys, and the server decrypted
# the client's records under the client's updated keys.
# ku_case NAME COMMAND
ku_case() {
	name=$1; cmd=$2
	if [ -n "$ONLY" ] && ! echo " $ONLY " | grep -q " $name "; then
		return
	fi
	port=$(pick_port)
	nap() { perl -e "select(undef, undef, undef, $1)"; }
	(nap 2; printf '%s\n' "$cmd"; nap 0.5; printf 'server-after-update\n'; nap 2) \
		| limit 15 "$OPENSSL" s_server -accept "127.0.0.1:$port" \
		-naccept 1 -tls1_3 $EC_SRV > "$WORK/$name.srv" 2>&1 &
	spid=$!
	i=0
	while ! grep -q ACCEPT "$WORK/$name.srv" 2>/dev/null; do
		i=$((i + 1))
		if [ $i -gt 50 ]; then break; fi
		nap 0.1
	done
	(printf 'client-before\n'; nap 3.5; printf 'client-after-update\n'; nap 1) \
		| limit 12 "$BRSSL" client "127.0.0.1:$port" -sni localhost \
		$EC_CA -vmax tls13 > "$WORK/$name.cli" 2>&1
	wait $spid 2>/dev/null
	if grep -q 'server-after-update' "$WORK/$name.cli" \
		&& grep -q 'client-after-update' "$WORK/$name.srv"
	then
		echo "PASS  $name"
		PASSED=$((PASSED + 1))
	else
		echo "FAIL  $name"
		sed 's/^/        cli: /' "$WORK/$name.cli" | tail -6
		sed 's/^/        srv: /' "$WORK/$name.srv" | tail -6
		FAILED=$((FAILED + 1))
	fi
}

# Bulk case: TLS 1.2 with a CBC suite, interactive s_server (no -www).
# Each side sends 40 lines of 1000 bytes (more than 16 KB, so several
# full-size records) then an end marker; both markers must arrive.
# bulk_case NAME OPENSSL-CIPHER BEARSSL-SUITE
bulk_case() {
	name=$1; ocs=$2; bcs=$3
	if [ -n "$ONLY" ] && ! echo " $ONLY " | grep -q " $name "; then
		return
	fi
	port=$(pick_port)
	nap() { perl -e "select(undef, undef, undef, $1)"; }
	bulk() { perl -e "print 'x' x 999, \"\\n\" for 1..40; print \"$1\\n\""; }
	(nap 2; bulk server-bulk-end; nap 2) \
		| limit 15 "$OPENSSL" s_server -accept "127.0.0.1:$port" \
		-naccept 1 -tls1_2 -cipher "$ocs" $RSA_SRV \
		> "$WORK/$name.srv" 2>&1 &
	spid=$!
	i=0
	while ! grep -q ACCEPT "$WORK/$name.srv" 2>/dev/null; do
		i=$((i + 1))
		if [ $i -gt 50 ]; then break; fi
		nap 0.1
	done
	(bulk client-bulk-end; nap 3.5) \
		| limit 12 "$BRSSL" client "127.0.0.1:$port" -sni localhost \
		$RSA_CA -cs "$bcs" > "$WORK/$name.cli" 2>&1
	wait $spid 2>/dev/null
	if grep -q 'server-bulk-end' "$WORK/$name.cli" \
		&& grep -q 'client-bulk-end' "$WORK/$name.srv"
	then
		echo "PASS  $name"
		PASSED=$((PASSED + 1))
	else
		echo "FAIL  $name"
		sed 's/^/        cli: /' "$WORK/$name.cli" | tail -6
		sed 's/^/        srv: /' "$WORK/$name.srv" | tail -6
		FAILED=$((FAILED + 1))
	fi
}

ONLY="$*"

# TLS 1.2 servers: the client must keep negotiating TLS 1.2, also when it
# offers TLS 1.3.
run_case tls12-ec 'version: +TLS 1\.2' "$EC_SRV -tls1_2" "$EC_CA"
run_case tls12-rsa 'version: +TLS 1\.2' "$RSA_SRV -tls1_2" "$RSA_CA"
run_case tls12-ec-offer13 'version: +TLS 1\.2' "$EC_SRV -tls1_2" \
	"$EC_CA -vmax tls13"
run_case tls12-rsa-offer13 'version: +TLS 1\.2' "$RSA_SRV -tls1_2" \
	"$RSA_CA -vmax tls13"
# A server that only accepts static RSA key exchange: no common suite
# (alert handshake_failure, 256 + 40).
run_case tls12-no-static-rsa 'SSL error 296' \
	"$RSA_SRV -tls1_2 -cipher kRSA:@SECLEVEL=0" "$RSA_CA -vmax tls13"
# TLS 1.2 mTLS: the server requires a client certificate.
run_case tls12-mtls-ec 'Client certificate' \
	"$EC_SRV -tls1_2 -Verify 2 $VFY -CAfile $S/cert-root-ec.pem" "$EC_CA $EC_CLI"

# TLS 1.3 only client; a TLS 1.2 server refuses it (alert protocol_version,
# 256 + 70).
run_case tls13-only 'version: +TLS 1\.3' "$EC_SRV" "$EC_CA -vmin tls13 -vmax tls13"
run_case tls13-only-tls12 'SSL error 326' "$EC_SRV -tls1_2" \
	"$EC_CA -vmin tls13 -vmax tls13"

# TLS 1.2 server forced to sign its ServerKeyExchange with RSA-PSS (the
# client advertises RSA-PSS when it offers TLS 1.3).
run_case tls12-rsa-pss 'version: +TLS 1\.2' \
	"$RSA_SRV -tls1_2 -sigalgs RSA-PSS+SHA256:RSA-PSS+SHA384" \
	"$RSA_CA -vmax tls13"

# TLS 1.3 servers, with OpenSSL defaults (two NewSessionTicket messages
# after the handshake, read and ignored by the client).
T13="-tls1_3"
run_case tls13-ec 'version: +TLS 1\.3' "$EC_SRV $T13" "$EC_CA -vmax tls13"
run_case tls13-rsa 'version: +TLS 1\.3' "$RSA_SRV $T13" "$RSA_CA -vmax tls13"
run_case tls13-aes128 'cipher suite: +AES_128_GCM_SHA256' "$EC_SRV $T13" \
	"$EC_CA -vmax tls13 -cs AES_128_GCM_SHA256"
run_case tls13-aes256 'cipher suite: +AES_256_GCM_SHA384' "$EC_SRV $T13" \
	"$EC_CA -vmax tls13 -cs AES_256_GCM_SHA384"
run_case tls13-chacha 'cipher suite: +CHACHA20_POLY1305_SHA256' \
	"$EC_SRV $T13" "$EC_CA -vmax tls13 -cs CHACHA20_POLY1305_SHA256"
run_case tls13-rsa-pss384 'version: +TLS 1\.3' \
	"$RSA_SRV $T13 -sigalgs RSA-PSS+SHA384" "$RSA_CA -vmax tls13"
# Application data both ways: the server page reports TLS 1.3.
run_case tls13-data-ec 'Protocol +: TLSv1\.3' "$EC_SRV $T13" \
	"$EC_CA -vmax tls13"
run_case tls13-data-chacha 'Cipher is TLS_CHACHA20_POLY1305_SHA256' \
	"$EC_SRV $T13" "$EC_CA -vmax tls13 -cs CHACHA20_POLY1305_SHA256"
run_case tls12-data 'Protocol +: TLSv1\.2' "$RSA_SRV -tls1_2" \
	"$RSA_CA -vmax tls13"
run_case tls13-many-tickets 'Protocol +: TLSv1\.3' \
	"$EC_SRV $T13 -num_tickets 5" "$EC_CA -vmax tls13"

# HelloRetryRequest: the server does not accept our X25519 key share and
# asks for another group.
run_case tls13-hrr-p256 'Protocol +: TLSv1\.3' \
	"$EC_SRV $T13 -groups P-256" "$EC_CA -vmax tls13"
run_case tls13-hrr-p384 'Protocol +: TLSv1\.3' \
	"$EC_SRV $T13 -groups P-384" "$EC_CA -vmax tls13"
run_case tls13-hrr-p521-rsa 'Protocol +: TLSv1\.3' \
	"$RSA_SRV $T13 -groups P-521" "$RSA_CA -vmax tls13"
run_case tls13-hrr-chacha 'Cipher is TLS_CHACHA20_POLY1305_SHA256' \
	"$EC_SRV $T13 -groups P-256" \
	"$EC_CA -vmax tls13 -cs CHACHA20_POLY1305_SHA256"

# HelloRetryRequest with a cookie (cookie_server.c). If the server
# accepts one of the client's key shares, it only asks for the cookie: the
# client must send the same key shares again, the hybrid included.
cookie_case() {
	COOKIE_GROUPS=$2
	run_case "$1" "Cookie accepted, group: $3\$" "" "$EC_CA -vmax tls13 $4" $5
	COOKIE_GROUPS=
}
prefix=$(dirname "$(dirname "$(realpath "$(command -v "$OPENSSL")")")")
if ${CC:-cc} -W -Wall -I"$prefix/include" -o "$WORK/cookie_server" \
	"$ROOT/test/tls13/cookie_server.c" -L"$prefix/lib" \
	-Wl,-rpath,"$prefix/lib" -lssl -lcrypto > "$WORK/cc.log" 2>&1
then
	cookie_case tls13-cookie-mlkem X25519MLKEM768 X25519MLKEM768
	cookie_case tls13-cookie-both X25519MLKEM768:X25519 X25519MLKEM768
	cookie_case tls13-cookie-x25519 X25519 x25519
	cookie_case tls13-cookie-mono X25519 x25519 -mono
	cookie_case tls13-cookie-sha384 X25519MLKEM768 X25519MLKEM768 \
		"-cs AES_256_GCM_SHA384"
	cookie_case tls13-cookie-frag7 X25519MLKEM768 X25519MLKEM768 "" 7
	# Cookie and another group.
	cookie_case tls13-cookie-p256 P-256 secp256r1
elif [ -n "$NO_SKIP" ]; then
	echo "FAIL  tls13-cookie-*   (cookie_server.c does not build)"
	head -5 "$WORK/cc.log"
	FAILED=$((FAILED + 1))
else
	echo "SKIP  tls13-cookie-*   (cookie_server.c does not build)"
	SKIPPED=$((SKIPPED + 1))
fi

# TLS 1.3 mTLS: the server requires a client certificate (EC key:
# ECDSA with the hash of the curve; RSA key: RSA-PSS).
run_case tls13-mtls-ec 'Client certificate' \
	"$EC_SRV $T13 -Verify 2 $VFY -CAfile $S/cert-root-ec.pem" \
	"$EC_CA -vmax tls13 $EC_CLI"
run_case tls13-mtls-rsa 'Client certificate' \
	"$EC_SRV $T13 -Verify 2 $VFY -CAfile $S/cert-root-rsa.pem" \
	"$EC_CA -vmax tls13 $RSA_CLI"
run_case tls13-mtls-rsa-pss384 'Client certificate' \
	"$RSA_SRV $T13 -Verify 2 $VFY -CAfile $S/cert-root-rsa.pem -client_sigalgs RSA-PSS+SHA384" \
	"$RSA_CA -vmax tls13 $RSA_CLI"
# Certificate requested but optional, client without certificate: the
# client sends an empty Certificate and no CertificateVerify.
run_case tls13-mtls-optional-none 'Protocol +: TLSv1\.3' \
	"$EC_SRV $T13 -verify 2 $VFY -CAfile $S/cert-root-ec.pem" \
	"$EC_CA -vmax tls13"
# Same with a client certificate, but the server only wants signatures
# that the client cannot make.
run_case tls13-mtls-optional-sigalg 'Protocol +: TLSv1\.3' \
	"$EC_SRV $T13 -verify 2 $VFY -CAfile $S/cert-root-ec.pem -client_sigalgs mldsa65" \
	"$EC_CA -vmax tls13 $EC_CLI"
# Client certificate after a HelloRetryRequest (transcript check).
run_case tls13-mtls-hrr 'Client certificate' \
	"$EC_SRV $T13 -groups P-256 -Verify 2 $VFY -CAfile $S/cert-root-ec.pem" \
	"$EC_CA -vmax tls13 $EC_CLI"

# Supported groups: X25519MLKEM768 first, then X25519 (the preferred
# curve), then the other curves in increasing ID values.
run_case tls13-groups-order 'Supported groups: X25519MLKEM768:x25519:secp256r1:' \
	"$EC_SRV $T13" "$EC_CA -vmax tls13"

# Hybrid key exchange X25519MLKEM768. The server accepts only that group
# (it cannot ask for it with a HelloRetryRequest: the client sent that
# key share), or X25519 only (the client drops its ML-KEM key). With
# both, OpenSSL prefers the hybrid, as in the cases above.
run_case tls13-mlkem 'Shared groups: X25519MLKEM768$' \
	"$EC_SRV $T13 -groups X25519MLKEM768" "$EC_CA -vmax tls13"
run_case tls13-mlkem-aes256 'Cipher is TLS_AES_256_GCM_SHA384' \
	"$EC_SRV $T13 -groups X25519MLKEM768" \
	"$EC_CA -vmax tls13 -cs AES_256_GCM_SHA384"
run_case tls13-mlkem-rsa 'Protocol +: TLSv1\.3' \
	"$RSA_SRV $T13 -groups X25519MLKEM768" "$RSA_CA -vmax tls13"
run_case tls13-mlkem-mtls 'Client certificate' \
	"$EC_SRV $T13 -groups X25519MLKEM768 -Verify 2 $VFY -CAfile $S/cert-root-ec.pem" \
	"$EC_CA -vmax tls13 $EC_CLI"
run_case tls13-mlkem-server-x25519 'Shared groups: x25519$' \
	"$EC_SRV $T13 -groups X25519" "$EC_CA -vmax tls13"
# The key exchange group the client reports
# (br_ssl_engine_get_tls13_group()).
run_case tls13-group-mlkem 'key exchange group: +X25519MLKEM768$' \
	"$EC_SRV $T13 -groups X25519MLKEM768" "$EC_CA -vmax tls13"
run_case tls13-group-x25519 'key exchange group: +Curve25519$' \
	"$EC_SRV $T13 -groups X25519" "$EC_CA -vmax tls13"
run_case tls13-group-hrr-p256 'key exchange group: +secp256r1' \
	"$EC_SRV $T13 -groups P-256" "$EC_CA -vmax tls13"
# The server's plaintext handshake records cut to 7 bytes, or 1 byte:
# the ML-KEM ciphertext arrives in many pieces.
run_case tls13-mlkem-frag7 'Shared groups: X25519MLKEM768$' \
	"$EC_SRV $T13 -groups X25519MLKEM768" "$EC_CA -vmax tls13" 7
run_case tls13-mlkem-frag1 'Shared groups: X25519MLKEM768$' \
	"$EC_SRV $T13 -groups X25519MLKEM768" "$EC_CA -vmax tls13" 1
run_case tls13-hrr-frag7 'Shared groups: secp256r1$' \
	"$EC_SRV $T13 -groups P-256" "$EC_CA -vmax tls13" 7
# No room for ML-KEM in the I/O buffers: shared buffer (-mono), or an
# output buffer of 597 bytes (-buf 20000). The client offers X25519 only.
run_case tls13-mlkem-mono 'Supported groups: x25519:secp256r1:' \
	"$EC_SRV $T13" "$EC_CA -vmax tls13 -mono"
run_case tls13-mlkem-small-obuf 'Supported groups: x25519:secp256r1:' \
	"$EC_SRV $T13" "$EC_CA -vmax tls13 -buf 20000"

# Post-handshake KeyUpdate from the server.
ku_case tls13-keyupdate-requested K
ku_case tls13-keyupdate-not-requested k

# TLS 1.2 CBC records (explicit IV), HMAC-SHA1 and HMAC-SHA384: bulk
# application data both ways.
bulk_case tls12-cbc-sha1 ECDHE-RSA-AES128-SHA ECDHE_RSA_WITH_AES_128_CBC_SHA
bulk_case tls12-cbc-sha384 ECDHE-RSA-AES256-SHA384 \
	ECDHE_RSA_WITH_AES_256_CBC_SHA384

echo "$PASSED passed, $FAILED failed, $SKIPPED skipped"
exit $FAILED

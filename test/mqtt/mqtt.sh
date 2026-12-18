#! /bin/sh
#
# MQTT over TLS against public brokers: 'brssl client' (TLS 1.3 and
# X25519MLKEM768 offered) connects, subscribes to a random topic,
# publishes a random payload to it and must receive it back. Each case
# also checks the negotiated version and key exchange group, as brssl
# reports them. Needs network access; meant as a CI step.
#
#   test/mqtt/mqtt.sh [case...]        (default: all cases)
#
# Environment:
#   BRSSL    brssl binary (default: build/brssl)
#   CA_FILE  trust anchors, PEM (default: the system CA bundle)
#
# The brokers are public test services: their TLS configuration can
# change. A failing case prints what was negotiated.

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
BRSSL=${BRSSL:-$ROOT/build/brssl}
if [ -z "$CA_FILE" ]; then
	for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt \
		/etc/ssl/cert.pem; do
		if [ -f "$f" ]; then CA_FILE=$f; break; fi
	done
fi
if [ ! -x "$BRSSL" ] || [ ! -f "$CA_FILE" ]; then
	echo "missing brssl ($BRSSL) or CA bundle ($CA_FILE)" >&2
	exit 1
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

# MQTT 3.1.1 client packets: CONNECT (clean session, optional user name
# and password), SUBSCRIBE to the topic (QoS 0), PUBLISH to it (QoS 0);
# then a pause for the echo, and DISCONNECT.
cat > "$WORK/packets.pl" <<'EOF'
use strict;
my ($cid, $topic, $payload, $wait, $user, $pass) = @ARGV;
$| = 1;
sub str { pack('n', length $_[0]) . $_[0] }
sub rlen {
	my $n = shift;
	my $s = '';
	do {
		my $b = $n % 128;
		$n = int($n / 128);
		$b |= 0x80 if $n;
		$s .= chr $b;
	} while ($n);
	return $s;
}
sub pkt { my ($h, $body) = @_; return chr($h) . rlen(length $body) . $body }
my $flags = 0x02;
my $cred = '';
if (defined $user && $user ne '') {
	$flags |= 0xC0;
	$cred = str($user) . str($pass);
}
print pkt(0x10, str('MQTT') . chr(4) . chr($flags) . pack('n', 60)
	. str($cid) . $cred);
print pkt(0x82, pack('n', 1) . str($topic) . chr(0));
print pkt(0x30, str($topic) . $payload);
select(undef, undef, undef, $wait);
print pkt(0xE0, '');
select(undef, undef, undef, 0.5);
EOF

# Kill a command after N seconds (no dependency on coreutils timeout).
limit() {
	secs=$1; shift
	perl -e 'alarm shift; exec @ARGV or die "exec: $!"' "$secs" "$@"
}

PASSED=0
FAILED=0

# mqtt_case NAME HOST:PORT VERSION GROUP USER PASS BRSSL-OPTIONS...
# VERSION: "TLS 1.3" or "TLS 1.2"; GROUP: key exchange group expected
# for TLS 1.3 ("-" for TLS 1.2).
mqtt_case() {
	name=$1; hp=$2; version=$3; group=$4; user=$5; pass=$6; shift 6
	if [ -n "$ONLY" ] && ! echo " $ONLY " | grep -q " $name "; then
		return
	fi
	try=0
	while [ $try -lt 2 ]; do
		try=$((try + 1))
		id=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
		perl "$WORK/packets.pl" "bearssl-pq-ci-$id" \
			"bearssl-pq/ci/$id" "payload-$id" 3 "$user" "$pass" \
			| limit 20 "$BRSSL" client "$hp" -CA "$CA_FILE" \
			"$@" > "$WORK/$name.out" 2> "$WORK/$name.err"
		v=$(sed -n 's/^ *version: *//p' "$WORK/$name.err")
		g=$(sed -n 's/^ *key exchange group: *//p' "$WORK/$name.err")
		[ -n "$g" ] || g=-
		connack=$(od -An -tx1 -N4 "$WORK/$name.out" | tr -d ' \n')
		echo_ok=0
		if grep -a -q "payload-$id" "$WORK/$name.out"; then
			echo_ok=1
		fi
		if [ "$v" = "$version" ] && [ "$g" = "$group" ] \
			&& [ "$connack" = "20020000" ] && [ $echo_ok = 1 ]
		then
			echo "PASS  $name  ($hp: $v, $g)"
			PASSED=$((PASSED + 1))
			return
		fi
	done
	echo "FAIL  $name  ($hp)"
	echo "        expected: $version, $group, CONNACK 20020000, echo"
	echo "        got:      ${v:-no handshake}, $g, CONNACK ${connack:-none}, echo=$echo_ok"
	sed 's/^/        brssl: /' "$WORK/$name.err" | grep -i -E 'error|alert' | head -3
	FAILED=$((FAILED + 1))
}

ONLY="$*"

# Mosquitto (OpenSSL): the hybrid key exchange; with a shared I/O buffer
# the client offers X25519 only; a TLS 1.2-only client.
mqtt_case mosquitto-hybrid test.mosquitto.org:8886 "TLS 1.3" X25519MLKEM768 "" "" \
	-vmax tls13
mqtt_case mosquitto-mono test.mosquitto.org:8886 "TLS 1.3" Curve25519 "" "" \
	-vmax tls13 -mono
mqtt_case mosquitto-tls12 test.mosquitto.org:8886 "TLS 1.2" - "" "" \
	-vmax tls12
# shiftr.io (public credentials): the hybrid key exchange.
mqtt_case shiftr-hybrid public.cloud.shiftr.io:8883 "TLS 1.3" X25519MLKEM768 \
	public public -vmax tls13
# EMQX (Erlang/OTP): TLS 1.3; it prefers X25519 when the client also
# sends an X25519 key share.
mqtt_case emqx-x25519 broker.emqx.io:8883 "TLS 1.3" Curve25519 "" "" \
	-vmax tls13
# HiveMQ: TLS 1.2 only, the fallback of a client that offers TLS 1.3.
mqtt_case hivemq-tls12 broker.hivemq.com:8883 "TLS 1.2" - "" "" \
	-vmax tls13

echo "$PASSED passed, $FAILED failed"
[ $FAILED -eq 0 ]

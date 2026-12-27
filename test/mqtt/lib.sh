# MQTT 3.1.1 over TLS with 'brssl client': code shared by the MQTT test
# scripts, which source this file. It sets ROOT, BRSSL and WORK (a
# temporary directory: the caller removes it), and defines limit(),
# mqtt_case() and mqtt_fail().
#
# Environment:
#   BRSSL    brssl binary (default: build/brssl)
#
# Settings, which the caller can change:
#   MQTT_TRIES  attempts before a case fails (default: 2)
#   MQTT_WAIT   seconds to wait for the echo (default: 3)
#   ONLY        names of the cases to run (default: all)

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BRSSL=${BRSSL:-$ROOT/build/brssl}
WORK=$(mktemp -d)
MQTT_TRIES=2
MQTT_WAIT=3

# MQTT 3.1.1 client packets: CONNECT (clean session, optional user name
# and password), SUBSCRIBE to the topic (QoS 0), PUBLISH to it (QoS 0)
# the content of the payload file; then a pause for the echo, and
# DISCONNECT.
cat > "$WORK/packets.pl" <<'EOF'
use strict;
my ($cid, $topic, $pfile, $wait, $user, $pass) = @ARGV;
$| = 1;
open(my $pf, '<', $pfile) or die "$pfile: $!";
binmode $pf;
my $payload = do { local $/; <$pf> };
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

# mqtt_session NAME HOST:PORT SIZE USER PASS BRSSL-OPTIONS...
# One MQTT session through brssl, with a random topic and a random
# payload of SIZE bytes. Sets v (version), g (group, "-" if none),
# s (cipher suite), connack (first 4 bytes received, in hex), echo_ok
# (1 if the payload came back) and status (brssl exit status, 142 if
# it was killed by the time limit). Output in $WORK/NAME.out and .err.
mqtt_session() {
	name=$1; hp=$2; size=$3; user=$4; pass=$5; shift 5
	id=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
	perl -e 'my ($id, $n) = @ARGV; my $p = "payload-$id-";
		$p .= sprintf("%08x", int(rand(2**32))) while length $p < $n;
		print substr($p, 0, $n)' "$id" "$size" > "$WORK/$name.payload"
	perl "$WORK/packets.pl" "bearssl-pq-ci-$id" "bearssl-pq/ci/$id" \
		"$WORK/$name.payload" "$MQTT_WAIT" "$user" "$pass" \
		| limit $((MQTT_WAIT + 20)) "$BRSSL" client "$hp" \
		"$@" > "$WORK/$name.out" 2> "$WORK/$name.err"
	status=$?
	v=$(sed -n 's/^ *version: *//p' "$WORK/$name.err")
	g=$(sed -n 's/^ *key exchange group: *//p' "$WORK/$name.err")
	[ -n "$g" ] || g=-
	s=$(sed -n 's/^ *cipher suite: *//p' "$WORK/$name.err")
	connack=$(od -An -tx1 -N4 "$WORK/$name.out" | tr -d ' \n')
	echo_ok=0
	if perl -e 'local $/; open(my $p, "<", shift) or die; binmode $p;
		open(my $o, "<", shift) or die; binmode $o;
		exit(index(<$o>, <$p>) < 0)' \
		"$WORK/$name.payload" "$WORK/$name.out"
	then
		echo_ok=1
	fi
}

# Print the brssl errors and alerts of case NAME.
mqtt_errors() {
	sed 's/^/        brssl: /' "$WORK/$1.err" | grep -i -E 'error|alert' | head -3
	if [ "$status" = 142 ]; then
		echo "        brssl: killed by the time limit"
	fi
}

# Run case NAME only if ONLY is empty or names it.
mqtt_selected() {
	[ -z "$ONLY" ] || echo " $ONLY " | grep -q " $1 "
}

# mqtt_case NAME HOST:PORT VERSION GROUP [KEY=VALUE...] BRSSL-OPTIONS...
# The MQTT session must succeed: CONNACK accepted, the payload comes
# back. brssl must report VERSION ("TLS 1.3" or "TLS 1.2") and the key
# exchange GROUP ("-" for TLS 1.2). Keys:
#   suite=NAME  cipher suite brssl must report (default: not checked)
#   size=N      payload length in bytes (default: 25)
#   user=NAME   MQTT user name; pass=PASSWORD: its password
# Counts in PASSED and FAILED.
mqtt_case() {
	name=$1; hp=$2; version=$3; group=$4; shift 4
	suite=; size=25; user=; pass=
	while [ $# -gt 0 ]; do
		case $1 in
		suite=*) suite=${1#suite=} ;;
		size=*) size=${1#size=} ;;
		user=*) user=${1#user=} ;;
		pass=*) pass=${1#pass=} ;;
		*) break ;;
		esac
		shift
	done
	mqtt_selected "$name" || return
	try=0
	while [ $try -lt $MQTT_TRIES ]; do
		try=$((try + 1))
		mqtt_session "$name" "$hp" "$size" "$user" "$pass" "$@"
		if [ "$v" = "$version" ] && [ "$g" = "$group" ] \
			&& { [ -z "$suite" ] || [ "$s" = "$suite" ]; } \
			&& [ "$connack" = "20020000" ] && [ $echo_ok = 1 ]
		then
			echo "PASS  $name  ($hp: $v, $g, $s)"
			PASSED=$((PASSED + 1))
			return
		fi
	done
	echo "FAIL  $name  ($hp)"
	echo "        expected: $version, $group, ${suite:-any suite}, CONNACK 20020000, echo of $size bytes"
	echo "        got:      ${v:-no handshake}, $g, ${s:-no suite}, CONNACK ${connack:-none}, echo=$echo_ok"
	mqtt_errors "$name"
	FAILED=$((FAILED + 1))
}

# mqtt_fail NAME HOST:PORT ERROR BRSSL-OPTIONS...
# The MQTT session must fail: no CONNACK, and an error message of brssl
# that matches the extended regular expression ERROR. One attempt.
mqtt_fail() {
	name=$1; hp=$2; error=$3; shift 3
	mqtt_selected "$name" || return
	mqtt_session "$name" "$hp" 25 "" "" "$@"
	if [ -z "$connack" ] && grep -E -q "$error" "$WORK/$name.err"; then
		echo "PASS  $name  ($hp: $(grep -E -o "$error" "$WORK/$name.err" | head -1))"
		PASSED=$((PASSED + 1))
		return
	fi
	echo "FAIL  $name  ($hp)"
	echo "        expected: no CONNACK, error $error"
	echo "        got:      ${v:-no handshake}, CONNACK ${connack:-none}"
	mqtt_errors "$name"
	FAILED=$((FAILED + 1))
}

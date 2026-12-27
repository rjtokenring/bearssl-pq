#! /bin/sh
#
# MQTT over TLS against a local Mosquitto broker, in containers: the
# regression counterpart of mqtt.sh, with a known broker and TLS setup.
# 'brssl client' connects, subscribes to a random topic, publishes a
# random payload to it and must receive it back; each case also checks
# the version, key exchange group and cipher suite that brssl reports.
# The failure cases check the error of brssl instead.
#
#   test/mqtt/mosquitto.sh [case...]        (default: all cases)
#
# Environment:
#   BRSSL            brssl binary (default: build/brssl)
#   MOSQUITTO_IMAGE  broker image (default: eclipse-mosquitto:2.1.4-alpine;
#                    eclipse-mosquitto:2.0.23 works too: both ship
#                    OpenSSL 3.5)
#   DOCKER           container command (default: docker)
#
# Listeners: test/mqtt/mosquitto.conf, with the certificates of
# samples/. One container per profile; its OpenSSL configuration
# applies to every listener:
#   default  the image's OpenSSL defaults: OpenSSL 3.5 prefers
#            X25519MLKEM768
#   x25519   X25519 only: the server ignores the hybrid key share
#   p256     P-256 only: HelloRetryRequest
#   mlkem    X25519MLKEM768 only
#   tls12    TLS 1.2 at most
# The broker logs are printed when a case fails.

HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib.sh"
DOCKER=${DOCKER:-docker}
IMAGE=${MOSQUITTO_IMAGE:-eclipse-mosquitto:2.1.4-alpine}
PROFILES="default x25519 p256 mlkem tls12"
LISTENERS="8883 8884 8885 8886 8887"
PREFIX=bearssl-pq-mqtt-$$
MQTT_TRIES=1
MQTT_WAIT=1

cleanup() {
	for p in $PROFILES; do
		$DOCKER rm -f "$PREFIX-$p" > /dev/null 2>&1
	done
	rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ ! -x "$BRSSL" ]; then
	echo "missing brssl ($BRSSL)" >&2
	exit 1
fi
if ! $DOCKER info > /dev/null 2>&1; then
	echo "no container engine ($DOCKER)" >&2
	exit 1
fi

# Broker configuration: copied into each container.
S=$ROOT/samples
C=$WORK/config
mkdir "$C"
cp "$HERE/mosquitto.conf" "$C/"
cat "$S/cert-ee-ec.pem" "$S/cert-ica-ec.pem" > "$C/ec-chain.pem"
cp "$S/key-ee-ec.pem" "$C/ec-key.pem"
cat "$S/cert-ee-rsa.pem" "$S/cert-ica-rsa.pem" > "$C/rsa-chain.pem"
cp "$S/key-ee-rsa.pem" "$C/rsa-key.pem"
cat "$S/cert-root-ec.pem" "$S/cert-root-rsa.pem" > "$C/roots.pem"
cp "$S/cert-root-ec.pem" "$WORK/root-ec.pem"
cp "$S/cert-root-rsa.pem" "$WORK/root-rsa.pem"

# OpenSSL setting of a profile (system_default section), if any.
profile_setting() {
	case $1 in
	x25519) echo 'Groups = X25519' ;;
	p256) echo 'Groups = P-256' ;;
	mlkem) echo 'Groups = X25519MLKEM768' ;;
	tls12) echo 'MaxProtocol = TLSv1.2' ;;
	esac
}
for p in $PROFILES; do
	setting=$(profile_setting $p)
	[ -n "$setting" ] || continue
	cat > "$C/openssl-$p.cnf" <<EOF
openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
$setting
EOF
done

# Start one container per profile, each listener published on a free
# port of 127.0.0.1.
ports=
for l in $LISTENERS; do
	ports="$ports -p 127.0.0.1::$l"
done
for p in $PROFILES; do
	env=
	if [ -f "$C/openssl-$p.cnf" ]; then
		env="-e OPENSSL_CONF=/mosquitto/config/openssl-$p.cnf"
	fi
	# shellcheck disable=SC2086
	$DOCKER create --name "$PREFIX-$p" $env $ports "$IMAGE" > /dev/null \
		&& $DOCKER cp "$C/." "$PREFIX-$p:/mosquitto/config/" \
		&& $DOCKER start "$PREFIX-$p" > /dev/null \
		|| exit 1
done
for p in $PROFILES; do
	i=0
	until $DOCKER logs "$PREFIX-$p" 2>&1 | grep -q 'mosquitto version .* running'
	do
		i=$((i + 1))
		if [ $i -gt 100 ] || [ "$($DOCKER inspect -f '{{.State.Running}}' \
			"$PREFIX-$p")" != true ]
		then
			echo "broker $p did not start:" >&2
			$DOCKER logs "$PREFIX-$p" 2>&1 | tail -20 >&2
			exit 1
		fi
		perl -e 'select(undef, undef, undef, 0.1)'
	done
	for l in $LISTENERS; do
		$DOCKER port "$PREFIX-$p" "$l/tcp" | sed -n '1s/.*://p' \
			> "$WORK/port-$p-$l"
	done
done
version=$($DOCKER logs "$PREFIX-default" 2>&1 \
	| sed -n 's/.*mosquitto version \([^ ]*\) running.*/\1/p')
libssl=$($DOCKER exec "$PREFIX-default" sh -c \
	'apk info -v 2>/dev/null | grep "^libssl"')
echo "broker: $IMAGE, Mosquitto $version, ${libssl:-libssl version unknown}"

# hp PROFILE LISTENER: address of a listener of a profile.
hp() {
	echo "127.0.0.1:$(cat "$WORK/port-$1-$2")"
}

ONLY="$*"

# Client options: trust anchors (the server name is localhost), client
# certificate chains, TLS 1.3 offered.
EC="-sni localhost -CA $WORK/root-ec.pem"
RSA="-sni localhost -CA $WORK/root-rsa.pem"
EC_CLI="-cert $C/ec-chain.pem -key $C/ec-key.pem"
RSA_CLI="-cert $C/rsa-chain.pem -key $C/rsa-key.pem"
T13="-vmax tls13"

# shellcheck disable=SC2086
{
# OpenSSL defaults: the server selects X25519MLKEM768, the first key
# share of the client; CertificateVerify with ECDSA or RSA-PSS.
mqtt_case hybrid-ec "$(hp default 8883)" "TLS 1.3" X25519MLKEM768 $EC $T13
mqtt_case hybrid-rsa "$(hp default 8884)" "TLS 1.3" X25519MLKEM768 $RSA $T13
# Shared I/O buffer: no room for ML-KEM, the client offers X25519 only.
mqtt_case mono "$(hp default 8883)" "TLS 1.3" Curve25519 $EC $T13 -mono
# A client that offers TLS 1.2 only.
mqtt_case client-tls12 "$(hp default 8883)" "TLS 1.2" - $EC -vmax tls12
# Cipher suites, chosen by the listener or by the client.
mqtt_case chacha "$(hp default 8886)" "TLS 1.3" X25519MLKEM768 \
	suite=CHACHA20_POLY1305_SHA256 $EC $T13
mqtt_case aes128 "$(hp default 8887)" "TLS 1.3" X25519MLKEM768 \
	suite=AES_128_GCM_SHA256 $RSA $T13
mqtt_case client-chacha "$(hp default 8883)" "TLS 1.3" X25519MLKEM768 \
	suite=CHACHA20_POLY1305_SHA256 $EC $T13 -cs CHACHA20_POLY1305_SHA256
# A 64 KiB message, published and received back: full-size records
# both ways.
mqtt_case big "$(hp default 8883)" "TLS 1.3" X25519MLKEM768 size=65536 \
	$EC $T13
mqtt_case big-mono "$(hp default 8883)" "TLS 1.3" Curve25519 size=65536 \
	$EC $T13 -mono
mqtt_case big-tls12 "$(hp default 8883)" "TLS 1.2" - size=65536 \
	$EC -vmax tls12
# Client certificate (mTLS), EC or RSA key.
mqtt_case mtls-ec "$(hp default 8885)" "TLS 1.3" X25519MLKEM768 \
	$EC $T13 $EC_CLI
mqtt_case mtls-rsa "$(hp default 8885)" "TLS 1.3" X25519MLKEM768 \
	$EC $T13 $RSA_CLI
mqtt_case mtls-tls12 "$(hp default 8885)" "TLS 1.2" - $EC -vmax tls12 $EC_CLI
# Failures: no client certificate (alert certificate_required); server
# chain not trusted; wrong server name; a TLS 1.2 client on a TLS 1.3
# only listener (alert protocol_version).
mqtt_fail mtls-none "$(hp default 8885)" 'received alert 116' $EC $T13
mqtt_fail untrusted "$(hp default 8883)" BR_ERR_X509_NOT_TRUSTED $RSA $T13
mqtt_fail bad-name "$(hp default 8883)" BR_ERR_X509_BAD_SERVER_NAME \
	-sni mqtt.example.com -CA "$WORK/root-ec.pem" $T13
mqtt_fail tls12-on-tls13 "$(hp default 8886)" 'received alert 70' \
	$EC -vmax tls12

# The server accepts X25519 only: it selects the plain X25519 share.
mqtt_case x25519 "$(hp x25519 8883)" "TLS 1.3" Curve25519 $EC $T13

# The server accepts P-256 only: HelloRetryRequest, then P-256; with a
# client certificate too.
mqtt_case hrr-p256 "$(hp p256 8883)" "TLS 1.3" "secp256r1 (P-256)" \
	$EC $T13
mqtt_case hrr-p256-rsa "$(hp p256 8884)" "TLS 1.3" "secp256r1 (P-256)" \
	$RSA $T13
mqtt_case hrr-p256-mtls "$(hp p256 8885)" "TLS 1.3" "secp256r1 (P-256)" \
	$EC $T13 $EC_CLI

# The server accepts X25519MLKEM768 only; a client without room for
# ML-KEM has no group in common with it (alert handshake_failure).
mqtt_case mlkem-only "$(hp mlkem 8883)" "TLS 1.3" X25519MLKEM768 $EC $T13
mqtt_case mlkem-only-mtls "$(hp mlkem 8885)" "TLS 1.3" X25519MLKEM768 \
	$EC $T13 $RSA_CLI
mqtt_fail mlkem-only-mono "$(hp mlkem 8883)" 'received alert 40' \
	$EC $T13 -mono

# The server supports TLS 1.2 at most: the client falls back to it.
mqtt_case fallback-ec "$(hp tls12 8883)" "TLS 1.2" - $EC $T13
mqtt_case fallback-rsa "$(hp tls12 8884)" "TLS 1.2" - $RSA $T13
mqtt_case fallback-mtls "$(hp tls12 8885)" "TLS 1.2" - $EC $T13 $EC_CLI
}

echo "$PASSED passed, $FAILED failed"
if [ $FAILED -gt 0 ]; then
	for p in $PROFILES; do
		echo "--- broker log, profile $p"
		$DOCKER logs "$PREFIX-$p" 2>&1 | tail -15
	done
fi
[ $FAILED -eq 0 ]

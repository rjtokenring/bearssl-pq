#! /bin/sh
#
# MQTT over TLS against public brokers: 'brssl client' (TLS 1.3 and
# X25519MLKEM768 offered) connects, subscribes to a random topic,
# publishes a random payload to it and must receive it back. Each case
# also checks the negotiated version and key exchange group, as brssl
# reports them. Needs network access; meant as a CI step.
# test/mqtt/mosquitto.sh runs the same checks on a local broker.
#
#   test/mqtt/mqtt.sh [case...]        (default: all cases)
#
# Environment:
#   BRSSL    brssl binary (default: build/brssl)
#   CA_FILE  trust anchors, PEM (default: the system CA bundle)
#
# The brokers are public test services: their TLS configuration can
# change. A failing case prints what was negotiated.

. "$(dirname "$0")/lib.sh"
trap 'rm -rf "$WORK"' EXIT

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

ONLY="$*"

# Mosquitto (OpenSSL): the hybrid key exchange; with a shared I/O buffer
# the client offers X25519 only; a TLS 1.2-only client. This broker often
# takes 6 to 15 seconds to answer, whatever the TLS client.
MQTT_WAIT=15
mqtt_case mosquitto-hybrid test.mosquitto.org:8886 "TLS 1.3" X25519MLKEM768 \
	-CA "$CA_FILE" -vmax tls13
mqtt_case mosquitto-mono test.mosquitto.org:8886 "TLS 1.3" Curve25519 \
	-CA "$CA_FILE" -vmax tls13 -mono
mqtt_case mosquitto-tls12 test.mosquitto.org:8886 "TLS 1.2" - \
	-CA "$CA_FILE" -vmax tls12
MQTT_WAIT=3
# shiftr.io (public credentials): X25519; it has refused X25519MLKEM768
# since 2026-12-29.
mqtt_case shiftr-x25519 public.cloud.shiftr.io:8883 "TLS 1.3" Curve25519 \
	user=public pass=public -CA "$CA_FILE" -vmax tls13
# EMQX (Erlang/OTP): TLS 1.3; it prefers X25519 when the client also
# sends an X25519 key share.
mqtt_case emqx-x25519 broker.emqx.io:8883 "TLS 1.3" Curve25519 \
	-CA "$CA_FILE" -vmax tls13
# HiveMQ: TLS 1.2 only, the fallback of a client that offers TLS 1.3.
mqtt_case hivemq-tls12 broker.hivemq.com:8883 "TLS 1.2" - \
	-CA "$CA_FILE" -vmax tls13

echo "$PASSED passed, $FAILED failed"
[ $FAILED -eq 0 ]

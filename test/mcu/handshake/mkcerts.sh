#! /bin/sh
#
# Generate the P-384 test chain of the handshake replay: root and
# intermediate CA with P-384 keys, server certificate (CN and SAN
# "localhost") with a P-256 key, every signature ECDSA with SHA-384.
# This is the shape of the ECDSA chains of public CAs (for instance a
# Let's Encrypt P-256 certificate under ISRG Root X2). The files are
# committed; run this only to replace them, then record.sh.
#
#   test/mcu/handshake/mkcerts.sh
#
# Environment: OPENSSL (default: openssl, 3.4 or later for -not_before).

set -e
D=$(cd "$(dirname "$0")" && pwd)/certs
OPENSSL=${OPENSSL:-openssl}
VALID="-not_before 20100101000000Z -not_after 20371231235959Z"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$D"

printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$WORK/ca.ext"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\nauthorityKeyIdentifier=keyid\n' > "$WORK/ee.ext"

# shellcheck disable=SC2086
"$OPENSSL" req -x509 -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
	-noenc -keyout "$D/key-root-p384.pem" -out "$D/cert-root-p384.pem" \
	-subj "/C=CA/CN=Root P-384" -sha384 $VALID \
	-addext basicConstraints=critical,CA:TRUE \
	-addext keyUsage=critical,keyCertSign,cRLSign
"$OPENSSL" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 \
	-noenc -keyout "$D/key-ica-p384.pem" -out "$WORK/ica.csr" \
	-subj "/C=CA/CN=Intermediate CA P-384"
# shellcheck disable=SC2086
"$OPENSSL" x509 -req -in "$WORK/ica.csr" -CA "$D/cert-root-p384.pem" \
	-CAkey "$D/key-root-p384.pem" -set_serial 2 -sha384 $VALID \
	-extfile "$WORK/ca.ext" -out "$D/cert-ica-p384.pem"
"$OPENSSL" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
	-noenc -keyout "$D/key-ee-p256.pem" -out "$WORK/ee.csr" \
	-subj "/C=CA/CN=localhost"
# shellcheck disable=SC2086
"$OPENSSL" x509 -req -in "$WORK/ee.csr" -CA "$D/cert-ica-p384.pem" \
	-CAkey "$D/key-ica-p384.pem" -set_serial 3 -sha384 $VALID \
	-extfile "$WORK/ee.ext" -out "$D/cert-ee-p256-p384.pem"
"$OPENSSL" verify -CAfile "$D/cert-root-p384.pem" \
	-untrusted "$D/cert-ica-p384.pem" "$D/cert-ee-p256-p384.pem"

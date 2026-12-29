#! /bin/sh
#
# BoGo, the TLS test suite of BoringSSL, against this library: a TLS peer
# that breaks the protocol in thousands of ways, one per test.
#
#   test/bogo/bogo.sh                 run all tests
#   test/bogo/bogo.sh PATTERN...      run the tests with matching names
#                                     (e.g. 'KeyUpdate-*')
#   ARGS="-debug" test/bogo/bogo.sh NAME
#                                     more arguments for the runner
#
# Needs Go (version in BoringSSL's go.mod, or later) and, the first time,
# the network: BoringSSL is cloned in build/bogo/, at the commit below,
# and patched (runner.patch: alerts that BearSSL does not send, version
# of the first records, tickets sent to every client, position of the
# client's change_cipher_spec).
# BORINGSSL=/path/to/boringssl uses another clone, as it is.
#
# shim.c is the program under test. The tests for what it does not
# support are skipped; those that cannot pass are in config.json, with
# the reason. Exit status is 0 if all the other tests pass.
#
# BOGO_SIDE=client (default) tests the client, BOGO_SIDE=server the server
# (TLS 1.2 only: config.json does not list its known differences yet).
#
# Makefile variables for the library: CONF, BUILD (default: build).

COMMIT=f24cd3cd5e22fcfda0080cfe2da127db5b26e8d3
URL=https://boringssl.googlesource.com/boringssl

BOGO_SIDE=${BOGO_SIDE:-client}
export BOGO_SIDE

set -e
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/test/bogo"
BUILD=${BUILD:-build}
WORK="$ROOT/build/bogo"
mkdir -p "$WORK"

if [ -z "$BORINGSSL" ]; then
	BORINGSSL="$WORK/boringssl"
	# The stamp has the commit and the patch: cloned again on changes.
	stamp="$COMMIT $(cksum < "$HERE/runner.patch")"
	if [ "$(cat "$WORK/stamp" 2>/dev/null)" != "$stamp" ]; then
		rm -rf "$BORINGSSL" "$WORK/stamp"
		git init -q "$BORINGSSL"
		git -C "$BORINGSSL" fetch -q --depth 1 "$URL" "$COMMIT"
		git -C "$BORINGSSL" checkout -q FETCH_HEAD
		git -C "$BORINGSSL" apply "$HERE/runner.patch"
		echo "$stamp" > "$WORK/stamp"
	fi
fi

cd "$ROOT"
make ${CONF:+CONF="$CONF"} BUILD="$BUILD" lib > /dev/null
# shellcheck disable=SC2086
${CC:-cc} -W -Wall -g -O1 $CFLAGS -Iinc -o "$WORK/shim" "$HERE/shim.c" \
	tools/certs.c tools/errors.c tools/files.c tools/keys.c \
	tools/names.c tools/vector.c tools/xmem.c "$BUILD/libbearssl.a"

cd "$BORINGSSL/ssl/test/runner"
go test -c -o "$WORK/runner" .

tests=
for t in "$@"; do
	tests="$tests${tests:+;}$t"
done
log="$WORK/log.txt"
status=0
# shellcheck disable=SC2086
"$WORK/runner" -shim-path "$WORK/shim" -shim-config "$HERE/config.json" \
	-allow-unimplemented -pipe -json-output "$WORK/results.json" \
	${tests:+-test "$tests"} $ARGS > "$log" 2>&1 || status=$?

# The failures, then the totals.
awk '/^(PASSED|UNIMPLEMENTED|DISABLED|SKIPPED) \(/ { p = 0 }
	/^FAILED \(/ { p = 1 } p' "$log"
if [ -n "$ARGS" ]; then
	cat "$log"
fi
grep -c '^PASSED (' "$log" | sed 's/$/ tests passed/' || true
grep -c '^FAILED (' "$log" | sed 's/$/ tests failed/' || true
grep -c '^UNIMPLEMENTED (' "$log" | sed 's/$/ tests skipped/' || true
exit $status

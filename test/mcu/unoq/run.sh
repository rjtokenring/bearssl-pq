#! /bin/sh
#
# Run a bearssl-pq sketch on the MCU of an Arduino UNO Q (STM32U585,
# Zephyr), connected over USB:
#
#   test/mcu/unoq/run.sh [sketch]                (default: bearssl_pq_unoq)
#   ADB=/path/to/adb test/mcu/unoq/run.sh       (default: adb in PATH)
#   NSAMP=5 test/mcu/unoq/run.sh sketch  (default: the sketch's rounds)
#
# Sketches: bearssl_pq_unoq (SHA-3 and ML-KEM-768 tests),
# bearssl_pq_bench (cycles and stack of the TLS client primitives),
# bearssl_pq_handshake (whole TLS client handshakes, replayed).
# A sketch may list BearSSL sources in sources.txt (paths under src/):
# a wrapper file that includes each of them is added to the sketch.
#
# The sketch is compiled on the board itself, with the arduino-cli and the
# arduino:zephyr core installed there, flashed with remoteocd (this
# replaces the MCU sketch, and the Zephyr loader if it differs from the
# one of that core) and its report is read from the router monitor proxy.
# The bridge baud rate is taken from the running arduino-router.
# BR_USE_UNIX_TIME is off: the Zephyr loader does not export
# gettimeofday(), and a sketch gives the X.509 time explicitly.
# Exit status: 0 if the report says ALL PASS.

set -e

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
ADB=${ADB:-adb}
SKETCH=${1:-bearssl_pq_unoq}
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

# Sketch folder: sketch files, test vectors, BearSSL sources and headers.
S="$STAGE/$SKETCH"
cp -r "$ROOT/test/mcu/unoq/$SKETCH" "$S"
cp "$ROOT/test/mlkem_vectors.h" "$S/"
cp "$ROOT"/test/mcu/port/port*.h "$ROOT"/test/mcu/port/port_zephyr.c "$S/"
mkdir "$S/bearssl"
cp -r "$ROOT/src" "$ROOT/inc" "$S/bearssl/"
if [ -f "$S/sources.txt" ] ; then
	while read -r f ; do
		printf '#include "%s"\n' "$f" > "$S/br_$(basename "$f")"
	done < "$S/sources.txt"
	rm "$S/sources.txt"
fi

{
echo "SKETCH=$SKETCH"
echo "NSAMP=$NSAMP"
cat <<'EOF'
set -e
D=/tmp/$SKETCH
B=/tmp/${SKETCH}_build
P=$(ls -d ~/.arduino15/packages/arduino/hardware/zephyr/*/ | tail -1)
R=$(ls -d ~/.arduino15/packages/arduino/tools/remoteocd/*/ | tail -1)
BAUD=$(ps -eo args | grep -o -- '--serial-baudrate [0-9]*' | head -1 | awk '{print $2}')
BAUD=${BAUD:-115200}
echo "core: $P"
echo "bridge baud: $BAUD"
F="-I$D/bearssl/src -I$D/bearssl/inc -DBR_USE_UNIX_TIME=0${NSAMP:+ -DNSAMP=$NSAMP}"
arduino-cli compile --fqbn arduino:zephyr:unoq --build-path "$B" \
	--build-property "compiler.c.extra_flags=$F" \
	--build-property "compiler.cpp.extra_flags=$F -DBRIDGE_BAUD=$BAUD" \
	"$D" 2>&1 | grep -E 'Sketch uses|Global variables|error|undefined reference' || true
test -f "$B/$SKETCH.ino.elf-zsk.bin"
"$R/remoteocd" upload -f "$P/variants/arduino_uno_q_stm32u585xx/flash_sketch.cfg" \
	"$P/firmwares/arduino_uno_q_stm32u585xx/loader.hex" \
	"$B/$SKETCH.ino.elf-zsk.bin" 2>&1 | grep -iE 'error|shutdown'
# The sketch runs for up to a few minutes, then repeats its report
# every 10 s.
timeout -k 2 300 bash -c 'cat < /dev/tcp/127.0.0.1/7500' 2>/dev/null \
	| tr -d '\r' | sed -n '/^=== bearssl-pq/,/^=== end ===/p;/^=== end ===/q' > "$D.report" || true
cat "$D.report"
rm -rf "$D" "$B" "$D.report"
EOF
} > "$STAGE/remote.sh"

# adb.exe (Windows, from WSL) needs Windows paths.
case "$ADB" in
	*.exe) S_ADB=$(wslpath -w "$S"); R_ADB=$(wslpath -w "$STAGE/remote.sh") ;;
	*) S_ADB="$S"; R_ADB="$STAGE/remote.sh" ;;
esac
"$ADB" shell rm -rf "/tmp/$SKETCH" "/tmp/${SKETCH}_build"
"$ADB" push "$S_ADB" /tmp/ > /dev/null
"$ADB" push "$R_ADB" "/tmp/${SKETCH}_remote.sh" > /dev/null
"$ADB" shell bash "/tmp/${SKETCH}_remote.sh" | tr -d '\r' > "$STAGE/out" || true
"$ADB" shell rm -f "/tmp/${SKETCH}_remote.sh"
cat "$STAGE/out"
grep -q 'result: ALL PASS' "$STAGE/out"

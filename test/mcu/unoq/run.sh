#! /bin/sh
#
# Run the bearssl-pq on-target tests on the MCU of an Arduino UNO Q
# (STM32U585, Zephyr), connected over USB:
#
#   test/mcu/unoq/run.sh
#   ADB=/path/to/adb test/mcu/unoq/run.sh       (default: adb in PATH)
#
# The sketch is compiled on the board itself, with the arduino-cli and the
# arduino:zephyr core installed there, flashed with remoteocd (this
# replaces the MCU sketch, and the Zephyr loader if it differs from the
# one of that core) and its report is read from the router monitor proxy.
# The bridge baud rate is taken from the running arduino-router.
# Exit status: 0 if the report says ALL PASS.

set -e

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
ADB=${ADB:-adb}
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

# Sketch folder: sketch files, test vectors, BearSSL sources and headers.
S="$STAGE/bearssl_pq_unoq"
cp -r "$ROOT/test/mcu/unoq/bearssl_pq_unoq" "$S"
cp "$ROOT/test/mlkem_vectors.h" "$S/"
mkdir "$S/bearssl"
cp -r "$ROOT/src" "$ROOT/inc" "$S/bearssl/"

cat > "$STAGE/remote.sh" <<'EOF'
set -e
D=/tmp/bearssl_pq_unoq
P=$(ls -d ~/.arduino15/packages/arduino/hardware/zephyr/*/ | tail -1)
R=$(ls -d ~/.arduino15/packages/arduino/tools/remoteocd/*/ | tail -1)
BAUD=$(ps -eo args | grep -o -- '--serial-baudrate [0-9]*' | head -1 | awk '{print $2}')
BAUD=${BAUD:-115200}
echo "core: $P"
echo "bridge baud: $BAUD"
arduino-cli compile --fqbn arduino:zephyr:unoq --build-path /tmp/bearssl_pq_unoq_build \
	--build-property "compiler.c.extra_flags=-I$D/bearssl/src -I$D/bearssl/inc" \
	--build-property "compiler.cpp.extra_flags=-I$D/bearssl/src -I$D/bearssl/inc -DBRIDGE_BAUD=$BAUD" \
	$D 2>&1 | grep -E 'Sketch uses|Global variables|error' || true
test -f /tmp/bearssl_pq_unoq_build/bearssl_pq_unoq.ino.elf-zsk.bin
"$R/remoteocd" upload -f "$P/variants/arduino_uno_q_stm32u585xx/flash_sketch.cfg" \
	"$P/firmwares/arduino_uno_q_stm32u585xx/loader.hex" \
	/tmp/bearssl_pq_unoq_build/bearssl_pq_unoq.ino.elf-zsk.bin 2>&1 | grep -iE 'error|shutdown'
# The tests take about 10 s; the report is repeated every 10 s.
timeout -k 2 60 bash -c 'cat < /dev/tcp/127.0.0.1/7500' 2>/dev/null \
	| tr -d '\r' | sed -n '/^=== bearssl-pq/,/^decaps cycles/p;/^decaps cycles/q' > /tmp/bearssl_pq_unoq.report || true
cat /tmp/bearssl_pq_unoq.report
rm -rf "$D" /tmp/bearssl_pq_unoq_build /tmp/bearssl_pq_unoq.report
EOF

# adb.exe (Windows, from WSL) needs Windows paths.
case "$ADB" in
	*.exe) S_ADB=$(wslpath -w "$S"); R_ADB=$(wslpath -w "$STAGE/remote.sh") ;;
	*) S_ADB="$S"; R_ADB="$STAGE/remote.sh" ;;
esac
"$ADB" shell rm -rf /tmp/bearssl_pq_unoq /tmp/bearssl_pq_unoq_build
"$ADB" push "$S_ADB" /tmp/ > /dev/null
"$ADB" push "$R_ADB" /tmp/bearssl_pq_unoq_remote.sh > /dev/null
"$ADB" shell bash /tmp/bearssl_pq_unoq_remote.sh | tr -d '\r' > "$STAGE/out" || true
cat "$STAGE/out"
grep -q 'result: ALL PASS' "$STAGE/out"

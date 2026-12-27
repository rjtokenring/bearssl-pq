#! /bin/sh
#
# Run a bearssl-pq sketch on an Arduino Nano RP2040 Connect (RP2040,
# Cortex-M0+, Mbed OS), connected over USB to Windows, from WSL:
#
#   test/mcu/rp2040/run.sh [sketch]        (default: bearssl_pq_bench)
#
# Sketches: those of test/mcu/unoq/run.sh.
# Environment:
#   PORT=COM4       serial port (default: the first Nano RP2040 Connect)
#   CONFIG=m15      16-bit multiplications and Cortex-M assembly
#                   (BR_LOMUL, BR_ARMEL_CORTEXM_GCC); default: m31, what
#                   BearSSL selects when nothing is defined
#   NSAMP=5         rounds of each measure (default: the sketch's own)
#   WAIT=900        seconds to wait for the report
#   BUILD_ONLY=1    compile, do not touch the board
#
# Needs arduino-cli with the arduino:mbed_nano core in WSL. The sketch
# replaces the one on the board: a 1200 baud touch restarts it as the
# RPI-RP2 drive, where the .uf2 is copied. All BearSSL sources are added
# to the sketch, the linker drops the unused ones.
# Exit status: 0 if the report says ALL PASS.

set -e

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
SKETCH=${1:-bearssl_pq_bench}
CONFIG=${CONFIG:-m31}
WAIT=${WAIT:-900}
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

F="-DBR_USE_UNIX_TIME=0"
case "$CONFIG" in
	m31) ;;
	m15) F="$F -DBR_LOMUL=1 -DBR_ARMEL_CORTEXM_GCC=1" ;;
	*) echo "CONFIG must be m31 or m15" >&2 ; exit 2 ;;
esac
if [ -n "$NSAMP" ] ; then
	F="$F -DNSAMP=$NSAMP"
fi

# Sketch folder: sketch files, port layer, a wrapper for each source.
S="$STAGE/$SKETCH"
cp -r "$ROOT/test/mcu/unoq/$SKETCH" "$S"
rm -f "$S/sources.txt"
cp "$ROOT/test/mlkem_vectors.h" "$S/"
cp "$ROOT"/test/mcu/port/port*.h "$ROOT"/test/mcu/port/port_mbed.cpp "$S/"
(cd "$ROOT/src" && find . -name '*.c' ! -path './kem/mlkem-native/*') \
	| while read -r f ; do
		printf '#include "%s"\n' "${f#./}" > "$S/br_$(basename "$f")"
	done

I="-I$ROOT/src -I$ROOT/inc"
arduino-cli compile --fqbn arduino:mbed_nano:nanorp2040connect \
	--build-path "$STAGE/build" \
	--build-property "compiler.c.extra_flags=$I $F" \
	--build-property "compiler.cpp.extra_flags=$I $F" \
	"$S" > "$STAGE/log" 2>&1 || {
		grep -E 'error|undefined reference' "$STAGE/log" || cat "$STAGE/log"
		exit 1
	}
echo "config: $CONFIG $F"
grep -E 'Sketch uses|Global variables' "$STAGE/log"
if [ -n "$BUILD_ONLY" ] ; then
	exit 0
fi

cat > "$STAGE/run.ps1" <<'EOS'
param([string]$Port, [string]$Uf2, [int]$Wait)
$ErrorActionPreference = 'Stop'
function Find-Nano {
	Get-CimInstance Win32_PnPEntity |
		Where-Object { $_.DeviceID -match 'VID_2341&PID_[08]05E' -and
			$_.Name -match '\((COM\d+)\)' } |
		ForEach-Object { [regex]::Match($_.Name, 'COM\d+').Value } |
		Select-Object -First 1
}
function Find-Drive {
	Get-CimInstance Win32_LogicalDisk -Filter "VolumeName='RPI-RP2'" |
		Select-Object -First 1 -ExpandProperty DeviceID
}
$drive = Find-Drive
if (-not $drive) {
	if (-not $Port) { $Port = Find-Nano }
	if (-not $Port) { throw 'no Nano RP2040 Connect found' }
	$s = New-Object System.IO.Ports.SerialPort $Port, 1200
	$s.Open()
	# The board restarts at once: the port may be gone already.
	try { $s.DtrEnable = $false; $s.Close() } catch { }
	for ($i = 0; $i -lt 60 -and -not $drive; $i++) {
		Start-Sleep -Milliseconds 500
		$drive = Find-Drive
	}
	if (-not $drive) { throw "no RPI-RP2 drive after the touch of $Port" }
}
Copy-Item $Uf2 "$drive\"
$end = (Get-Date).AddSeconds($Wait)
$on = $false; $s = $null
while ((Get-Date) -lt $end) {
	try {
		if (-not $s) {
			$p = Find-Nano
			if (-not $p) { Start-Sleep 1; continue }
			$s = New-Object System.IO.Ports.SerialPort $p, 115200
			$s.DtrEnable = $true; $s.ReadTimeout = 15000
			$s.Open()
		}
		$l = $s.ReadLine().TrimEnd()
	} catch [TimeoutException] { continue
	} catch { $s = $null; Start-Sleep 1; continue }
	if ($l -match '=== bearssl-pq') { $on = $true }
	if ($on) { Write-Output $l }
	if ($on -and $l -match '=== end ===') { break }
}
if ($s) { $s.Close() }
EOS

timeout -k 5 $((WAIT + 90)) powershell.exe -NoProfile -ExecutionPolicy Bypass \
	-File "$(wslpath -w "$STAGE/run.ps1")" -Port "$PORT" \
	-Uf2 "$(wslpath -w "$STAGE/build/$SKETCH.ino.uf2")" -Wait "$WAIT" \
	< /dev/null 2>&1 | tr -d '\r' > "$STAGE/out" || true
cat "$STAGE/out"
grep -q 'result: ALL PASS' "$STAGE/out"

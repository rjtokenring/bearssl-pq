#! /bin/sh
#
# Flash and static RAM of the minimal TLS client (client_min.c), built
# from a BearSSL tree with a cross compiler, for each profile the tree
# supports: tls12; tls13 (TLS 1.3 + 1.2); tls13-mlkem (plus the
# X25519MLKEM768 hybrid key exchange); full (br_ssl_client_init_full(),
# the full profile of the tree, without the hybrid).
#
#   test/footprint/footprint.sh [tree]           (default: this tree)
#
# Environment:
#   CROSS     tool prefix (default: arm-none-eabi-)
#   CPUFLAGS  target flags (default: Cortex-M33, hard float)
#   JOBS      parallel compilations (default: 4)
#   KEEP      if set, a directory where the link maps are copied
#
# Output, in bytes: code (.text), constants (.rodata), data (.data),
# bss, and the sizes of the client context, the X.509 context and the
# I/O buffer (bidirectional, part of bss). The C library functions
# BearSSL calls are tiny stubs in client_stubs.c, the same for every
# profile.

set -e

HERE=$(cd "$(dirname "$0")" && pwd)
TREE=$(cd "${1:-$HERE/../..}" && pwd)
CROSS=${CROSS:-arm-none-eabi-}
CPUFLAGS=${CPUFLAGS:--mcpu=cortex-m33 -mthumb -mfloat-abi=hard -mfpu=fpv5-sp-d16}
JOBS=${JOBS:-4}
CFLAGS="$CPUFLAGS -Os -std=c99 -ffunction-sections -fdata-sections"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

# Library: every source file of the tree, one object each. The files
# of src/kem/mlkem-native/ are compiled through src/kem/mlkem768.c.
mkdir "$W/obj"
(cd "$TREE/src" && find . -name '*.c' ! -path './kem/mlkem-native/*') \
	| sed 's|^\./||' \
	| xargs -P "$JOBS" -I '{}' sh -c '
		o=$(echo "{}" | tr / _ | sed "s/\.c$/.o/")
		'"${CROSS}"'gcc '"$CFLAGS"' -I"'"$TREE"'/inc" -I"'"$TREE"'/src" \
			-c "'"$TREE"'/src/{}" -o "'"$W"'/obj/$o"'
"${CROSS}ar" rcs "$W/libbearssl.a" "$W"/obj/*.o
"${CROSS}gcc" $CFLAGS -fno-builtin -fno-tree-loop-distribute-patterns \
	-I"$TREE/inc" -c "$HERE/client_stubs.c" -o "$W/stubs.o"

profiles=tls12
if grep -q 'define BR_TLS13' "$TREE/inc/bearssl_ssl.h" ; then
	profiles="$profiles tls13"
	if [ -f "$TREE/inc/bearssl_kem.h" ] ; then
		profiles="$profiles tls13-mlkem"
	fi
fi
profiles="$profiles full"

printf '%-12s %8s %8s %6s %7s %8s %8s %8s\n' \
	profile text rodata data bss client x509 iobuf
for p in $profiles ; do
	case $p in
		tls12) d="" ;;
		tls13) d="-DFP_TLS13" ;;
		tls13-mlkem) d="-DFP_TLS13 -DFP_MLKEM" ;;
		full) d="-DFP_FULL" ;;
	esac
	"${CROSS}gcc" $CFLAGS $d -I"$TREE/inc" \
		-c "$HERE/client_min.c" -o "$W/client_$p.o"
	"${CROSS}gcc" $CPUFLAGS -nostdlib -nostartfiles -T "$HERE/footprint.ld" \
		-Wl,--gc-sections -Wl,-e,fp_entry -Wl,-Map,"$W/$p.map" \
		"$W/client_$p.o" "$W/stubs.o" "$W/libbearssl.a" -lgcc \
		-o "$W/$p.elf"
	sec() {
		"${CROSS}size" -A "$W/$p.elf" | awk -v s="$1" '$1 == s { print $2 }'
	}
	sym() {
		echo $(( 0x$("${CROSS}nm" -S "$W/$p.elf" \
			| awk -v s="$1" '$4 == s { print $2 }') ))
	}
	printf '%-12s %8s %8s %6s %7s %8d %8d %8d\n' "$p" \
		"$(sec .text)" "$(sec .rodata)" "$(sec .data)" "$(sec .bss)" \
		"$(sym fp_cc)" "$(sym fp_xc)" "$(sym fp_iobuf)"
	if [ -n "$KEEP" ] ; then
		cp "$W/$p.map" "$KEEP/"
	fi
done

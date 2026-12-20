#! /bin/sh
#
# Build the libFuzzer harnesses (fuzz/fuzz_*.c) and their seed corpora
# into build/fuzz/.
#
# CC must be a clang with libFuzzer support. Apple clang has none: on
# macOS use LLVM from Homebrew, e.g.
#   CC=/opt/homebrew/opt/llvm/bin/clang fuzz/build.sh
#
# The library is compiled with -fsanitize=fuzzer-no-link,address,undefined
# into its own build directory (the normal build is untouched).
# -fsanitize=function is disabled: BearSSL's OOP-style vtables call
# functions through pointer types whose first parameter differs from the
# definition (e.g. br_sha256_context * vs const br_hash_class **), which
# that check reports on every call. The unaligned accesses that BearSSL
# makes on x86 (BR_LE_UNALIGNED, BR_BE_UNALIGNED) are turned off, as in
# conf/UnixSan.mk: UBSan reports them.

set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
CC=${CC:-clang}
B=build/fuzz
OUT="$ROOT/$B"
SAN="-fsanitize=address,undefined -fno-sanitize=function"
SAN="$SAN -fno-sanitize-recover=undefined"
CFLAGS="-g -O1 -fno-omit-frame-pointer $SAN"
CFLAGS="$CFLAGS -DBR_LE_UNALIGNED=0 -DBR_BE_UNALIGNED=0"

cd "$ROOT"
make -j4 BUILD=$B CC="$CC" \
	CFLAGS="-W -Wall $CFLAGS -fsanitize=fuzzer-no-link" \
	$B/libbearssl.a >/dev/null

# Support files: every fuzz/*.c that is neither a harness nor a seed
# generator.
COMMON=""
for f in fuzz/*.c; do
	case "$f" in
	fuzz/fuzz_*.c|fuzz/gen_seeds.c|fuzz/rec_tls13.c) ;;
	*) COMMON="$COMMON $f" ;;
	esac
done

for f in fuzz/fuzz_*.c; do
	h=$(basename "$f" .c)
	$CC $CFLAGS -fsanitize=fuzzer -Iinc -o "$OUT/$h" \
		"$f" $COMMON "$OUT/libbearssl.a"
done

# Seed corpora: build/fuzz/seeds/<harness>/
rm -rf "$OUT/seeds"
mkdir -p "$OUT/seeds"
python3 fuzz/mkseeds.py "$ROOT" "$OUT/seeds" >/dev/null
if [ -f fuzz/gen_seeds.c ]; then
	$CC $CFLAGS -Iinc -o "$OUT/gen_seeds" fuzz/gen_seeds.c $COMMON \
		"$OUT/libbearssl.a"
	mkdir -p "$OUT/seeds/client" "$OUT/seeds/server"
	"$OUT/gen_seeds" "$OUT/seeds/client" "$OUT/seeds/server" >/dev/null
fi
echo "harnesses and seeds in $B/"

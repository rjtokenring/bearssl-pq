#! /bin/sh
#
# Import mlkem-native into src/kem/mlkem-native/, unmodified.
#
#   tools/mlkem/import.sh /path/to/mlkem-native
#
# The argument is a checkout of https://github.com/pq-code-package/mlkem-native
# at the release to import. Only the portable C sources are taken: the
# FIPS-202 code is replaced by BearSSL's Keccak (src/kem/mlkem_fips202.h)
# and the native (assembly) backends are not used. The imported release
# and commit are written to src/kem/mlkem-native/VERSION.

set -e

if [ $# -ne 1 ] || [ ! -f "$1/mlkem/mlkem_native.c" ] ; then
	echo "usage: $0 /path/to/mlkem-native" >&2
	exit 1
fi
SRC=$(cd "$1" && pwd)
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DST="$ROOT/src/kem/mlkem-native"

# Files are read from the checked-out commit, not from the working tree,
# so local edits and line-ending conversion (core.autocrlf) do not leak in.
rm -rf "$DST"
mkdir -p "$DST/src"
for f in LICENSE mlkem/mlkem_native.c mlkem/mlkem_native.h \
	$(git -C "$SRC" ls-tree --name-only HEAD mlkem/src/ \
		| grep -E '\.(c|h|inc)$')
do
	case "$f" in
		mlkem/src/*) out="$DST/src/${f#mlkem/src/}" ;;
		*) out="$DST/${f##*/}" ;;
	esac
	git -C "$SRC" show "HEAD:$f" > "$out"
done

{
	printf 'mlkem-native %s\n' "$(git -C "$SRC" describe --tags --always)"
	printf 'commit %s\n' "$(git -C "$SRC" rev-parse HEAD)"
	printf 'https://github.com/pq-code-package/mlkem-native\n'
} > "$DST/VERSION"

echo "Imported into $DST:"
cat "$DST/VERSION"

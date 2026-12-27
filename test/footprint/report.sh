#! /bin/sh
#
# Footprint of the minimal TLS client (footprint.sh) for each target
# family, as a Markdown table, with the change from a base revision.
# The CI runs it on every push. It needs the cross tools of every
# target in TARGETS.
#
#   test/footprint/report.sh [base-rev]
#
# flash = text + rodata + data; RAM = data + bss (static memory: the
# contexts and the I/O buffer; the stack is not counted). The base
# revision is measured with this tree's footprint.sh. Without a base
# revision, or if it is not in the repository, no change is shown.
# The tables of footprint.sh go to the standard error.
#
# Environment:
#   TARGETS   target families (default: cortex-m0plus cortex-m33
#             esp32c3 esp32 esp32s3; see footprint.sh)
#   WFLAGS    compiler flags for this tree's library, e.g.
#             "-W -Wall -Werror" (not for the base)
#   JOBS      parallel compilations

set -e

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
BASE=$1
TARGETS=${TARGETS:-cortex-m0plus cortex-m33 esp32c3 esp32 esp32s3}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

if [ -n "$BASE" ]; then
	if git -C "$ROOT" cat-file -e "$BASE^{commit}" 2>/dev/null; then
		mkdir "$W/base"
		git -C "$ROOT" archive "$BASE" | tar -x -C "$W/base"
		BASE=$(git -C "$ROOT" rev-parse --short "$BASE")
	else
		echo "base revision $BASE not found: no change shown" >&2
		BASE=
	fi
fi

for t in $TARGETS; do
	echo "== $t" >&2
	TARGET=$t sh "$HERE/footprint.sh" "$ROOT" > "$W/new.$t"
	cat "$W/new.$t" >&2
	if [ -n "$BASE" ]; then
		echo "== $t, base $BASE" >&2
		TARGET=$t WFLAGS= sh "$HERE/footprint.sh" "$W/base" \
			> "$W/base.$t"
		cat "$W/base.$t" >&2
	fi
done

echo "Minimal TLS client (\`test/footprint/client_min.c\`), bytes."
if [ -n "$BASE" ]; then
	echo "Change from \`$BASE\`."
	echo
	echo "| target | profile | code | constants | flash | change | RAM | change |"
	echo "|---|---|--:|--:|--:|--:|--:|--:|"
else
	echo
	echo "| target | profile | code | constants | flash | RAM |"
	echo "|---|---|--:|--:|--:|--:|"
fi
for t in $TARGETS; do
	if [ -n "$BASE" ]; then
		set -- which=base "$W/base.$t" which=new "$W/new.$t"
	else
		set -- which=new "$W/new.$t"
	fi
	awk -v t="$t" -v hasbase="${BASE:+1}" '
		function change(v, old, k,   d) {
			if (!(k in old))
				return "new"
			d = v - old[k]
			return d > 0 ? "+" d : d
		}
		FNR == 1 { next }
		which == "base" {
			bflash[$1] = $2 + $3 + $4
			bram[$1] = $4 + $5
			next
		}
		{
			flash = $2 + $3 + $4
			ram = $4 + $5
			if (hasbase)
				printf "| %s | %s | %d | %d | %d | %s | %d | %s |\n", \
					t, $1, $2, $3, \
					flash, change(flash, bflash, $1), \
					ram, change(ram, bram, $1)
			else
				printf "| %s | %s | %d | %d | %d | %d |\n", \
					t, $1, $2, $3, flash, ram
		}' "$@"
done

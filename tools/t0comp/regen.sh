#! /bin/sh
#
# Rebuild the T0 compiler with the .NET SDK and regenerate the C files
# produced from the .t0 sources (src/ssl/ssl_hs_*.c, src/x509/*.c,
# src/codec/pemdec.c).
#
#   tools/t0comp/regen.sh           regenerate in place
#   tools/t0comp/regen.sh --check   regenerate in a temporary copy and fail
#                                   if any committed .c file differs
#
# The list of T0 invocations is read from the kT0 target of mk/Rules.mk,
# so it never goes out of sync with the upstream build rules.
#
# For each generated file the compiler prints "main: ds=N rs=M", the
# maximum data/return stack depth: both must stay within the stacks of
# the context (dp_stack/rp_stack: 32 entries, 31 for x509_minimal), or
# the script fails.

set -e

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT="$ROOT/build/t0comp"

CHECK=0
if [ "$1" = "--check" ]; then
	CHECK=1
elif [ -n "$1" ]; then
	echo "usage: $0 [--check]" >&2
	exit 2
fi

command -v dotnet >/dev/null 2>&1 || {
	echo "Error: the .NET SDK (dotnet) is required to build the T0 compiler." >&2
	exit 1
}

dotnet build "$ROOT/tools/t0comp/T0Comp.csproj" -c Release -o "$OUT" \
	-nologo -v q >/dev/null

INVOCATIONS=$(grep '$(RUNT0COMP)' "$ROOT/mk/Rules.mk" \
	| sed -e 's/^[[:space:]]*\$(RUNT0COMP)[[:space:]]*//' -e 's/\$P/\//g')
if [ -z "$INVOCATIONS" ]; then
	echo "Error: no T0 invocations found in mk/Rules.mk" >&2
	exit 1
fi

if [ $CHECK -eq 1 ]; then
	WORK=$(mktemp -d)
	trap 'rm -rf "$WORK"' EXIT
	(cd "$ROOT" && tar cf - src) | (cd "$WORK" && tar xf -)
	# Remove the committed outputs so that a silent compiler failure
	# cannot pass the comparison.
	echo "$INVOCATIONS" | while read -r _o base _rest; do
		rm -f "$WORK/$base.c"
	done
else
	WORK="$ROOT"
fi

echo "$INVOCATIONS" | while read -r args; do
	# A failed compilation must stop the script (the previous .c file
	# would otherwise stay in place silently).
	# shellcheck disable=SC2086
	if ! out=$(cd "$WORK" && dotnet "$OUT/T0Comp.dll" $args 2>&1); then
		echo "$out" | grep -v '^   at ' >&2
		echo "Error: T0 compilation failed: $args" >&2
		exit 1
	fi
	base=$(echo "$args" | cut -d' ' -f2)
	echo "$out" | grep 'main:' | sed "s|^|$base.c  |"
	# The stacks of the contexts: 31 entries in br_x509_minimal_context,
	# 32 in the others (dp_stack and rp_stack).
	case $base in
	*/x509_minimal) max=31 ;;
	*) max=32 ;;
	esac
	ds=$(echo "$out" | sed -n 's/^main: ds=\([0-9]*\) rs=[0-9]*$/\1/p')
	rs=$(echo "$out" | sed -n 's/^main: ds=[0-9]* rs=\([0-9]*\)$/\1/p')
	if [ -z "$ds" ] || [ -z "$rs" ]; then
		echo "Error: no stack depth reported for $base.c" >&2
		exit 1
	fi
	if [ "$ds" -gt $max ] || [ "$rs" -gt $max ]; then
		echo "Error: $base.c needs deeper stacks than its context" \
			"has ($max entries)" >&2
		exit 1
	fi
done

if [ $CHECK -eq 1 ]; then
	STATUS=0
	for base in $(echo "$INVOCATIONS" | cut -d' ' -f2); do
		if [ ! -f "$WORK/$base.c" ]; then
			echo "MISSING  $base.c"
			STATUS=1
		elif ! cmp -s "$WORK/$base.c" "$ROOT/$base.c"; then
			echo "DIFFERS  $base.c"
			STATUS=1
		fi
	done
	if [ $STATUS -eq 0 ]; then
		echo "OK: generated files match the .t0 sources."
	else
		echo "Run tools/t0comp/regen.sh to regenerate." >&2
	fi
	exit $STATUS
fi

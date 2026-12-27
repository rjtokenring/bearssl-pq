#! /bin/sh
#
# Run the harnesses built by fuzz/build.sh. Each one first replays its
# seeds (none may crash), then fuzzes for SECONDS from its corpus
# (build/fuzz/corpus/NAME/, kept between runs) and its seeds. Up to
# JOBS harnesses run at the same time. Crashes and logs go to
# build/fuzz/crashes/NAME/ and build/fuzz/logs/NAME.log.
#
#   fuzz/run.sh SECONDS [harness...]     (default: every fuzz_* harness)
#
# Environment: JOBS (default: number of CPUs).
# Exit status: 1 if a harness crashed (its report is printed).

SECONDS_EACH=$1
shift
if [ -z "$SECONDS_EACH" ]; then
	echo "usage: $0 seconds [harness...]" >&2
	exit 2
fi
cd "$(dirname "$0")/../build/fuzz" || exit 2
JOBS=${JOBS:-$(getconf _NPROCESSORS_ONLN)}
HARNESSES="$*"
if [ -z "$HARNESSES" ]; then
	for f in fuzz_*; do
		case $f in *.dSYM) continue ;; esac
		[ -x "$f" ] && HARNESSES="$HARNESSES $f"
	done
fi
mkdir -p logs

# run_one HARNESS: writes logs/NAME.status (0 = no crash).
run_one() {
	h=$1
	n=${h#fuzz_}
	mkdir -p "corpus/$n" "crashes/$n" "seeds/$n"
	log="logs/$n.log"
	if ! "./$h" -runs=0 -artifact_prefix="crashes/$n/" "seeds/$n" \
		> "$log" 2>&1
	then
		echo 1 > "logs/$n.status"
		return
	fi
	"./$h" -max_total_time="$SECONDS_EACH" -timeout=20 \
		-rss_limit_mb=2048 -artifact_prefix="crashes/$n/" \
		"corpus/$n" "seeds/$n" >> "$log" 2>&1
	echo $? > "logs/$n.status"
}

batch=""
count=0
for h in $HARNESSES; do
	run_one "$h" &
	batch="$batch $!"
	count=$((count + 1))
	if [ $count -ge "$JOBS" ]; then
		# shellcheck disable=SC2086
		wait $batch
		batch=""
		count=0
	fi
done
# shellcheck disable=SC2086
wait $batch

FAILED=0
for h in $HARNESSES; do
	n=${h#fuzz_}
	stats=$(grep -E '^#[0-9]+' "logs/$n.log" | tail -1 \
		| sed -n 's/^#\([0-9]*\).* cov: \([0-9]*\).* corp: \([0-9]*\).*/\1 runs, cov \2, corpus \3/p')
	if [ "$(cat "logs/$n.status")" = 0 ]; then
		echo "OK     $h  ($stats)"
	else
		echo "CRASH  $h  ($stats)"
		grep -E -A30 'ERROR: |runtime error|Test unit written' "logs/$n.log" \
			| head -40 | sed 's/^/    /'
		FAILED=1
	fi
done
exit $FAILED

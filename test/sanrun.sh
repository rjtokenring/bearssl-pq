#! /bin/sh
#
# Run a command with the sanitizer reports of every process written to
# files, and fail if there is any. For the test scripts that run brssl
# built with sanitizers (make CONF=UnixSan): they check the output of
# brssl, and a report printed after the expected output, or by a process
# whose exit status is not checked, would go unnoticed.
#
#   test/sanrun.sh COMMAND [ARGS...]
#
# Example:
#   BRSSL=bsan/brssl test/sanrun.sh sh test/tls13/interop.sh
#
# Exit status: that of the command, or 1 if there are reports (printed).

DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}log_path=$DIR/report"
UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}print_stacktrace=1:log_path=$DIR/report"
export ASAN_OPTIONS UBSAN_OPTIONS

"$@"
status=$?
if [ -n "$(ls "$DIR")" ]; then
	for f in "$DIR"/*; do
		echo "--- sanitizer report: $(basename "$f")"
		cat "$f"
	done
	echo "sanitizer reports: $(ls "$DIR" | wc -l | tr -d ' ')" >&2
	exit 1
fi
exit $status

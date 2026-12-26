# Sourced by demo.tape in a fresh Bash session. Only the first job allocates memory.
work=$(mktemp -d /tmp/runleash-demo.XXXXXXXX) || exit 1
readonly work
export RUNLEASH_STATE_DIR="$work/state" RUNLEASH_CONFIG="$work/config.toml"
printf 'version = 1\n[slots]\ncount = 2\n' > "$RUNLEASH_CONFIG"

# Start each fixture only after its predecessor is visible in status.
await_job() {
    for _ in {1..100}; do
        if runleash status | grep -q " $1 "; then return 0; fi
        sleep 0.05
    done
    return 1
}

runleash run --label compile --memory 32MiB -- python3 -c '
import pathlib, sys, time
for _ in range(400):
    if pathlib.Path(sys.argv[1]).exists():
        data = bytearray(48 << 20)
        time.sleep(3)
        break
    time.sleep(0.05)
' "$work/grow" 2>"$work/compile.log" &
compile=$!
await_job compile || return 1
runleash run --label tests -- sleep 20 >"$work/tests.log" 2>&1 &
tests=$!
await_job tests || return 1
runleash run --label lint -- sleep 12 >"$work/lint.log" 2>&1 &
lint=$!
await_job lint || return 1

# Keep the CLI's headings and job columns. Omit host data, paths and timings.
slots() {
    sed -n '/^ACTIVE/,/^RECENT/{ /^RECENT/d; /^$/d; p; }' |
        cut -c1-32 | GREP_COLORS='ms=01;33' grep --color=always -E 'lint|^'
}

# Print only the first sentence, preserving the reason emitted by runleash.
stop_reason() {
    head -1 "$work/compile.log" | cut -d. -f1 |
        GREP_COLORS='ms=01;31' grep --color=always -E 'MEMORY_CAP|^'
}

finish_demo() {
    wait "$tests" "$lint"
    if [[ "$work" == /tmp/runleash-demo.???????? ]]; then
        rm -rf -- "$work"
    fi
}

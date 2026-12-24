#!/usr/bin/env bash
set -euo pipefail

# Runs privileged Linux integration tests requiring mounts or `sudo -n`
# (section 7.4 of docs/design.md). Fails if zero tests ran and unmounts any
# leftover test mounts on exit.

PRIV_MOUNT_PREFIX="${RUNLEASH_PRIV_MOUNT_PREFIX:-/tmp/runleash-priv-}"
LOG_FILE="$(mktemp)"

cleanup() {
    rm -f "${LOG_FILE}"
    if [[ -r /proc/self/mountinfo ]]; then
        mapfile -t leftovers < <(
            awk -v prefix="${PRIV_MOUNT_PREFIX}" '$5 ~ "^" prefix { print $5 }' /proc/self/mountinfo | sort -r
        )
        for mnt in "${leftovers[@]}"; do
            sudo -n umount -l "${mnt}" 2>/dev/null || true
        done
    fi
}
trap cleanup EXIT

cargo test -p runleash --locked --features test-hooks --test privileged -- --ignored --test-threads=1 | tee "${LOG_FILE}"

# Ensure at least one privileged test actually executed and passed.
if ! grep -Eq 'test result: ok\. [1-9][0-9]* passed;' "${LOG_FILE}"; then
    echo "run-privileged-tests: no privileged tests passed (failing per section 7.4)" >&2
    exit 1
fi

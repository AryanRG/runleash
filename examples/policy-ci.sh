#!/bin/sh
# Run the PostgreSQL policy suite under Runleash and return the workload's exit code.
set -eu
if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != "--fail" ]; }; then
    echo "Usage: $0 [--fail]" >&2
    exit 2
fi

work=$(mktemp -d "${TMPDIR:-/tmp}/policy-ci.XXXXXXXX")
work=$(cd "$work" && pwd -P)
trap 'rm -rf -- "$work"' EXIT
export RUNLEASH_STATE_DIR="$work/state"
cd "$work"

policy=https://raw.githubusercontent.com/AryanRG/mcp-wicket/42d7aab10dacff518496edbe902edd7f636cf4c0/examples/postgres-readonly
curl -fsSL "$policy/wicket.yaml" -o wicket.yaml
curl -fsSL "$policy/wicket.test.yaml" -o wicket.test.yaml
curl -fsSL https://raw.githubusercontent.com/AryanRG/runleash/69958f76a4de2f8dff95aa2ac0cf2d204a1106e9/examples/ci-runner.toml -o ci-runner.toml

if [ "$#" -eq 1 ]; then
    # Change only the input. The first case still expects the policy to allow it.
    sed 's/SELECT region, sum(total) FROM orders GROUP BY region/UPDATE orders SET total = 0/' wicket.test.yaml > changed.yaml
    mv changed.yaml wicket.test.yaml
fi

export npm_config_ignore_scripts=true
status=0
runleash --config ci-runner.toml --no-project-config run --json --label policy-ci -- \
    npx --yes mcp-wicket@0.1.0 test --config wicket.yaml --suite wicket.test.yaml \
    --require-coverage || status=$?

# Keep the JSON receipt on stdout and show the test log before removing the temporary files.
for log in "$RUNLEASH_STATE_DIR"/runs/*/output.log; do
    if [ -f "$log" ]; then cat "$log" >&2; fi
done
exit "$status"

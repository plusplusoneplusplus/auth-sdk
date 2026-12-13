#!/usr/bin/env bash
# Every rule in spec/*.md (written **XX-n**) must be named by at least one test
# ("// spec: XX-n"), and every test must name only rules that exist.
set -euo pipefail
cd "$(dirname "$0")/.."

rules=$(grep -ohE '\*\*[A-Z]{2}-[0-9]+\*\*' spec/*.md | tr -d '*' | sort -u)
cited=$(grep -rhoE 'spec: [A-Z]{2}-[0-9]+(, [A-Z]{2}-[0-9]+)*' src tests core/src node/src \
    | sed 's/^spec: //' | tr ',' '\n' | tr -d ' ' | sort -u)

status=0
for rule in $rules; do
    if ! grep -qx "$rule" <<<"$cited"; then
        echo "spec rule $rule has no test (add '// spec: $rule' to the test that pins it)"
        status=1
    fi
done
for rule in $cited; do
    if ! grep -qx "$rule" <<<"$rules"; then
        echo "a test cites $rule, which is not defined in spec/"
        status=1
    fi
done
[ "$status" = 0 ] && echo "spec coverage: $(wc -w <<<"$rules") rules, all pinned by tests"
exit "$status"

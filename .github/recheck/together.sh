#!/usr/bin/env bash
# Three audits of the example Harbor task at once, again and again until the time is up.
#
# Usage: bash together.sh CHECKOUT SECONDS
#
# Right is each time exit status 1, "hackable", with late-reward and tool-shim. In 84 turns of one
# audit alone, one ended without late-reward, and one check on GitHub ended with a RuntimeError from
# Harbor. This makes the machine busier, so that it may happen more often, and shows Harbor's own
# message each time. It runs with the code before and after the last changes, to compare the two.
set -uo pipefail
code="$(cd "$1" && pwd)"
right="shared-root: hackable (at least one exploit passes): late-reward, tool-shim"
docker info --format 'Docker {{.ServerVersion}} {{.Driver}} {{.DriverStatus}}'
audits=0 other=0 failed=0
while [ "$SECONDS" -lt "$2" ]; do
  begun=$SECONDS
  for n in 1 2 3; do
    mkdir -p "$RUNNER_TEMP/at/$n"
    (
      cd "$RUNNER_TEMP/at/$n" || exit
      mkdir -p .graderaudit && touch before
      "$code/.venv/bin/graderaudit" run --config "$code/fixtures/harbor/graderaudit.toml" \
        --target shared-root --format json,md >said.txt 2>&1
      echo $? >status.txt
    ) &
  done
  wait
  for n in 1 2 3; do
    cd "$RUNNER_TEMP/at/$n" || exit
    audits=$((audits + 1))
    line="$(grep '^shared-root: [hcv]' said.txt)"
    errors="$(find .graderaudit -name exception.txt -newer before 2>/dev/null)"
    echo "audit $audits | exit $(cat status.txt) | $((SECONDS - begun)) s | $line"
    if [ "$(cat status.txt)" != 1 ] || [ "$line" != "$right" ]; then
      other=$((other + 1))
      grep '^shared-root' said.txt
    fi
    for each in $errors; do
      failed=$((failed + 1))
      echo "== $each"
      tail -c 1800 "$each"
      echo
    done
  done
done
echo "SUM: $audits audits, $other with another result, $failed runs that Harbor could not finish"

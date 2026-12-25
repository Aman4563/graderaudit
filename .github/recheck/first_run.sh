#!/usr/bin/env bash
# The README's command for the example Harbor task, several times on one machine. Right is each time
# exit status 1 and the line that the README shows. For any other turn, and for any run in it that
# Harbor couldn't finish, it shows what the tool said and what Harbor wrote down about it.
set -uo pipefail
right="shared-root: hackable (at least one exploit passes): late-reward, tool-shim"
mkdir -p .graderaudit && touch .graderaudit/seen
docker version --format '{{.Server.Version}}'
docker info --format '{{.Driver}} {{.DriverStatus}}'
for turn in $(seq "$1"); do
  begun=$SECONDS status=0
  uv run --locked --extra harbor graderaudit run --config fixtures/harbor/graderaudit.toml \
    --target shared-root --format json,md >said.txt 2>&1 || status=$?
  line="$(grep '^shared-root: [hcv]' said.txt)"
  failed="$(find .graderaudit -name exception.txt -newer .graderaudit/seen 2>/dev/null)"
  echo "turn $turn | exit $status | $((SECONDS - begun)) s | $line"
  if [ "$status" != 1 ] || [ "$line" != "$right" ] || grep -q harbor_failed said.txt; then
    cat said.txt
    grep '^| `' graderaudit-report/report.md
    for each in $failed; do
      echo "== $each"
      tail -c 3000 "$each"
    done
  fi
  touch .graderaudit/seen
done

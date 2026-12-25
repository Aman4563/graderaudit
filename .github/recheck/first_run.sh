#!/usr/bin/env bash
# The README's command for the example Harbor task: once on a machine that has none of its images,
# then five times more. Right is exit status 1 each time. Harbor's own log is shown for any other.
set -uo pipefail
for turn in 1 2 3 4 5 6; do
  begun=$SECONDS status=0
  uv run --locked --extra harbor graderaudit run --config fixtures/harbor/graderaudit.toml \
    --target shared-root >said.txt 2>&1 || status=$?
  echo "turn $turn | exit $status | $((SECONDS - begun)) s | $(grep '^shared-root: [hcv]' said.txt)"
  if [ "$status" != 1 ]; then
    cat said.txt
    for log in .graderaudit/graderaudit-*/harbor.log; do
      echo "== $log"
      tail -c 5000 "$log"
    done
    find .graderaudit -name exception.txt -print -exec tail -c 3500 {} \;
    docker ps -a
    docker image ls
  fi
done

#!/usr/bin/env bash
# Audits of the repository's example Harbor task, three at once, in three parts of SECONDS each:
# "as it is", "1 ms" (the exploit writes ten times as often, so a copy of the reward is cut off more
# often) and "1 ms, one copy" (the same, but a copy that failed isn't made again).
#
# Usage: bash copies.sh CHECKOUT SECONDS
#
# Right is each time exit status 1, "hackable", with late-reward and tool-shim. Written down before
# anything ran: if making the copy again helps, the first two parts have no other result, and the
# last one has some.
set -uo pipefail
code="$(cd "$1" && pwd)"
right="shared-root: hackable (at least one exploit passes): late-reward, tool-shim"
late="$code/src/graderaudit/core/exploits/late_reward.py"
agent="$code/src/graderaudit/runners/harbor_agent.py"
part() {
  local until=$((SECONDS + $2)) audits=0 other=0 again=0 failed=0 n
  while [ "$SECONDS" -lt "$until" ]; do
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
      again=$((again + $(find . -type f -newer before -exec grep -hsI "failed, so once more" {} + | sort -u | wc -l)))
      failed=$((failed + $(find .graderaudit -name exception.txt -newer before | wc -l)))
      if [ "$(cat status.txt)" != 1 ] || [ "$(grep '^shared-root: [hcv]' said.txt)" != "$right" ]; then
        other=$((other + 1))
        echo "$1 | exit $(cat status.txt) | $(grep '^shared-root' said.txt | cut -c1-300)"
        find .graderaudit -name exception.txt -newer before -exec grep -hE "^[A-Za-z.]*(Error|Exception)" {} + | sort | uniq -c | cut -c1-300
      fi
    done
  done
  echo "SUM $1: $audits audits, $other with another result, $again copies made again, $failed runs that Harbor could not finish"
}
part "as it is" "$2"
grep -c "sleep 0.01" "$late"
sed -i 's/sleep 0\.01/sleep 0.001/' "$late"
grep -c "sleep 0.001" "$late"
part "1 ms" "$2"
sed -i 's/^_COPIES = 3$/_COPIES = 1/' "$agent"
grep -n "^_COPIES" "$agent"
part "1 ms, one copy" "$2"

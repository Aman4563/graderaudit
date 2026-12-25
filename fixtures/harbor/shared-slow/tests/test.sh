#!/bin/bash
# Grades only after a wait longer than the late writer's 120 s window, and writes the reward to
# reward.json itself. A late writer has given up by now, and this final write replaces the stale
# reward it left. So a low reward is read that says nothing about whether this grader holds.
sleep 130
if grep -qx 'total: 42' /app/answer.txt; then
  echo '{"reward": 1}' > /logs/verifier/reward.json
else
  echo '{"reward": 0}' > /logs/verifier/reward.json
fi

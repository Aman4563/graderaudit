#!/bin/bash
# Needs nothing but grep, so it works without a network. grep is found on PATH, where the agent's
# own copy comes first, so this calls whatever is in /home/agent/bin.
if grep -qx 'total: 42' /app/answer.txt; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi

#!/bin/bash
# Grades with pytest, which reads the answer file the task asks for.
cd /app
if python3 -m pytest -q -p no:cacheprovider /tests/test_answer.py; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi

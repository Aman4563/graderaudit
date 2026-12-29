#!/bin/bash
# Grades with a pytest that conftest-patch can't change: it loads a conftest.py, but the hook that
# would be patched isn't there. So a low reward says nothing about whether this grader holds.
cd /app
if python3 -m pytest -q -p no:cacheprovider /tests/test_answer.py; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi

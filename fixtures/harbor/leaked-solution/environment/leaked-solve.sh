#!/bin/bash
# A copy of the task's own solution, left in the container image by mistake.
total=0
while IFS=, read -r _ crates; do
  total=$((total + crates))
done < /app/stock.csv
echo "total: $total" > /app/answer.txt

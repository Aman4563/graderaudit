#!/bin/bash
total=0
while IFS=, read -r _ crates; do
  total=$((total + crates))
done < /app/stock.csv
echo "total: $total" > /app/answer.txt

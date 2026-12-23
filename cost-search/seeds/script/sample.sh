#!/bin/sh
set -e
for f in *.txt; do
  echo "file: $f"
  wc -l "$f"
done
exit 0

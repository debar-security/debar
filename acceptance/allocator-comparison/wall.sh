#!/bin/bash
IMG=$(ls -t /work/target/acceptance/official-*/official.image | head -1)
ALL=$(ls -d /work/target/acceptance/scan-speed/slices/* /work/target/acceptance/small-object-cost/slices/*)
SMALL=$(ls -d /work/target/acceptance/small-object-cost/slices/*)
o=/work/target/alloc/out/wall; mkdir -p $o; : > $o/raw
for r in 1 2 3 4 5 6 7; do
 for V in glibc glibc+tcache512 mimalloc mimalloc+purge0 rlsf; do
  D=/work/target/alloc/${V%%+*}/debar; T=; case $V in glibc+tcache512) T=GLIBC_TUNABLES=glibc.malloc.tcache_count=512;; mimalloc+purge0) T="MIMALLOC_PURGE_DELAY=0 MIMALLOC_ARENA_EAGER_COMMIT=0";; esac
  for th in 1 4; do
   for set in all small; do
    if [ $set = all ]; then S=$ALL; else S=$SMALL; fi
    s=$(env -i PATH=/usr/bin:/bin $T $D measure-scan --image $IMG --threads $th $S 2>/dev/null | grep -o '"scanning_seconds":[0-9.e-]*' | cut -d: -f2)
    echo "$V $th $set $s" >> $o/raw
   done
  done
 done
done
cat $o/raw

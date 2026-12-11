#!/bin/bash
IMG=$(ls -t /work/target/acceptance/official-*/official.image | head -1)
o=/work/target/alloc/out/mem; mkdir -p $o
ready() {
  rm -f $o/fifo; mkfifo $o/fifo
  env -i PATH=/usr/bin:/bin $T $D comparison-report --image $IMG $o/fifo $o/report.jsonl 2>/dev/null & pid=$!
  exec 3>$o/fifo
  awk -v img="$IMG" '/^[0-9a-f]+-[0-9a-f]+ /{inimg=($6==img)} /^Anonymous:/{a=$2} /^Private_Dirty:/{d=$2} /^VmFlags/{ if(!inimg){t+= (a>d?a:d)}; a=0; d=0} END{printf "%d", t*1024}' /proc/$pid/smaps
  echo "an object written after the scanner was ready" >&3; exec 3>&-; wait $pid
}
peak() {
  env -i PATH=/usr/bin:/bin $T $D measure-scan --image $IMG "$@" > /dev/null 2>&1 & pid=$!
  hwm=0; while kill -0 $pid 2>/dev/null; do h=$(awk '/^VmHWM/{print $2}' /proc/$pid/status 2>/dev/null); [ -n "$h" ] && [ "$h" -gt "$hwm" ] && hwm=$h; sleep 0.005; done; echo $((hwm/1024))
}
ALL=$(ls -d /work/target/acceptance/scan-speed/slices/* /work/target/acceptance/small-object-cost/slices/*)
for V in ${VARIANTS:-glibc glibc+tcache512 mimalloc rlsf}; do
  D=/work/target/alloc/${V%%+*}/debar; T=; case $V in glibc+tcache512) T=GLIBC_TUNABLES=glibc.malloc.tcache_count=512;; mimalloc+purge0) T="MIMALLOC_PURGE_DELAY=0 MIMALLOC_ARENA_EAGER_COMMIT=0";; esac
  r=$(ready)
  p1=$(peak $ALL); p4=$(peak --threads 4 $ALL); pb=$(peak /work/target/acceptance/scan-speed/slices/bzip2)
  echo "$V ready_private_bytes=$r peak_MiB_corpus_1thread=$p1 peak_MiB_corpus_4threads=$p4 peak_MiB_bzip2=$pb"
done

#!/bin/bash
IMG=$(ls -t /work/target/acceptance/official-*/official.image | head -1)
o=/work/target/alloc/out/layout; mkdir -p $o
tot() { grep -E '^(summary|totals):' $1 | head -1 | awk '{print $2}'; }
for V in glibc glibc+tcache512 mimalloc rlsf; do
  D=/work/target/alloc/${V%%+*}/debar; T=; [ $V = glibc+tcache512 ] && T=GLIBC_TUNABLES=glibc.malloc.tcache_count=512
  for KIND in html ole2; do
  line="$V $KIND:"
  for k in 0 5 20 40 60 80; do
    E=(); for i in $(seq 1 $k); do E+=("VARIABLE_NUMBER_$i=value_$i"); done
    env -i PATH=/usr/bin:/bin "${E[@]}" $T valgrind --tool=callgrind --callgrind-out-file=$o/e.out $D measure-scan --image $IMG /work/target/acceptance/small-object-cost/empty >/dev/null 2>&1
    env -i PATH=/usr/bin:/bin "${E[@]}" $T valgrind --tool=callgrind --callgrind-out-file=$o/t.out $D measure-scan --image $IMG $(ls -d /work/target/acceptance/small-object-cost/slices/$KIND/* | sort) >/dev/null 2>&1
    line="$line $(( ($(tot $o/t.out) - $(tot $o/e.out)) / 64 ))"
  done; echo "$line"; done
done
which time; ls /usr/bin/time 2>&1

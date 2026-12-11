#!/bin/bash
V=$1; T=$2
IMG=$(ls -t /work/target/acceptance/official-*/official.image | head -1)
D=/work/target/alloc/${V%%+*}/debar
o=/work/target/alloc/out/$V; mkdir -p $o
tot() { grep -E '^(summary|totals):' $1 | head -1 | awk '{print $2}'; }
run() { env -i PATH=/usr/bin:/bin $T valgrind --tool=callgrind --callgrind-out-file=$o/$1.out $D measure-scan --image $IMG "${@:2}" > $o/$1.json 2>$o/$1.err; tot $o/$1.out; }
e=$(run empty /work/target/acceptance/small-object-cost/empty)
line="$V small:"
mapfile -t F < <(find /usr/bin -maxdepth 1 -type f -size -16385c -size +0 | sort)
t=$(run s-system "${F[@]}"); line="$line system=$(( (t-e)/56 ))"
for k in text html binary pdf ole2 tar; do t=$(run s-$k $(ls -d /work/target/acceptance/small-object-cost/slices/$k/* | sort)); line="$line $k=$(( (t-e)/64 ))"; done
echo "$line"
line="$V perMiB:"
for k in text html binary pdf ole2 tar bzip2 pe; do t=$(run b-$k $(ls -d /work/target/acceptance/scan-speed/slices/$k/* | sort)); b=$(grep -o '"bytes":[0-9]*' $o/b-$k.json | head -1 | cut -d: -f2); line="$line $k=$(( (t-e)*1048576/b ))"; done
echo "$line"

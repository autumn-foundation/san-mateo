#!/bin/bash
# PROSPECT: `l2.sh STORE FIRST LAST` runs the L2 rounds, arms in rotated order.
cd "$(dirname "$0")"; arms=(A1 B C D A2)
for r in $(seq $2 $3); do for k in 0 1 2 3 4; do a=${arms[$(((k+r)%5))]}
driver/target/release/prospect-hangup-driver $a $1 l2 | tee -a runs/cost-$1.jsonl >/dev/null; done; done

#!/bin/bash
# usage: run_assay.sh BIN RECORD OUT
BIN=$1; REC=$2; OUT=$3; : > $OUT
for i in $(seq 1 15); do
  for arm in A1 B C A2; do
    a=${arm:0:1}
    echo "run=$i label=$arm $(PROSPECT_NONCE=$a PROSPECT_RECORD=$REC $BIN)" >> $OUT
  done
done

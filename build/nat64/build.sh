#!/bin/sh
# Compiles the programs of NAT64 for the kernel, in a container of its own:
#   build.sh <directory with translate.c>
# The results are in the repository, so that only those who change them need a compiler.
set -eu
DIR=$1
OBJECT=/tmp/translate.o
# No place on the stack may have pointers and data in turn (-no-stack-coloring), or be
# overwritten in part (v2 has no registers of 32 bits). Otherwise the kernel wants a right to
# read all of its memory (PERFMON).
clang-21 -target bpfel -mcpu=v2 -O2 -mllvm -no-stack-coloring -Wall -Wextra -Wno-unused-parameter -Wno-implicit-fallthrough -c "$DIR/translate.c" -o "$OBJECT"
go run ./cmd/axtool bpf "$OBJECT" program/4 "$DIR/to4.bin"
go run ./cmd/axtool bpf "$OBJECT" program/6 "$DIR/to6.bin"

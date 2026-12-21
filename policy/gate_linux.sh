#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
tmp=$(mktemp -d /tmp/gate.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
for name in gate_test gate_linux; do
    cc -std=c11 -D_DEFAULT_SOURCE -pthread -Wall -Wextra -Werror -pedantic -O2 \
        policy.c registry.c gate.c "$name.c" -o "$tmp/$name"
    "$tmp/$name"
done

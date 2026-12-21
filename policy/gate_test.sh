#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
tmp=$(mktemp -d "${TMPDIR:-/tmp}/registry.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
clang -std=c11 -D_DARWIN_C_SOURCE -D_DEFAULT_SOURCE -pthread -Wall -Wextra -Werror -pedantic -O1 -fsanitize=address,undefined \
    -fno-sanitize-recover=all policy.c registry.c gate.c gate_test.c -o "$tmp/test"
(cd "$tmp" && ./test)

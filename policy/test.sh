#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
tmp=$(mktemp -d "${TMPDIR:-/tmp}/policy.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
for arch in arm64-apple-darwin x86_64-apple-darwin aarch64-linux-gnu x86_64-linux-gnu aarch64-pc-windows-msvc x86_64-pc-windows-msvc; do
    clang -std=c11 -ffreestanding -Wall -Wextra -Werror -target "$arch" -fsyntax-only -x c policy.h
done
clang -std=c11 -Wall -Wextra -Werror -pedantic -O1 -fsanitize=address,undefined \
    -fno-sanitize-recover=all policy.c test.c -o "$tmp/test"
"$tmp/test"

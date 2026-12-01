#!/usr/bin/env bash
# Make a Unix release archive from the build directory.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
case "$(uname -s)" in
  Darwin) os=darwin; lib=libvisjail.dylib ;;
  Linux) os=linux; lib=libvisjail.so ;;
  *) echo "Unsupported system" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  arm64|aarch64) arch=arm64 ;;
  x86_64|amd64) arch=x64 ;;
  *) echo "Unsupported architecture" >&2; exit 1 ;;
esac
mkdir -p dist
args=("$lib")
if [[ "$os" == linux ]]; then
  args+=(licenses sources)
fi
tar -czf "dist/vis-jail-$os-$arch.tar.gz" LICENSE README.md visjail.h -C build "${args[@]}"

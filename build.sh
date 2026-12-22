#!/usr/bin/env bash
# Build the process jail for this machine.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:-$here/build}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"

case "$(uname -s)" in
  Darwin) os=darwin; lib=libvisjail.dylib ;;
  Linux) os=linux; lib=libvisjail.so ;;
  *) echo "visjail does not support $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  arm64|aarch64) arch=arm64 ;;
  x86_64|amd64) arch=x64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

if [ "$os" = darwin ]; then
  [ "$arch" = x64 ] && cc_arch=x86_64 || cc_arch=arm64
  cc -arch "$cc_arch" -O2 -fPIC -dynamiclib -Wall -Wextra -Werror -Wno-deprecated-declarations \
     -install_name "@rpath/$lib" -o "$out/$lib" "$here/visjail.c" "$here/capabilities.c" -lsandbox -lutil
  echo "$out/$lib"
  exit 0
fi

pending=$(mktemp -d "$out/.link.XXXXXXXX")
trap 'rm -f "$pending/$lib" "$pending/setup" "$pending/image.o"; rmdir "$pending"' EXIT
cc -std=gnu11 -DVIS_SETUP -O2 -Wall -Wextra -Werror -fPIE -pie -Wl,-z,relro,-z,now \
  -o "$pending/setup" "$here/visjail.c" "$here/network_bridge.c" "$here/landlock_jail.c" "$here/namespace_run.c"
(cd "$pending" && cc -c -x assembler -o image.o - <<'ASM'
.section .rodata
.global setup_start, setup_end
.hidden setup_start, setup_end
setup_start:
.incbin "setup"
setup_end:
.section .note.GNU-stack,"",%progbits
ASM
)
cc -std=gnu11 -O2 -Wall -Wextra -Werror -fPIC -shared -Wl,-z,defs,-z,relro,-z,now \
  -Wl,--version-script="$here/exports.map" -o "$pending/$lib" "$here/visjail.c" \
  "$here/capabilities.c" "$here/network_bridge.c" "$here/landlock_jail.c" "$here/namespace_run.c" "$pending/image.o" -lutil
rm "$pending/image.o" "$pending/setup"
expected=$(sed -n 's/^ *\(visjail_[a-z0-9_]*\);$/\1/p' "$here/exports.map" | LC_ALL=C sort)
actual=$(nm -D --defined-only "$pending/$lib" | awk '{print $NF}' | LC_ALL=C sort)
test -n "$expected" && test "$expected" = "$actual" || { echo "Unexpected Linux ABI exports" >&2; exit 1; }
mv -T -- "$pending/$lib" "$out/$lib"
echo "$out/$lib"

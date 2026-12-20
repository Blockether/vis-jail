#!/usr/bin/env bash
# Run only on a native Linux test host with the audited library and source.
set -euo pipefail
ulimit -c 0
umask 077
cd "$(dirname "$0")"
src=$PWD
headers=$(realpath "${1:?pinned Minijail headers}")
lib=$(realpath "${2:?approved library folder}")
test "$(git -C "$headers" rev-parse HEAD)" = d2e47c2e9aaaa2b175162c31b6bb8976cc762e1a
case "$(uname -m):$(sha256sum "$lib/libminijail.so" | cut -d' ' -f1)" in
    aarch64:69c9e12a922cf4ce09e77e81c123157613c6458754a140f4c796ca9a0b598aa5 | \
    aarch64:108e348a92fca76c1f4de60513ab15a91b0333e4b79d9eb900bcecac232d2081 | \
    x86_64:b2eb1fd95b9a7fefafc4a03ad388a62ee1f5e43684a071b1674bb49b415297d5) ;;
    *) echo "unreviewed Linux library" >&2; exit 1 ;;
esac
unset LD_LIBRARY_PATH LD_PRELOAD LD_AUDIT
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
flags=(-O2 -Wall -Wextra -Werror)
cc "${flags[@]}" -static -no-pie "$src/probe.c" -o probe
for call in none landlock_create_ruleset landlock_restrict_self seccomp close_range \
            after_landlock_create_ruleset after_landlock_add_rule after_landlock_restrict_self; do
    args=()
    if [[ $call != none ]]; then args=("-DDENY_CALL=SYS_${call#after_}"); fi
    if [[ $call == after_* ]]; then args+=(-DAFTER_ENTER -Wl,--wrap=minijail_enter); fi
    cc -fPIC "${flags[@]}" "${args[@]}" -I"$headers" "$src/leaf.c" "$src/test.c" \
        -Wl,--wrap=waitpid,--wrap=pipe2,--wrap=poll -ldl "$lib/libminijail.so" -o check
    echo "Denied syscall: $call"
    ./check "$lib/libminijail.so"
done

#!/usr/bin/env bash
# Independent native fixtures, never linked into the library.
set -euo pipefail
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT
umask 077
ulimit -c 0
[[ $(uname -sm) == 'Linux aarch64' && $EUID != 0 ]]
src=$(realpath "$(dirname "$0")")
d=$(mktemp -d /tmp/supervision.XXXXXXXX)
trap 'rm -rf -- "$d"' EXIT
cd "$d"
case $(sha256sum /lib/aarch64-linux-gnu/libc.so.6 | cut -d' ' -f1) in
    0f1905dc27dbc6715875c70527bc8da846a10084c9c483e9d8ff76dce8d69d0e) loader=390027e5f45f236bd1838bc54bf464c5ff01d260ab9f8b415ea8276641bce505; tcp=refused; tree='completed=0 refused=47' ;;
    fc40e38df5df54fccfaa4fc3040dba6e299721a3d3e7b1024da8ae0ccd584170) loader=e2fa552fc16cd677a7a2642944da3c00f8e53613d49d39ae6274c2e551d0fade; tcp=ok; tree='completed=47 refused=0' ;;
    *) echo 'Unreviewed OS runtime' >&2; exit 1 ;;
esac
echo "$loader  /lib/aarch64-linux-gnu/ld-linux-aarch64.so.1" | sha256sum --quiet -c -
for name in lifetime broker; do
    for n in a b; do
        cc -O2 -Wall -Wextra -Werror -pedantic -std=gnu11 "$src/$name.c" -o "$n"
    done
    cmp a b
    sha256sum a
    env -i ./a </dev/null >actual
    if [[ $name == lifetime ]]; then
        printf 'tree=0 completed=47 refused=0\ntree=1 %s\n' "$tree" >expected
    else
        printf 'unix: ok\nprivate TCP: %s\ncross-net: %s\n' "$tcp" "$tcp" >expected
    fi
    diff -u expected actual
    if [[ $name == broker ]]; then
        for mode in exit idle deadline; do
            env -i ./a "$mode" </dev/null >actual
            diff -u expected actual
        done
    fi
    echo "$name: passed"
done

#!/usr/bin/env bash
# Trusted native ARM64 test machines only. No user-provided programs.
set -euo pipefail
umask 077
ulimit -c 0
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT
src=$(realpath "$(dirname "$0")")
header=$(realpath "${1:?Minijail source}/libminijail.h")
lib=$(realpath "${2:?Minijail folder}/libminijail.so")
[[ $(uname -sm) == 'Linux aarch64' && $EUID != 0 ]]
d=$(mktemp -d /tmp/profile.XXXXXXXX)
trap 'rm -rf -- "$d"' EXIT
cd "$d"
mkdir root A B
printf R >ro
for p in A B; do
    printf %s "$p" >"$p/public"
    printf private >"$p/hidden"
    printf private >"$p/other"
done
cp "$header" libminijail.h
cp "$lib" libminijail.so
echo '11ac3fe3350bab40dfca1e4c8727bf4f9449e26d154f88a2d886b7cdb0ff6e56  libminijail.h' | sha256sum --quiet -c -
flags=(-Wall -Wextra -Werror -O2)
case $(sha256sum libminijail.so | cut -d' ' -f1) in
    69c9e12a922cf4ce09e77e81c123157613c6458754a140f4c796ca9a0b598aa5) os=ubuntu; flags+=(-DUBUNTU) ;;
    108e348a92fca76c1f4de60513ab15a91b0333e4b79d9eb900bcecac232d2081) os=debian ;;
    *) exit 1 ;;
esac
pins="$src/$os.sha256"
sha256sum --quiet -c "$pins"
cc "${flags[@]}" "$src/profile.c" "$src/race.c" -pthread -o race
cc "${flags[@]}" "$src/probe.c" -o probe
cc "${flags[@]}" -I. "$src/profile.c" "$src/launch.c" -L. -lminijail -o host
sha256sum probe host race libminijail.so >local.sha256
./race
trial() {
    local k=$1 missing=$2 who=$3 change=$4 rc=0 expected=0 log="out-$1-$3" text
    sha256sum --quiet -c "$pins" local.sha256
    env -i LD_LIBRARY_PATH="$d" ./host "$@" </dev/null >"$log" 2>&1 || rc=$?
    if (( change )); then expected=79; text=''
    elif [[ $os == ubuntu ]]; then expected=77; text='/proc/self/setgroups: Permission denied'
    elif (( missing == 96 )); then expected=1; text=$'unrestricted\nexit:81'
    elif (( missing == 97 )); then expected=80; text=$'waiting\ntimeout:reaped'
    elif (( missing == 98 )); then expected=78; text='rejected:null'
    elif (( missing == 99 )); then expected=78; text='rejected:2'
    elif (( missing >= 0 )); then expected=78; text="rejected:$missing"
    else text=$'EXEC\nexit:0'; fi
    if [[ $rc != "$expected" || $(<"$log") != "$text" ]]; then
        echo "unexpected result $* status=$rc: $(<"$log")" >&2
        return 1
    fi
}
counts=(12 5 3 4 3 3)
for k in "${!counts[@]}"; do
    for x in {1..10}; do trial "$k" -1 0 "$x"; done
    for ((m=0; m<counts[k]; m++)); do trial "$k" "$m" 0 0; done
    if (( k == 1 )); then trial "$k" 98 0 0; fi
    trial "$k" 96 0 0
    trial "$k" 97 0 0
    trial "$k" 99 0 0
    trial "$k" -1 0 0 & pid=$!
    trial "$k" -1 1 0
    wait "$pid"
done
echo "$os: 121 cases and 300 race rounds passed"

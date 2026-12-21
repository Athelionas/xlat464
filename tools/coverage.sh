#!/bin/bash
# Line coverage of the daemon and the shared crate, per source file.
#
#     tools/coverage.sh [--e2e]
#
# Without arguments: what the unit tests (`cargo test`) execute. With
# `--e2e`, additionally what the daemon executes during the end-to-end
# suite in the harness's virtual machine (harness/run.sh), and both
# together. The eBPF programs are not measured: they run in the kernel.
#
# Needs the `llvm-tools` component of the toolchain, which reads the
# compiler's profiles: `rustup component add llvm-tools` (a download from
# static.rust-lang.org). The instrumented build has a target directory of
# its own, target/coverage, and leaves the ordinary one alone.
set -euo pipefail
e2e=
case ${1:-} in
    '') ;;
    --e2e) e2e=1 ;;
    *) sed -n '2,14s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
repository=$(dirname "$(dirname "$(realpath "$0")")")
cd "$repository"

host=$(rustc --print host-tuple)
tools=$(rustc --print sysroot)/lib/rustlib/$host/bin
[[ -x $tools/llvm-cov && -x $tools/llvm-profdata ]] || {
    echo "the llvm-tools component is missing: rustup component add llvm-tools" >&2
    exit 1
}

out=$repository/target/coverage
rm -rf "$out/profiles"
mkdir -p "$out/profiles/unit"
# For the host only: the eBPF object is built by a nested cargo, for
# another target, and must stay as it is.
flags=CARGO_TARGET_${host^^}_RUSTFLAGS
flags=${flags//-/_}
export "$flags=-C instrument-coverage" CARGO_TARGET_DIR="$out"

# The test programs, from cargo's own account of what it built.
mapfile -t tests < <(
    LLVM_PROFILE_FILE=$out/profiles/build-%p-%m.profraw cargo test --locked --no-run --message-format=json 2>/dev/null |
        python3 -c '
import json, sys
for line in sys.stdin:
    try:
        message = json.loads(line)
    except ValueError:
        continue
    if message.get("profile", {}).get("test") and message.get("executable"):
        print(message["executable"])'
)
[[ ${#tests[@]} -gt 0 ]] || { echo "cargo built no tests" >&2; exit 1; }
LLVM_PROFILE_FILE=$out/profiles/unit/%p-%m.profraw cargo test --locked --quiet >/dev/null
objects=()
for test in "${tests[@]}"; do objects+=(-object "$test"); done

report() {  # TITLE PROFILE...
    local title=$1 data=$out/profiles/merged.profdata
    shift
    "$tools/llvm-profdata" merge -sparse "$@" -o "$data"
    printf '\n%s\n\n' "$title"
    "$tools/llvm-cov" report --instr-profile="$data" "${objects[@]}" \
        --ignore-filename-regex='/\.cargo/|/rustc/|/rustlib/|/target/' |
        awk -v root="$repository/" '
            NF >= 10 && $1 != "Filename" {
                sub(root, "", $1)
                printf "%-40s %6s lines %6s missed %8s\n", $1, $(NF-5), $(NF-4), $(NF-3)
            }'
}

report "Unit tests" "$out"/profiles/unit/*.profraw

if [[ -n $e2e ]]; then
    LLVM_PROFILE_FILE=$out/profiles/build-%p-%m.profraw cargo build --locked --quiet
    objects+=(-object "$out/debug/xlat464")
    # Where the virtual machine sees the repository, and may write.
    guest=harness/out/coverage
    rm -rf "$guest"
    mkdir -p "$guest/profiles"
    cp "$out/debug/xlat464" "$guest/xlat464"
    env -u "$flags" -u CARGO_TARGET_DIR harness/run.sh run env \
        XLAT464="/work/$guest/xlat464" LLVM_PROFILE_FILE="/work/$guest/profiles/%p-%m.profraw" \
        bash /work/harness/guest/e2e.sh ours
    report "End-to-end suite (the daemon)" "$guest"/profiles/*.profraw
    report "Both" "$out"/profiles/unit/*.profraw "$guest"/profiles/*.profraw
fi

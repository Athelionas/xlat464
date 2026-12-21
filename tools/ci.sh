#!/bin/bash
# The checks of a commit, in a fresh Arch Linux container, as root: what
# .github/workflows/ci.yml runs, and what tests it locally.
#
#     podman run --rm -v "$PWD":/work:O docker.io/library/archlinux:base-devel /work/tools/ci.sh
#
# (`:O` keeps the container's build out of the checkout.) It installs the
# build tools from the distribution and the pinned Rust toolchain with
# rustup, then checks the formatting, runs clippy, builds the release with
# its eBPF object, checks the stack depth of the programs and runs the unit
# tests. With `--coverage` it also reports the unit tests' line coverage,
# for which rustup downloads the `llvm-tools` component.
#
# The end-to-end suite needs a virtual machine: harness/run.sh e2e.
set -euo pipefail
coverage=
case ${1:-} in
    '') ;;
    --coverage) coverage=1 ;;
    *) sed -n '2,13s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
cd "$(dirname "$(dirname "$(realpath "$0")")")"

pacman -Syu --noconfirm --needed base-devel git rustup bpf-linker llvm python
rustup toolchain install        # the one of rust-toolchain.toml

step() { printf '\n>> %s\n' "$*"; }

step "formatting"
cargo fmt --all --check
step "clippy"
cargo clippy --locked -p xlat464 -p xlat464-common --all-targets -- -D warnings
step "release build, with the eBPF object"
cargo build --locked --release
step "stack depth of the eBPF programs"
tools/bpf-stack-depth.py
step "unit tests"
cargo test --locked
if [[ -n $coverage ]]; then
    step "line coverage of the unit tests"
    rustup component add llvm-tools
    tools/coverage.sh
fi

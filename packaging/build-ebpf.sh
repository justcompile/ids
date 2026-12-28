#!/usr/bin/env bash
# Builds the kernel side of the eBPF monitors (ebpf/) into
# crates/ids-host/bpf/*.o, which are committed: building ids then needs no
# nightly Rust or bpf-linker. Run `make ebpf` after changing ebpf/, and
# commit the objects with the change. CI checks they match.
#
# Runs on Linux (x86_64 or arm64) with curl, zstd and a C compiler, as in
# the container `make ebpf` uses. The same object serves both architectures.
set -euo pipefail

NIGHTLY=nightly-2026-11-01           # what bpf-linker 0.13.0 was tested with
BPF_LINKER=0.13.0
declare -A BPF_LINKER_SHA256=(
    [x86_64]=0e9b2b30f68898177f1cb6f0ecbfa909a82479473a49a0ef66529fd088e3e410
    [aarch64]=248e25f5c6a7242b054bd8f705470abb7a5a79b2b7c07df347c5d7049b783452
)

src=$(cd "$(dirname "$0")/.." && pwd)
work=${EBPF_WORK:-$src/target/ebpf}  # kept between builds
export CARGO_HOME=${CARGO_HOME:-$work/cargo} RUSTUP_HOME=${RUSTUP_HOME:-$work/rustup}
export PATH="$work/bin:$CARGO_HOME/bin:$PATH"
mkdir -p "$work/bin"

if ! command -v rustup >/dev/null; then
    curl -sSfL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none --no-modify-path
fi
rustup toolchain install --profile minimal --component rust-src "$NIGHTLY" >/dev/null

arch=$(uname -m)
if [ "$("$work/bin/bpf-linker" --version 2>/dev/null)" != "bpf-linker $BPF_LINKER" ]; then
    tarball=bpf-linker-$arch-unknown-linux-musl.tar.zst
    curl -sSfLo "$work/$tarball" "https://github.com/aya-rs/bpf-linker/releases/download/v$BPF_LINKER/$tarball"
    echo "${BPF_LINKER_SHA256[$arch]}  $work/$tarball" | sha256sum -c - >/dev/null
    tar -xpf "$work/$tarball" -C "$work/bin"
fi

cd "$src/ebpf"
# The paths of this checkout and of the toolchain are not in the object, so
# it is the same wherever it is built.
RUSTFLAGS="--remap-path-prefix=$src=/ids --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$RUSTUP_HOME=/rustup" \
    CARGO_TARGET_DIR="$work/target" \
    cargo "+$NIGHTLY" build --locked --release --target bpfel-unknown-none -Z build-std=core
for name in process connect; do
    install -m 0644 "$work/target/bpfel-unknown-none/release/ids-$name" "$src/crates/ids-host/bpf/$name.o"
done
sha256sum "$src"/crates/ids-host/bpf/*.o

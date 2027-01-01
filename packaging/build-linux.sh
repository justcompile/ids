#!/usr/bin/env bash
# Builds an `ids` binary that runs on any Linux distribution with glibc 2.28
# or newer. Meant to run as root in an AlmaLinux 8 container: `make linux`.
#
# - A binary needs at least the glibc it was built with, hence the old
#   distribution.
# - libpcap is linked in. Debian and Red Hat give the shared library different
#   names, so a binary that loads one does not start on the other.
set -euo pipefail

PCAP_VERSION=1.11.1
PCAP_SHA256=7985b1d20ff82c1e384115038046e0b15034648c6f45c92e08601d4ee1b369ed

src=${SRC:-/src}                     # the repository
out=${OUT:-$src/target/linux}        # where the binary goes
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$out/build}
# Kept between builds, so only the first one downloads the toolchain.
export CARGO_HOME=${CARGO_HOME:-$out/cargo} RUSTUP_HOME=${RUSTUP_HOME:-$out/rustup}
export PATH="$CARGO_HOME/bin:$PATH"

dnf install -y -q --disablerepo='*' --enablerepo=baseos,appstream --setopt=install_weak_deps=False \
    gcc make flex bison tar gzip >/dev/null

if ! command -v cargo >/dev/null; then
    curl -sSfL https://sh.rustup.rs | sh -s -- -y --profile minimal --no-modify-path
fi
# A toolchain kept from an earlier build may be older than the workspace
# needs (`rust-version`, raised from time to time).
need=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$src/Cargo.toml")
have=$(rustc --version | cut -d' ' -f2)
if [ "$(printf '%s\n%s\n' "$need" "$have" | sort -V | head -1)" != "$need" ]; then
    rustup update --no-self-update stable >/dev/null
fi

# Only what capturing from Linux interfaces needs: every optional feature
# (D-Bus, RDMA, USB, ...) would add a library to depend on.
pcap=$(mktemp -d)
cd "$pcap"
curl -sSfLo libpcap.tar.gz "https://www.tcpdump.org/release/libpcap-$PCAP_VERSION.tar.gz"
echo "$PCAP_SHA256  libpcap.tar.gz" | sha256sum -c -
tar xzf libpcap.tar.gz --strip-components=1
CFLAGS="-O2 -fPIC" ./configure --quiet --with-pcap=linux --disable-shared --without-libnl \
    --disable-dbus --disable-rdma --disable-usb --disable-bluetooth --disable-netmap
make -s -j"$(nproc)" libpcap.a

cd "$src"
mkdir -p "$pcap/lib" "$out"
cp "$pcap/libpcap.a" "$pcap/lib/"
LIBPCAP_LIBDIR="$pcap/lib" LIBPCAP_VER="$PCAP_VERSION" cargo --locked build --release -p ids-cli

install -m 755 "$CARGO_TARGET_DIR/release/ids" "$out/ids"
# libpcap's licence must accompany binaries that contain it.
install -m 644 "$pcap/LICENSE" "$out/LICENSE.libpcap"
chown -R --reference="$src" "$out"

echo "needs glibc $(objdump -T "$out/ids" | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1 | cut -d_ -f2) and:"
objdump -p "$out/ids" | awk '/NEEDED/ { print "  " $2 }'

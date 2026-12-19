#!/bin/bash

set -e

# GH docker actions set HOME=/github/home while running as root
export HOME=/root

TOOLCHAIN=$(grep -e '^toolchain =' Cargo.toml | sed -e 's/toolchain = "\(.*\)"/\1/')

VERSION=$(grep -e '^version =' Cargo.toml | sed -e 's/version = "\(.*\)"/\1/')
if echo "$VERSION" | fgrep -q "-"; then
  RPM_VERSION=$(echo "$VERSION" | sed -e 's/-/-0./g')
else
  RPM_VERSION="$VERSION-1"
fi

ln -s asm-generic/ /usr/include/asm 2>/dev/null || true

# Keep the rustup toolchain, cargo registry and installed tools inside the
# mounted workspace so CI can cache them across runs.
export RUSTUP_HOME="$PWD/.cache/rustup"
export CARGO_HOME="$PWD/.cache/cargo"
export PATH="$CARGO_HOME/bin:$PATH"

if [ ! -x "$CARGO_HOME/bin/cargo" ]; then
  curl https://sh.rustup.rs -sSf | sh -s -- -y --default-toolchain ${TOOLCHAIN} --profile minimal
fi
rustup toolchain install ${TOOLCHAIN} --profile minimal
rustup default ${TOOLCHAIN}

rustup target add i686-unknown-linux-gnu
rustup target add armv5te-unknown-linux-gnueabi
rustup target add armv7-unknown-linux-gnueabihf
rustup target add aarch64-unknown-linux-gnu

cargo install --locked cargo-generate-rpm

# Point cargo/rustc at the Debian cross compilers for non-native targets
export CARGO_TARGET_I686_UNKNOWN_LINUX_GNU_LINKER=i686-linux-gnu-gcc
export CARGO_TARGET_ARMV5TE_UNKNOWN_LINUX_GNUEABI_LINKER=arm-linux-gnueabi-gcc
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_GNUEABIHF_LINKER=arm-linux-gnueabihf-gcc
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export CC_i686_unknown_linux_gnu=i686-linux-gnu-gcc
export AR_i686_unknown_linux_gnu=i686-linux-gnu-ar
export CC_armv5te_unknown_linux_gnueabi=arm-linux-gnueabi-gcc
export AR_armv5te_unknown_linux_gnueabi=arm-linux-gnueabi-ar
export CC_armv7_unknown_linux_gnueabihf=arm-linux-gnueabihf-gcc
export AR_armv7_unknown_linux_gnueabihf=arm-linux-gnueabihf-ar
export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
export AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar

mkdir -p dist

# The rpm assets reference the gzipped man page
mkdir -p target
asciidoctor -b manpage -o target/vpncloud.1 vpncloud.adoc
gzip -9 -f target/vpncloud.1

build_rpm() {
  ARCH=$1
  TARGET=$2
  RPMARCH=$3
  cargo build --locked --release --target ${TARGET}
  cargo generate-rpm --target ${TARGET} --arch ${RPMARCH} \
    -o dist/vpncloud_${RPM_VERSION}.${ARCH}.rpm
}

cargo build --locked --release
cargo generate-rpm --arch x86_64 \
  -o dist/vpncloud_${RPM_VERSION}.amd64.rpm

build_rpm i386 i686-unknown-linux-gnu i686
build_rpm armel armv5te-unknown-linux-gnueabi armv5tel
build_rpm armhf armv7-unknown-linux-gnueabihf armv7hl
build_rpm arm64 aarch64-unknown-linux-gnu aarch64

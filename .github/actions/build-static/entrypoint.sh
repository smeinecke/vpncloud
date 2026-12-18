#!/bin/bash

set -e

# GH docker actions set HOME=/github/home while running as root
export HOME=/root

TOOLCHAIN=$(grep -e '^toolchain =' Cargo.toml | sed -e 's/toolchain = "\(.*\)"/\1/')
UPX_VERSION=$(grep -e '^upx_version =' Cargo.toml | sed -e 's/upx_version = "\(.*\)"/\1/')

VERSION=$(grep -e '^version =' Cargo.toml | sed -e 's/version = "\(.*\)"/\1/')

ln -s asm-generic/ /usr/include/asm 2>/dev/null || true

curl https://sh.rustup.rs -sSf | sh -s -- -y --default-toolchain ${TOOLCHAIN}
source $HOME/.cargo/env

rustup target add x86_64-unknown-linux-musl
rustup target add i686-unknown-linux-musl
rustup target add armv5te-unknown-linux-musleabi
rustup target add armv7-unknown-linux-musleabihf
rustup target add aarch64-unknown-linux-musl

# The musl targets self-link via rustc's self-contained crt objects but
# still need a linker driver; the gnu cross gccs fill that role (same as
# upstream's musl-gcc symlinks on ubuntu). ring's build script also gets a
# C compiler per target - ring uses almost no libc so the gnu headers are
# acceptable.
export CARGO_TARGET_ARMV5TE_UNKNOWN_LINUX_MUSLEABI_LINKER=arm-linux-gnueabi-gcc
export CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER=arm-linux-gnueabihf-gcc
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc
export CC_x86_64_unknown_linux_musl=musl-gcc
export CC_i686_unknown_linux_musl=i686-linux-gnu-gcc
export CC_armv5te_unknown_linux_musleabi=arm-linux-gnueabi-gcc
export CC_armv7_unknown_linux_musleabihf=arm-linux-gnueabihf-gcc
export CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc
export AR_x86_64_unknown_linux_musl=ar
export AR_i686_unknown_linux_musl=i686-linux-gnu-ar
export AR_armv5te_unknown_linux_musleabi=arm-linux-gnueabi-ar
export AR_armv7_unknown_linux_musleabihf=arm-linux-gnueabihf-ar
export AR_aarch64_unknown_linux_musl=aarch64-linux-gnu-ar

curl https://github.com/upx/upx/releases/download/v${UPX_VERSION}/upx-${UPX_VERSION}-amd64_linux.tar.xz -Lf | tar -xJ --strip-components=1 -C /usr/bin

mkdir -p dist

# The installer feature embeds the man page into the binary
mkdir -p target
asciidoctor -b manpage -o target/vpncloud.1 vpncloud.adoc
gzip -9 -f target/vpncloud.1

build_static() {
  ARCH=$1
  TARGET=$2
  cargo build --locked --release --features installer --target ${TARGET} && upx --lzma target/${TARGET}/release/vpncloud
  cp target/${TARGET}/release/vpncloud dist/vpncloud_${VERSION}_static_${ARCH}
}

build_static amd64 x86_64-unknown-linux-musl
build_static armhf armv7-unknown-linux-musleabihf
build_static armel armv5te-unknown-linux-musleabi
build_static arm64 aarch64-unknown-linux-musl

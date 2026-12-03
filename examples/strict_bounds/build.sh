#!/bin/sh
# Assemble every */*.s here into a raw *.bin (the __text section) on macOS arm64 with clang and the
# Rust toolchain's rust-objcopy, then print size and SHA-256 of each.
set -eu
cd "$(dirname "$0")"
OBJCOPY=$(ls "$(rustc --print sysroot)"/lib/rustlib/*/bin/rust-objcopy | head -n 1)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for s in */*.s; do
    clang -c -target arm64-apple-macos -o "$tmp/t.o" "$s"
    "$OBJCOPY" --dump-section "__TEXT,__text=${s%.s}.bin" "$tmp/t.o"
    echo "${s%.s}.bin $(wc -c < "${s%.s}.bin" | tr -d ' ') $(shasum -a 256 "${s%.s}.bin" | cut -d ' ' -f 1)"
done

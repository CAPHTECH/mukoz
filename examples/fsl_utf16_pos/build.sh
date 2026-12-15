#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

# 1. Assemble raw x86-64 SSE2+POPCNT machine-code routine (.bin)
tmp_obj="$(mktemp --suffix=.o)"
trap 'rm -f "$tmp_obj"' EXIT
as -o "$tmp_obj" utf16_line_col.x86_64.s
objcopy -O binary -j .text "$tmp_obj" utf16_line_col.x86_64.bin

# 2. Compile Rust ELF relocatable objects (.o) with identical release flags
RUSTC_FLAGS=(--edition=2024 -C opt-level=3 -C panic=abort --crate-type=lib --emit=obj)
rustc "${RUSTC_FLAGS[@]}" -o baseline.o baseline.rs
rustc "${RUSTC_FLAGS[@]}" -o optimized.o optimized.rs
rustc "${RUSTC_FLAGS[@]}" -o naive_swar_bug.o naive_swar_bug.rs
chmod 0644 utf16_line_col.x86_64.bin baseline.o optimized.o naive_swar_bug.o



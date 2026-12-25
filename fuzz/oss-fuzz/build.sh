#!/bin/bash -eu

cd "$SRC/hodion"

# Build all six cargo-fuzz targets against the workspace's hodion-core parsers.
cargo +nightly fuzz build --release

TARGETS=(
  peer_id_hex
  lan_beacon
  stun_codec
  punch_probe
  relay_frame
  redundant_frame
)

for target in "${TARGETS[@]}"; do
  if [ -f "fuzz/target/x86_64-unknown-linux-gnu/release/${target}" ]; then
    cp "fuzz/target/x86_64-unknown-linux-gnu/release/${target}" "$OUT/${target}"
  elif [ -f "fuzz/target/release/${target}" ]; then
    cp "fuzz/target/release/${target}" "$OUT/${target}"
  else
    echo "error: compiled fuzz target not found for ${target}" >&2
    exit 1
  fi
done

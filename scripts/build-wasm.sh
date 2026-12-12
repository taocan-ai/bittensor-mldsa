#!/bin/sh
# Reproducible build of wasm/falcon.wasm from the Rust crate in wasm/.
#
#   scripts/build-wasm.sh          build and write wasm/falcon.wasm
#   scripts/build-wasm.sh --check  build and fail unless it matches the committed file
#
# Needs rustup (the toolchain and target are pinned in wasm/rust-toolchain.toml) and a
# host C linker for the one proc-macro dependency (zeroize_derive). Dependencies are
# locked by wasm/Cargo.lock. Source paths are remapped so the output does not depend
# on where the repository or the cargo registry live.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root/wasm"
cargo_home=${CARGO_HOME:-$HOME/.cargo}
RUSTFLAGS="--remap-path-prefix=$cargo_home=/cargo --remap-path-prefix=$root=/src" \
  cargo build --release --locked --target wasm32-unknown-unknown
built=target/wasm32-unknown-unknown/release/bittensor_falcon_wasm.wasm
sum() { sha256sum "$1" | cut -d' ' -f1; }
echo "built   $(sum "$built")  $(wc -c < "$built") bytes"
if [ "${1:-}" = "--check" ]; then
  echo "commit  $(sum falcon.wasm)  $(wc -c < falcon.wasm) bytes"
  cmp "$built" falcon.wasm
  echo "wasm/falcon.wasm matches a fresh build"
else
  cp "$built" falcon.wasm
fi

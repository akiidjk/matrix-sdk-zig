#!/bin/sh
set -eu

profile=$1
target_dir=$2
output=$3

# Keep the bundled SQLite and the Rust runtime private to the crypto library.
cargo rustc --quiet --locked --lib --profile "$profile" --target-dir "$target_dir" -- \
    -C link-arg=-Wl,-soname,libmatrix_crypto.so

if [ "$profile" = dev ]; then
    profile=debug
fi
cp "$target_dir/$profile/libmatrix_crypto.so" "$output"

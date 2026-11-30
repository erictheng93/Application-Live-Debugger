#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
out=target/acceptance/locations
mkdir -p "$out"
clang --target=x86_64-unknown-linux-musl -gdwarf-4 -c tests/locations/locations.S -o "$out/locations.o"
tests/acceptance/build-fixture.sh tests/locations/target.rs "$out/locations-fixture" 3 unwind \
    -C link-arg="$out/locations.o"

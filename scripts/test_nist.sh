#!/usr/bin/env bash
#
# Generate random data with the CryptoCore CSPRNG for NIST STS.
#
# Requirements:
#   - built libcryptocore_lib.a
#
# Usage:
#   ./scripts/gen_nist_data.sh [output_file]
#
# Default output: ./nist_test_data.bin (10 MB)
#
# Environment overrides:
#   BINARY_LIB   path to libcryptocore_lib.a
#   SIZE_MB      amount of random data in MB (default: 10)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

LIB="${BINARY_LIB:-$PROJECT_ROOT/build/Desktop-Debug/libcryptocore_lib.a}"
SIZE_MB="${SIZE_MB:-10}"
OUTPUT="${1:-$PROJECT_ROOT/nist_test_data.bin}"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---- Sanity ----
if [[ ! -f "$LIB" ]]; then
    echo "error: library not found: $LIB" >&2
    echo "build it first: cmake --build build" >&2
    exit 1
fi

if ! command -v g++ > /dev/null; then
    echo "error: g++ not found in PATH" >&2
    exit 1
fi

SIZE_BYTES=$(( SIZE_MB * 1024 * 1024 ))

# ---- Build generator ----
echo "==> Building the data generator"

cat > "$WORK/gen_test_data.cpp" <<'CPP'
#include "csprng.h"

#include <fstream>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    if (argc != 3) {
        std::cerr << "usage: gen_test_data <output_file> <size_bytes>\n";
        return 1;
    }

    const std::string path = argv[1];
    const std::size_t size = static_cast<std::size_t>(
        std::stoull(argv[2]));

    std::cout << "Generating " << size << " bytes...\n";
    const auto data = cryptocore::csprng::generate_random_bytes(size);

    std::ofstream out(path, std::ios::binary);
    if (!out) {
        std::cerr << "cannot open " << path << "\n";
        return 1;
    }
    out.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));

    std::cout << "Written to " << path << "\n";
    return 0;
}
CPP

g++ -std=c++20 \
    -I"$PROJECT_ROOT/src/crypto/csprng" \
    "$WORK/gen_test_data.cpp" \
    "$LIB" \
    -lcrypto \
    -o "$WORK/gen_test_data"

# ---- Generate data ----
echo "==> Generating ${SIZE_MB} MB of random data"
"$WORK/gen_test_data" "$OUTPUT" "$SIZE_BYTES"

echo
echo "==> Done"
echo "    output: $OUTPUT"

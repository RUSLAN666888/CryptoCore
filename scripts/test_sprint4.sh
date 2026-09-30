#!/usr/bin/env bash
#
# Acceptance tests for Sprint 4.
# Covers digest compatibility (TEST-3) and large-file handling (TEST-4).

set -euo pipefail

#SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
#PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BINARY="${BINARY:-./../build/Desktop-Debug/CryptoCore}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [[ ! -x "$BINARY" ]]; then
    echo "error: binary not found: $BINARY" >&2
    echo "build it first: cmake --build build" >&2
    exit 1
fi

printf 'Hello, CryptoCore! Sprint 4 test file.\n' > "$WORK/plain.txt"

# ============================================================
# TEST-3a: sha256 matches sha256sum
# ============================================================
echo "TEST-3a: sha256 matches sha256sum"

"$BINARY" dgst --algorithm sha256 --input "$WORK/plain.txt" > "$WORK/s256_ours.txt"
sha256sum "$WORK/plain.txt" > "$WORK/s256_sys.txt"

if diff -q "$WORK/s256_ours.txt" "$WORK/s256_sys.txt" > /dev/null; then
    echo "  PASS"
else
    echo "  FAIL"
    diff "$WORK/s256_ours.txt" "$WORK/s256_sys.txt"
    exit 1
fi

# ============================================================
# TEST-3b: sha3-256 matches openssl
# ============================================================
echo "TEST-3b: sha3-256 matches openssl"

"$BINARY" dgst --algorithm sha3-256 --input "$WORK/plain.txt" > "$WORK/s3_ours.txt"
openssl dgst -sha3-256 "$WORK/plain.txt" \
    | sed 's/^SHA3-256(\(.*\))= \(.*\)$/\2  \1/' > "$WORK/s3_sys.txt"

if diff -q "$WORK/s3_ours.txt" "$WORK/s3_sys.txt" > /dev/null; then
    echo "  PASS"
else
    echo "  FAIL"
    diff "$WORK/s3_ours.txt" "$WORK/s3_sys.txt"
    exit 1
fi

# ============================================================
# TEST-3c: empty file
# ============================================================
echo "TEST-3c: empty file"

: > "$WORK/empty.txt"

"$BINARY" dgst --algorithm sha256 --input "$WORK/empty.txt" > "$WORK/e_ours.txt"
sha256sum "$WORK/empty.txt" > "$WORK/e_sys.txt"

if diff -q "$WORK/e_ours.txt" "$WORK/e_sys.txt" > /dev/null; then
    echo "  PASS"
else
    echo "  FAIL"
    exit 1
fi

# ============================================================
# TEST-3d: --output writes the same content as stdout
# ============================================================
echo "TEST-3d: --output matches stdout"

"$BINARY" dgst --algorithm sha256 --input "$WORK/plain.txt" \
    --output "$WORK/out.txt"

if diff -q "$WORK/out.txt" "$WORK/s256_ours.txt" > /dev/null; then
    echo "  PASS"
else
    echo "  FAIL"
    exit 1
fi

# ============================================================
# TEST-4: large file (> 1 GB)
# ============================================================
echo "TEST-4: large file (1 GB, streaming)"

if [[ "${SKIP_LARGE:-0}" == "1" ]]; then
    echo "  SKIP (SKIP_LARGE=1)"
else
    LARGE="$WORK/large.bin"
    echo "  generating 1 GB of pseudo-random data..."
    head -c 1073741824 /dev/urandom > "$LARGE"

    echo "  hashing with CryptoCore..."
    "$BINARY" dgst --algorithm sha256 --input "$LARGE" > "$WORK/large_ours.txt"

    echo "  hashing with sha256sum..."
    sha256sum "$LARGE" > "$WORK/large_sys.txt"

    if diff -q "$WORK/large_ours.txt" "$WORK/large_sys.txt" > /dev/null; then
        echo "  PASS"
    else
        echo "  FAIL"
        diff "$WORK/large_ours.txt" "$WORK/large_sys.txt"
        exit 1
    fi

    # Cleanup the big file early to save disk.
    rm -f "$LARGE"
fi

echo
echo "All Sprint 4 acceptance tests passed."

#!/usr/bin/env bash
#
# Acceptance tests for Sprint 3.
# Covers key generation and decryption with the generated key.

set -euo pipefail

# ---- Configuration ----
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BINARY="${BINARY:-$PROJECT_ROOT/build/custom_kit_Debug/CryptoCore}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---- Sanity ----
if [[ ! -x "$BINARY" ]]; then
    echo "error: binary not found or not executable: $BINARY" >&2
    echo "build it first: cmake --build build" >&2
    exit 1
fi

# ---- Test file ----
printf 'Hello, CryptoCore! Sprint 3 test file.\n' > "$WORK/plain.txt"

# ============================================================
# TEST-1: key generation and decryption with the generated key
# ============================================================
echo "TEST-1: key generation and round-trip"

for mode in ecb cbc cfb ofb ctr; do
    # Encrypt without --key. The tool prints the key to stdout.
    OUTPUT=$("$BINARY" --algorithm aes --mode "$mode" --encrypt \
        --input "$WORK/plain.txt" \
        --output "$WORK/$mode.enc")

    # Extract the hex key from the output line.
    KEY=$(echo "$OUTPUT" | sed -n 's/.*Generated random key: \([0-9a-f]*\).*/\1/p')

    if [[ -z "$KEY" ]]; then
        echo "  [$mode] FAIL: no key in output" >&2
        echo "  output was: $OUTPUT" >&2
        exit 1
    fi

    if [[ ${#KEY} -ne 32 ]]; then
        echo "  [$mode] FAIL: key must be 32 hex chars (got ${#KEY})" >&2
        exit 1
    fi

    # Decrypt with the extracted key.
    "$BINARY" --algorithm aes --mode "$mode" --decrypt \
        --key "$KEY" \
        --input "$WORK/$mode.enc" \
        --output "$WORK/$mode.dec"

    if diff -q "$WORK/plain.txt" "$WORK/$mode.dec" > /dev/null; then
        echo "  [$mode] PASS"
    else
        echo "  [$mode] FAIL: decrypted differs from original" >&2
        exit 1
    fi
done

# ============================================================
# TEST-2: --key still required for decryption
# ============================================================
echo "TEST-2: --key is required for decryption"

if "$BINARY" --algorithm aes --mode cbc --decrypt \
        --input "$WORK/cbc.enc" \
        --output "$WORK/should_not_exist.dec" 2>/dev/null; then
    echo "  FAIL: decrypt without --key should have failed" >&2
    exit 1
fi

if [[ -e "$WORK/should_not_exist.dec" ]]; then
    echo "  FAIL: output file was created despite the error" >&2
    exit 1
fi

echo "  PASS"

# ============================================================
# TEST-3: generated key is not written to the output file
# ============================================================
echo "TEST-3: generated key is not stored in the output file"

OUTPUT=$("$BINARY" --algorithm aes --mode ctr --encrypt \
    --input "$WORK/plain.txt" \
    --output "$WORK/key_check.enc")

KEY=$(echo "$OUTPUT" | sed -n 's/.*Generated random key: \([0-9a-f]*\).*/\1/p')

# Convert the key to raw bytes and search for it in the ciphertext.
if xxd -r -p <<< "$KEY" | grep -q -F -f - "$WORK/key_check.enc"; then
    echo "  FAIL: the key appears in the ciphertext file" >&2
    exit 1
fi

echo "  PASS"

echo
echo "All Sprint 3 acceptance tests passed."
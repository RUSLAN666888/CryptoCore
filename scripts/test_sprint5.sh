#!/usr/bin/env bash
#
# Acceptance tests for Sprint 5.
# Covers RFC 4231 vectors, verify round-trip, tampering, key sizes,
# empty file, and large file (streaming).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

BINARY="${BINARY:-./../build/CryptoCore}"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ---- Sanity ----
if [[ -z "$BINARY" || ! -x "$BINARY" ]]; then
    echo "error: CryptoCore binary not found" >&2
    echo "set BINARY=/path/to/CryptoCore or build the project" >&2
    exit 1
fi

if ! command -v openssl > /dev/null; then
    echo "error: openssl not found in PATH" >&2
    exit 1
fi

echo "==> Binary: $BINARY"
echo

# ============================================================
# TEST-1: RFC 4231 case 1 (unit tests cover the rest)
# ============================================================
echo "TEST-1: HMAC-SHA256 RFC 4231 case 1"

KEY=0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b
EXPECTED="b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"

printf 'Hi There' > "$WORK/msg.bin"
"$BINARY" dgst --algorithm sha256 --hmac --key "$KEY" \
    --input "$WORK/msg.bin" > "$WORK/case1.txt"

if grep -q "$EXPECTED" "$WORK/case1.txt"; then
    echo "  PASS"
else
    echo "  FAIL"
    cat "$WORK/case1.txt"
    exit 1
fi

# ============================================================
# TEST-2: verify succeeds on our own HMAC
# ============================================================
echo "TEST-2: verify round-trip"

"$BINARY" dgst --algorithm sha256 --hmac --key "$KEY" \
    --input "$WORK/msg.bin" --verify "$WORK/case1.txt" > /dev/null
echo "  PASS"

# ============================================================
# TEST-3: tampered file fails verification
# ============================================================
echo "TEST-3: tampered file fails"

printf 'Hi There!' > "$WORK/tampered.bin"
if "$BINARY" dgst --algorithm sha256 --hmac --key "$KEY" \
        --input "$WORK/tampered.bin" --verify "$WORK/case1.txt" \
        > /dev/null 2>&1; then
    echo "  FAIL: verification succeeded on tampered file"
    exit 1
else
    echo "  PASS"
fi

# ============================================================
# TEST-4: wrong key fails verification
# ============================================================
echo "TEST-4: wrong key fails"

WRONG_KEY=ffffffffffffffffffffffffffffffffffffffff
if "$BINARY" dgst --algorithm sha256 --hmac --key "$WRONG_KEY" \
        --input "$WORK/msg.bin" --verify "$WORK/case1.txt" \
        > /dev/null 2>&1; then
    echo "  FAIL: verification succeeded with wrong key"
    exit 1
else
    echo "  PASS"
fi

# ============================================================
# TEST-5: key sizes (16, 64, 100 bytes)
# ============================================================
echo "TEST-5: key sizes"

for key_len in 16 64 100; do
    KEY_HEX=$(head -c "$key_len" /dev/urandom | xxd -p | tr -d '\n')

    "$BINARY" dgst --algorithm sha256 --hmac --key "$KEY_HEX" \
        --input "$WORK/msg.bin" > "$WORK/k${key_len}.txt"

    "$BINARY" dgst --algorithm sha256 --hmac --key "$KEY_HEX" \
        --input "$WORK/msg.bin" --verify "$WORK/k${key_len}.txt" \
        > /dev/null

    echo "  [${key_len} bytes] PASS"
done

# ============================================================
# TEST-6: empty file
# ============================================================
echo "TEST-6: empty file"

: > "$WORK/empty.bin"

KEY16=$(head -c 16 /dev/urandom | xxd -p | tr -d '\n')

"$BINARY" dgst --algorithm sha256 --hmac --key "$KEY16" \
    --input "$WORK/empty.bin" > "$WORK/empty.txt"

# Compare against openssl on the empty file.
EXPECTED_EMPTY=$(printf '' | openssl dgst -sha256 -mac HMAC \
    -macopt "hexkey:$KEY16" | awk '{print $2}')

if grep -q "$EXPECTED_EMPTY" "$WORK/empty.txt"; then
    echo "  PASS"
else
    echo "  FAIL"
    echo "  expected: $EXPECTED_EMPTY"
    cat "$WORK/empty.txt"
    exit 1
fi

# ============================================================
# TEST-7: large file (100 MB), streaming
# ============================================================
echo "TEST-7: large file (100 MB, streaming)"

LARGE="$WORK/large.bin"
head -c 1073741824 /dev/urandom > "$LARGE"

KEY_LARGE=$(head -c 32 /dev/urandom | xxd -p | tr -d '\n')

echo "  hashing with CryptoCore..."
"$BINARY" dgst --algorithm sha256 --hmac --key "$KEY_LARGE" \
    --input "$LARGE" > "$WORK/large_ours.txt"

echo "  hashing with openssl..."
openssl dgst -sha256 -mac HMAC -macopt "hexkey:$KEY_LARGE" "$LARGE" \
    | awk '{print $2"  '"$LARGE"'"}' > "$WORK/large_ossl.txt"

if diff -q "$WORK/large_ours.txt" "$WORK/large_ossl.txt" > /dev/null; then
    echo "  PASS"
else
    echo "  FAIL"
    diff "$WORK/large_ours.txt" "$WORK/large_ossl.txt"
    exit 1
fi

# ============================================================
# Extra: --output writes the same content as stdout
# ============================================================
echo "EXTRA: --output matches stdout"

"$BINARY" dgst --algorithm sha256 --hmac --key "$KEY" \
    --input "$WORK/msg.bin" --output "$WORK/out.txt"

if diff -q "$WORK/out.txt" "$WORK/case1.txt" > /dev/null; then
    echo "  PASS"
else
    echo "  FAIL"
    exit 1
fi

echo
echo "All Sprint 5 acceptance tests passed."

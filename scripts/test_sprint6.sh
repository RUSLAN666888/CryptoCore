#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BINARY="${BINARY:-$PROJECT_ROOT/build/CryptoCore}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [[ ! -x "$BINARY" ]]; then
    echo "error: binary not found: $BINARY" >&2
    exit 1
fi

KEY=00112233445566778899aabbccddeeff
AAD=aabbccddeeff

printf 'Hello, Sprint 6!' > "$WORK/plain.txt"

# ---- GCM round-trip ----
echo "TEST-1: GCM round-trip with AAD"
"$BINARY" --algorithm aes --mode gcm --encrypt \
    --key "$KEY" --aad "$AAD" \
    --input "$WORK/plain.txt" --output "$WORK/gcm.bin"

"$BINARY" --algorithm aes --mode gcm --decrypt \
    --key "$KEY" --aad "$AAD" \
    --input "$WORK/gcm.bin" --output "$WORK/gcm.dec"

diff -q "$WORK/plain.txt" "$WORK/gcm.dec" > /dev/null
echo "  PASS"

# ---- GCM format ----
echo "TEST-2: GCM format nonce(12) || ct || tag(16)"
SIZE=$(stat -c %s "$WORK/gcm.bin")
PLAIN=$(stat -c %s "$WORK/plain.txt")
if [[ "$SIZE" -ne $(( 12 + PLAIN + 16 )) ]]; then
    echo "  FAIL: expected $(( 12 + PLAIN + 16 )) bytes, got $SIZE"
    exit 1
fi
echo "  PASS"

# ---- GCM wrong AAD ----
echo "TEST-3: GCM wrong AAD fails, no output file"
if "$BINARY" --algorithm aes --mode gcm --decrypt \
    --key "$KEY" --aad "wrong" \
    --input "$WORK/gcm.bin" --output "$WORK/gcm_fail.txt" 2>/dev/null; then
    echo "  FAIL: decryption should have failed"
    exit 1
fi
if [[ -f "$WORK/gcm_fail.txt" ]]; then
    echo "  FAIL: output file should not exist"
    exit 1
fi
echo "  PASS"

# ---- GCM tampered ciphertext ----
echo "TEST-4: GCM tampered ciphertext fails"
cp "$WORK/gcm.bin" "$WORK/gcm_tampered.bin"
printf '\x01' | dd of="$WORK/gcm_tampered.bin" bs=1 seek=20 conv=notrunc 2>/dev/null
if "$BINARY" --algorithm aes --mode gcm --decrypt \
    --key "$KEY" --aad "$AAD" \
    --input "$WORK/gcm_tampered.bin" --output "$WORK/gcm_tampered.txt" 2>/dev/null; then
    echo "  FAIL: decryption should have failed"
    exit 1
fi
echo "  PASS"

# ---- GCM wrong key ----
echo "TEST-5: GCM wrong key fails"
if "$BINARY" --algorithm aes --mode gcm --decrypt \
    --key ffffffffffffffffffffffffffffffff --aad "$AAD" \
    --input "$WORK/gcm.bin" --output "$WORK/gcm_wrongkey.txt" 2>/dev/null; then
    echo "  FAIL: decryption should have failed"
    exit 1
fi
echo "  PASS"

# ---- ETM round-trip ----
echo "TEST-6: Encrypt-then-MAC round-trip"
"$BINARY" --algorithm aes --mode etm --encrypt \
    --key "$KEY" --aad "$AAD" \
    --input "$WORK/plain.txt" --output "$WORK/etm.bin"

"$BINARY" --algorithm aes --mode etm --decrypt \
    --key "$KEY" --aad "$AAD" \
    --input "$WORK/etm.bin" --output "$WORK/etm.dec"

diff -q "$WORK/plain.txt" "$WORK/etm.dec" > /dev/null
echo "  PASS"

# ---- ETM wrong AAD ----
echo "TEST-7: ETM wrong AAD fails, no output file"
if "$BINARY" --algorithm aes --mode etm --decrypt \
    --key "$KEY" --aad "wrong" \
    --input "$WORK/etm.bin" --output "$WORK/etm_fail.txt" 2>/dev/null; then
    echo "  FAIL: decryption should have failed"
    exit 1
fi
if [[ -f "$WORK/etm_fail.txt" ]]; then
    echo "  FAIL: output file should not exist"
    exit 1
fi
echo "  PASS"

# ---- ETM tampered tag ----
echo "TEST-8: ETM tampered tag fails"
cp "$WORK/etm.bin" "$WORK/etm_tampered.bin"
# Изменить последний байт (тег в конце).
SIZE=$(stat -c %s "$WORK/etm_tampered.bin")
printf '\x01' | dd of="$WORK/etm_tampered.bin" bs=1 seek=$((SIZE - 1)) conv=notrunc 2>/dev/null
if "$BINARY" --algorithm aes --mode etm --decrypt \
    --key "$KEY" --aad "$AAD" \
    --input "$WORK/etm_tampered.bin" --output "$WORK/etm_tampered.txt" 2>/dev/null; then
    echo "  FAIL: decryption should have failed"
    exit 1
fi
echo "  PASS"

echo
echo "All Sprint 6 acceptance tests passed."

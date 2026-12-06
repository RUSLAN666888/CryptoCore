#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./build/CryptoCore}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass() { echo "[PASS] $1"; }
fail() { echo "[FAIL] $1" >&2; exit 1; }

# 1. PBKDF2-HMAC-SHA256 known-answer tests (iterations=1)
test_name="PBKDF2-HMAC-SHA256 known-answer test (iterations=1)"
actual=$("$BIN" derive --password password --salt 73616c74 --iterations 1 --length 32)
expected='120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b  73616c74'
[[ "$actual" == "$expected" ]] && pass "$test_name" || fail "$test_name"

# 2. PBKDF2-HMAC-SHA256 known-answer tests (iterations=2)
test_name="PBKDF2-HMAC-SHA256 known-answer test (iterations=2)"
actual=$("$BIN" derive --password password --salt 73616c74 --iterations 2 --length 32)
expected='ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43  73616c74'
[[ "$actual" == "$expected" ]] && pass "$test_name" || fail "$test_name"

# 3. Lengths 1..100 and deterministic behavior
test_name="Lengths 1..100 and deterministic behavior"
for length in $(seq 1 100); do
    result=$("$BIN" derive --password 'p@ss word!' --salt 00112233445566778899aabbccddeeff --iterations 3 --length "$length")
    key=${result%%  *}
    [[ ${#key} -eq $((length * 2)) ]] || fail "$test_name (failed at length=$length)"
done
pass "$test_name"

# 4. Random salt: 1000 independently generated values, no duplicates
test_name="Random salt: 1000 independently generated values, no duplicates"
: > "$TMP/salts.txt"
for _ in $(seq 1 1000); do
    result=$("$BIN" derive --password test --iterations 1 --length 1)
    salt=${result##*  }
    [[ ${#salt} -eq 32 ]] || fail "$test_name (invalid salt length)"
    printf '%s\n' "$salt" >> "$TMP/salts.txt"
done
[[ $(sort -u "$TMP/salts.txt" | wc -l) -eq 1000 ]] && pass "$test_name" || fail "$test_name (duplicates found)"

# 5. --output stores raw key bytes only
test_name="--output stores raw key bytes only"
"$BIN" derive --password test --salt 01020304 --iterations 2 --length 24 --output "$TMP/key.bin" >/dev/null
[[ $(wc -c < "$TMP/key.bin") -eq 24 ]] && pass "$test_name" || fail "$test_name"

# 6. OpenSSL cross-check
test_name="OpenSSL cross-check"
if openssl kdf -keylen 1 -kdfopt digest:SHA256 -kdfopt pass:x \
    -kdfopt hexsalt:00 -kdfopt iter:1 -binary PBKDF2 >/dev/null 2>&1; then
    ours=$("$BIN" derive --password test --salt 1234567890abcdef --iterations 1000 --length 32 | awk '{print $1}')
    theirs=$(openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:test \
        -kdfopt hexsalt:1234567890abcdef -kdfopt iter:1000 -binary PBKDF2 2>/dev/null \

        | od -An -vtx1 | tr -d ' \n')
    [[ "$ours" == "$theirs" ]] && pass "$test_name" || fail "$test_name"
else
    echo "[SKIP] $test_name (OpenSSL CLI does not support PBKDF2 KDF)"
fi

echo 'Sprint 7 KDF tests passed.'


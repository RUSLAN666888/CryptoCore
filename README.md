# CryptoCore

CryptoCore — a minimalistic cryptographic provider written in C++.

Educational project implementing block cipher modes, hash functions,
MACs, and key derivation on top of OpenSSL. Includes both a static
library and a command-line utility.

## Dependencies

- C++20 compatible compiler (GCC 10+, Clang 10+)
- CMake 3.16+ (build system)
- OpenSSL 1.1.1+ (development package)
- Git

### Installing dependencies

**Ubuntu / Debian:**

```bash
sudo apt install build-essential cmake libssl-dev git
```

**Fedora:**

```bash
sudo dnf install gcc-c++ cmake openssl-devel git
```

**Arch / Manjaro:**

```bash
sudo pacman -S base-devel cmake openssl git
```

## Building

Two equivalent ways to build.

### With Make (recommended)

```bash
git clone https://github.com/RUSLAN666888/CryptoCore.git
cd CryptoCore
make
```

The binary is produced at `build/CryptoCore`.

### With CMake directly

```bash
git clone https://github.com/RUSLAN666888/CryptoCore.git
cd CryptoCore

cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

The binary is produced at `build/CryptoCore` (or
`build/<config>/CryptoCore` with a multi-config generator).

## Usage

CryptoCore has a main command for encryption/decryption and a `dgst`
subcommand for hashing.

### Encrypt a file (CBC mode, random IV)

```bash
./build/CryptoCore --algorithm aes --mode cbc --encrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input plaintext.txt \
    --output ciphertext.bin
```

A random IV is generated and written to the beginning of the output
file:

```
<16-byte IV><Ciphertext>
```

### Decrypt a file (CBC mode, IV from file)

```bash
./build/CryptoCore --algorithm aes --mode cbc --decrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input ciphertext.bin \
    --output plaintext.txt
```

The IV is read from the first 16 bytes of the input file.

### Decrypt a file produced by OpenSSL (IV passed on the command line)

```bash
./build/CryptoCore --algorithm aes --mode cbc --decrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --iv aabbccddeeff00112233445566778899 \
    --input ciphertext.bin \
    --output plaintext.txt
```

When `--iv` is given, the input file is treated as raw ciphertext
(no IV at the start), matching OpenSSL's format.

### Hash a file

```bash
./build/CryptoCore dgst --algorithm sha256 --input document.pdf
```

Output:

```
5d5b09f6...b0b5  document.pdf
```

Supported algorithms: `sha256` (from scratch, FIPS 180-4) and
`sha3-256` (via OpenSSL EVP). Write to a file with `--output`:

```bash
./build/CryptoCore dgst --algorithm sha3-256 \
    --input backup.tar --output backup.sha3
```

## Arguments

### Encryption / decryption

| Flag          | Description                                              |
|---------------|----------------------------------------------------------|
| `--algorithm` | Cipher algorithm. Currently only `aes`.                  |
| `--mode`      | Cipher mode: `ecb`, `cbc`, `cfb`, `ofb`, `ctr`.          |
| `--encrypt`   | Encrypt the input file.                                  |
| `--decrypt`   | Decrypt the input file.                                  |
| `--key`       | 16-byte AES-128 key as a 32-character hex string.        |
| `--iv`        | 16-byte IV as a 32-character hex string. Allowed only    |
|               | with `--decrypt` and only for `cbc`, `cfb`, `ofb`, `ctr`.|
| `--input`     | Path to the input file.                                  |
| `--output`    | Path to the output file. Optional; defaults to           |
|               | `<input>.enc` for encryption and `<input>.dec` for       |
|               | decryption.                                              |

Exactly one of `--encrypt` or `--decrypt` must be given.
`--algorithm`, `--mode`, and `--input` are required.
`--key` is required for decryption; for encryption it may be omitted,
in which case a random 16-byte key is generated and printed to stdout.

### dgst subcommand

| Flag          | Description                                              |
|---------------|----------------------------------------------------------|
| `--algorithm` | Hash algorithm: `sha256` or `sha3-256`.                  |
| `--input`     | Path to the input file.                                  |
| `--output`    | Optional path to write the digest to a file.             |

Output format: `<hash>  <input>\n`, matching `sha256sum` and similar
utilities.

## IV handling

**Encryption.** A random IV is generated via the CSPRNG and written
to the start of the output file. The `--iv` flag is rejected when
encrypting.

**Decryption.**

- If `--iv` is given, the input file is treated as raw ciphertext
  (OpenSSL layout). Use this when decrypting files created by
  `openssl enc`.
- If `--iv` is omitted, the IV is read from the first 16 bytes of the
  input file. Use this when decrypting files created by CryptoCore.

ECB does not use an IV and rejects `--iv`.

## Key handling

If `--key` is given, the tool uses it as-is. A weak-key heuristic warns
on stderr for keys that are all equal bytes, a sequential run, or a
repeating 4-byte pattern.

If `--key` is omitted during encryption, the tool generates a random
16-byte key via the CSPRNG, prints it to stdout, and uses it for
encryption:

```bash
./build/CryptoCore --algorithm aes --mode ctr --encrypt \
    --input plaintext.txt --output ciphertext.bin
> [INFO] Generated random key: 1a2b3c4d5e6f7890fedcba9876543210
```

The key is **not** written to the ciphertext file. Save it manually to
decrypt later. Decryption always requires `--key`.

## Hash algorithms

**SHA-256** is implemented from scratch following FIPS 180-4
(Merkle-Damgard construction, 512-bit blocks, 64 rounds). It supports
streaming: files are processed in chunks and memory use is independent
of file size.

**SHA3-256** is provided via OpenSSL EVP (`EVP_sha3_256`), as allowed
by HASH-3 of the course specification.

## Testing

### Round-trip test

```bash
echo "Hello, CryptoCore!" > plain.txt

./build/CryptoCore --algorithm aes --mode cbc --encrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input plain.txt --output plain.enc

./build/CryptoCore --algorithm aes --mode cbc --decrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input plain.enc --output plain.dec

diff plain.txt plain.dec
# No output — the files are identical.
```

Replace `cbc` with `ecb`, `cfb`, `ofb`, or `ctr` to test the other modes.

### OpenSSL compatibility — CryptoCore to OpenSSL

```bash
KEY=000102030405060708090a0b0c0d0e0f

./build/CryptoCore --algorithm aes --mode cbc --encrypt \
    --key $KEY --input plain.txt --output cipher.bin

dd if=cipher.bin of=iv.bin bs=16 count=1 2>/dev/null
dd if=cipher.bin of=ct.bin bs=16 skip=1 2>/dev/null
IV_HEX=$(xxd -p iv.bin | tr -d '\n')

openssl enc -aes-128-cbc -d -K $KEY -iv $IV_HEX \
    -in ct.bin -out plain.openssl.dec

diff plain.txt plain.openssl.dec
# No output — OpenSSL decrypted our ciphertext.
```

### OpenSSL compatibility — OpenSSL to CryptoCore

```bash
KEY=000102030405060708090a0b0c0d0e0f
IV=aabbccddeeff00112233445566778899

openssl enc -aes-128-cbc -K $KEY -iv $IV \
    -in plain.txt -out openssl.bin

./build/CryptoCore --algorithm aes --mode cbc --decrypt \
    --key $KEY --iv $IV \
    --input openssl.bin --output plain.ours.dec

diff plain.txt plain.ours.dec
# No output — we decrypted OpenSSL's ciphertext.
```

### Hash compatibility

```bash
./build/CryptoCore dgst --algorithm sha256 --input plain.txt
sha256sum plain.txt
# Both produce the same line.
```

### Automated acceptance tests

```bash
./scripts/test_sprint1.sh    # ECB round-trip and OpenSSL compatibility
./scripts/test_sprint2.sh    # CBC, CFB, OFB, CTR round-trip and OpenSSL
./scripts/test_sprint3.sh    # key generation and decryption
./scripts/test_sprint4.sh    # hashing and large-file streaming
```

Each script requires a built binary and `openssl` in `PATH`.

### NIST Statistical Test Suite

The CSPRNG is validated against the NIST STS. See
[docs/TESTING.md](docs/TESTING.md) for procedure and results.

### Unit tests

```bash
ctest --test-dir build --output-on-failure
```

Unit tests use GoogleTest, fetched automatically by CMake on the first
configure.

## Project layout

```
CryptoCore/
├── CMakeLists.txt              Top-level build configuration
├── Makefile                    Convenience wrapper around CMake
├── main.cpp                    CLI entry point and subcommand dispatch
├── src/
│   ├── cli/                    Argument parsing, run logic, dgst
│   ├── crypto/
│   │   ├── aes128/             AES-128 block primitive (OpenSSL wrapper)
│   │   ├── hash/
│   │   │   ├── sha256/         SHA-256 from scratch (FIPS 180-4)
│   │   │   ├── sha3_256/       SHA3-256 via OpenSSL EVP
│   │   │   └── hash_stream.*   Streaming file hashing
│   │   ├── modes/
│   │   │   ├── ecb/            ECB mode
│   │   │   ├── cbc/            CBC mode
│   │   │   ├── cfb/            CFB mode
│   │   │   ├── ofb/            OFB mode
│   │   │   ├── ctr/            CTR mode
│   │   │   └── padding/        PKCS#7 padding
│   │   └── utils/
│   │       ├── file_io/        Binary file I/O
│   │       └── hex/            Hex conversion
│   ├── csprng/                 Cryptographically secure random numbers
│   └── ...
├── tests/                      Unit tests (GoogleTest)
├── scripts/                    Acceptance test scripts
├── docs/                       Testing documentation
└── README.md
```

## Features

- AES-128 in ECB, CBC, CFB, OFB, and CTR modes
- PKCS#7 padding for block modes (ECB, CBC)
- Streaming encryption, decryption, and hashing
- Random IV generation via CSPRNG, written to the output file
- Optional key generation with weak-key warning
- SHA-256 implemented from scratch (FIPS 180-4)
- SHA3-256 via OpenSSL EVP
- `dgst` subcommand compatible with `sha256sum` / `openssl dgst`
- Unit tests with NIST vectors and OpenSSL compatibility tests
- NIST STS validation of the CSPRNG


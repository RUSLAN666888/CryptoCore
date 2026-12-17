"""Sprint 1: AES-128 ECB round-trip and OpenSSL interoperability."""
import argparse
import pathlib
import subprocess
import tempfile

from test_support import add_binary_argument, resolve_binary, run_cli, require_openssl, report

KEY = "000102030405060708090a0b0c0d0e0f"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_binary_argument(parser)
    args = parser.parse_args()
    binary = resolve_binary(args.binary)
    openssl = require_openssl()

    with tempfile.TemporaryDirectory(prefix="cryptocore-s1-") as tmp:
        work = pathlib.Path(tmp)
        plain = work / "plain.txt"
        cipher = work / "cipher.bin"
        decrypted = work / "decrypted.txt"
        ossl_cipher = work / "cipher.openssl.bin"
        plain.write_bytes(b"Hello, CryptoCore!\nThis is a test file for ECB mode.\n")

        run_cli(binary, "--algorithm", "aes", "--mode", "ecb", "--encrypt",
                "--key", KEY, "--input", str(plain), "--output", str(cipher))
        run_cli(binary, "--algorithm", "aes", "--mode", "ecb", "--decrypt",
                "--key", KEY, "--input", str(cipher), "--output", str(decrypted))
        assert decrypted.read_bytes() == plain.read_bytes(), "ECB round-trip mismatch"
        report("AES-128 ECB round-trip")

        subprocess.run(
            [openssl, "enc", "-aes-128-ecb", "-K", KEY, "-in", str(plain), "-out", str(ossl_cipher)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert cipher.read_bytes() == ossl_cipher.read_bytes(), "CryptoCore ciphertext differs from OpenSSL"
        report("AES-128 ECB OpenSSL compatibility")

    print("All Sprint 1 acceptance tests passed.")


if __name__ == "__main__":
    main()

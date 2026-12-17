"""Sprint 2: AES CBC/CFB/OFB/CTR round-trip and OpenSSL interoperability."""
import argparse
import pathlib
import subprocess
import tempfile

from test_support import add_binary_argument, resolve_binary, run_cli, require_openssl, report

KEY = "000102030405060708090a0b0c0d0e0f"
IV = "aabbccddeeff00112233445566778899"
MODES = ("cbc", "cfb", "ofb", "ctr")


def openssl_enc(openssl, mode, *args):
    subprocess.run(
        [openssl, "enc", f"-aes-128-{mode}", *map(str, args)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_binary_argument(parser)
    args = parser.parse_args()
    binary = resolve_binary(args.binary)
    openssl = require_openssl()

    with tempfile.TemporaryDirectory(prefix="cryptocore-s2-") as tmp:
        work = pathlib.Path(tmp)
        plain = work / "plain.txt"
        plain.write_bytes(b"Hello, CryptoCore!\nThis is a test file for Sprint 2.\n")

        for mode in MODES:
            enc, dec = work / f"{mode}.enc", work / f"{mode}.dec"
            run_cli(binary, "--algorithm", "aes", "--mode", mode, "--encrypt",
                    "--key", KEY, "--input", str(plain), "--output", str(enc))
            run_cli(binary, "--algorithm", "aes", "--mode", mode, "--decrypt",
                    "--key", KEY, "--input", str(enc), "--output", str(dec))
            assert dec.read_bytes() == plain.read_bytes(), f"{mode}: round-trip mismatch"
            report(f"{mode.upper()} round-trip")

        # CryptoCore stores its randomly generated IV as the first 16 bytes.
        for mode in MODES:
            enc = work / f"{mode}.enc"
            iv, ciphertext = work / f"{mode}.iv", work / f"{mode}.ct"
            run_cli(binary, "--algorithm", "aes", "--mode", mode, "--encrypt",
                    "--key", KEY, "--input", str(plain), "--output", str(enc))
            raw = enc.read_bytes()
            assert len(raw) >= 16, f"{mode}: encrypted output is shorter than IV"
            iv.write_bytes(raw[:16])
            ciphertext.write_bytes(raw[16:])
            openssl_iv = iv.read_bytes().hex()
            openssl_dec = work / f"{mode}.openssl.dec"
            openssl_enc(openssl, mode, "-d", "-K", KEY, "-iv", openssl_iv,
                        "-in", ciphertext, "-out", openssl_dec)
            assert openssl_dec.read_bytes() == plain.read_bytes(), f"{mode}: OpenSSL decrypt mismatch"
            report(f"CryptoCore -> OpenSSL ({mode.upper()})")

        # OpenSSL writes raw ciphertext; CryptoCore receives the IV explicitly.
        for mode in MODES:
            ossl_cipher = work / f"{mode}.openssl.enc"
            ours_dec = work / f"{mode}.ours.dec"
            openssl_enc(openssl, mode, "-K", KEY, "-iv", IV,
                        "-in", plain, "-out", ossl_cipher)
            run_cli(binary, "--algorithm", "aes", "--mode", mode, "--decrypt",
                    "--key", KEY, "--iv", IV, "--input", str(ossl_cipher),
                    "--output", str(ours_dec))
            assert ours_dec.read_bytes() == plain.read_bytes(), f"{mode}: CryptoCore decrypt mismatch"
            report(f"OpenSSL -> CryptoCore ({mode.upper()})")

    print("All Sprint 2 acceptance tests passed.")


if __name__ == "__main__":
    main()

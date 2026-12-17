"""Sprint 6: AES-GCM and Encrypt-then-MAC authenticated encryption."""
import argparse
import pathlib
import tempfile

from test_support import add_binary_argument, resolve_binary, run_cli, report

KEY = "00112233445566778899aabbccddeeff"
AAD = "aabbccddeeff"


def decrypt(binary, mode, key, aad, source, destination):
    return run_cli(binary, "--algorithm", "aes", "--mode", mode, "--decrypt",
                   "--key", key, "--aad", aad, "--input", str(source),
                   "--output", str(destination), check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_binary_argument(parser)
    args = parser.parse_args()
    binary = resolve_binary(args.binary)

    with tempfile.TemporaryDirectory(prefix="cryptocore-s6-") as tmp:
        work = pathlib.Path(tmp)
        plain = work / "plain.txt"
        plain.write_bytes(b"Hello, Sprint 6!")

        # GCM round-trip and binary layout: nonce(12) || ciphertext || tag(16).
        gcm = work / "gcm.bin"
        gcm_dec = work / "gcm.dec"
        run_cli(binary, "--algorithm", "aes", "--mode", "gcm", "--encrypt",
                "--key", KEY, "--aad", AAD, "--input", str(plain), "--output", str(gcm))
        run_cli(binary, "--algorithm", "aes", "--mode", "gcm", "--decrypt",
                "--key", KEY, "--aad", AAD, "--input", str(gcm), "--output", str(gcm_dec))
        assert gcm_dec.read_bytes() == plain.read_bytes(), "GCM round-trip mismatch"
        report("GCM round-trip with AAD")

        expected_size = 12 + plain.stat().st_size + 16
        assert gcm.stat().st_size == expected_size, (
            f"GCM format size mismatch: expected {expected_size}, got {gcm.stat().st_size}"
        )
        report("GCM nonce || ciphertext || tag format")

        bad_aad_out = work / "gcm_bad_aad.txt"
        result = decrypt(binary, "gcm", KEY, "wrong", gcm, bad_aad_out)
        assert result.returncode != 0 and not bad_aad_out.exists(), "GCM accepted wrong AAD or created output"
        report("GCM rejects wrong AAD")

        tampered = work / "gcm_tampered.bin"
        data = bytearray(gcm.read_bytes())
        data[20] ^= 0x01
        tampered.write_bytes(data)
        result = decrypt(binary, "gcm", KEY, AAD, tampered, work / "gcm_tampered.txt")
        assert result.returncode != 0, "GCM accepted tampered ciphertext"
        report("GCM rejects tampered ciphertext")

        result = decrypt(binary, "gcm", "ff" * 16, AAD, gcm, work / "gcm_wrong_key.txt")
        assert result.returncode != 0, "GCM accepted wrong key"
        report("GCM rejects wrong key")

        # Encrypt-then-MAC round-trip and negative authentication cases.
        etm = work / "etm.bin"
        etm_dec = work / "etm.dec"
        run_cli(binary, "--algorithm", "aes", "--mode", "etm", "--encrypt",
                "--key", KEY, "--aad", AAD, "--input", str(plain), "--output", str(etm))
        run_cli(binary, "--algorithm", "aes", "--mode", "etm", "--decrypt",
                "--key", KEY, "--aad", AAD, "--input", str(etm), "--output", str(etm_dec))
        assert etm_dec.read_bytes() == plain.read_bytes(), "ETM round-trip mismatch"
        report("Encrypt-then-MAC round-trip")

        bad_aad_out = work / "etm_bad_aad.txt"
        result = decrypt(binary, "etm", KEY, "wrong", etm, bad_aad_out)
        assert result.returncode != 0 and not bad_aad_out.exists(), "ETM accepted wrong AAD or created output"
        report("ETM rejects wrong AAD")

        etm_tampered = bytearray(etm.read_bytes())
        etm_tampered[-1] ^= 0x01
        tampered_etm = work / "etm_tampered.bin"
        tampered_etm.write_bytes(etm_tampered)
        result = decrypt(binary, "etm", KEY, AAD, tampered_etm, work / "etm_tampered.txt")
        assert result.returncode != 0, "ETM accepted tampered tag"
        report("ETM rejects tampered tag")

    print("All Sprint 6 acceptance tests passed.")


if __name__ == "__main__":
    main()

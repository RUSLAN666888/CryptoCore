"""Sprint 3: generated AES key handling."""
import argparse
import pathlib
import re
import tempfile

from test_support import add_binary_argument, resolve_binary, run_cli, report


def generated_key(output: bytes) -> str:
    text = output.decode(errors="replace")
    match = re.search(r"Generated random key:\s*([0-9a-fA-F]+)", text)
    if not match:
        raise AssertionError(f"No generated key in CLI output: {text}")
    key = match.group(1)
    if len(key) != 32:
        raise AssertionError(f"Expected a 32-character AES-128 key, got {len(key)}")
    return key


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_binary_argument(parser)
    args = parser.parse_args()
    binary = resolve_binary(args.binary)

    with tempfile.TemporaryDirectory(prefix="cryptocore-s3-") as tmp:
        work = pathlib.Path(tmp)
        plain = work / "plain.txt"
        plain.write_bytes(b"Hello, CryptoCore! Sprint 3 test file.\n")

        for mode in ("ecb", "cbc", "cfb", "ofb", "ctr"):
            encrypted = work / f"{mode}.enc"
            decrypted = work / f"{mode}.dec"
            result = run_cli(binary, "--algorithm", "aes", "--mode", mode, "--encrypt",
                             "--input", str(plain), "--output", str(encrypted))
            key = generated_key(result.stdout)
            run_cli(binary, "--algorithm", "aes", "--mode", mode, "--decrypt",
                    "--key", key, "--input", str(encrypted), "--output", str(decrypted))
            assert decrypted.read_bytes() == plain.read_bytes(), f"{mode}: generated-key round-trip mismatch"
            report(f"{mode.upper()} generated-key round-trip")

        missing_key_output = work / "should_not_exist.dec"
        result = run_cli(binary, "--algorithm", "aes", "--mode", "cbc", "--decrypt",
                         "--input", str(work / "cbc.enc"), "--output", str(missing_key_output),
                         check=False)
        assert result.returncode != 0, "Decryption without --key unexpectedly succeeded"
        assert not missing_key_output.exists(), "Output created despite missing --key"
        report("--key required for decryption")

        encrypted = work / "key_check.enc"
        result = run_cli(binary, "--algorithm", "aes", "--mode", "ctr", "--encrypt",
                         "--input", str(plain), "--output", str(encrypted))
        key = bytes.fromhex(generated_key(result.stdout))
        assert key not in encrypted.read_bytes(), "Generated key appears in ciphertext file"
        report("Generated key is not stored in ciphertext")

    print("All Sprint 3 acceptance tests passed.")


if __name__ == "__main__":
    main()

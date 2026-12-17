"""Sprint 5: HMAC-SHA256 RFC 4231, verification, key sizes and streaming."""
import argparse
import hashlib
import hmac
import pathlib
import secrets
import tempfile

from test_support import add_binary_argument, resolve_binary, run_cli, report

KEY = bytes.fromhex("0b" * 20)
EXPECTED = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"


def hmac_cli(binary, key_hex, input_path, output_path=None):
    args = ["dgst", "--algorithm", "sha256", "--hmac", "--key", key_hex,
            "--input", str(input_path)]
    if output_path is not None:
        args += ["--output", str(output_path)]
    return run_cli(binary, *args).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_binary_argument(parser)
    parser.add_argument("--large-size-mb", type=int, default=100,
                        help="Size of streaming test file in MiB (default: 100; use 0 to skip).")
    args = parser.parse_args()
    binary = resolve_binary(args.binary)

    with tempfile.TemporaryDirectory(prefix="cryptocore-s5-") as tmp:
        work = pathlib.Path(tmp)
        message = work / "msg.bin"
        message.write_bytes(b"Hi There")

        result_file = work / "case1.txt"
        hmac_cli(binary, KEY.hex(), message, result_file)

        output = result_file.read_text().strip()
        assert EXPECTED in output, f"RFC 4231 vector mismatch: {output!r}"
        report("RFC 4231 HMAC-SHA256 case 1")

        verify = run_cli(binary, "dgst", "--algorithm", "sha256", "--hmac",
                         "--key", KEY.hex(), "--input", str(message),
                         "--verify", str(result_file), check=False)
        assert verify.returncode == 0, "Verification of generated HMAC failed"
        report("HMAC verify round-trip")

        tampered = work / "tampered.bin"
        tampered.write_bytes(b"Hi There!")
        verify = run_cli(binary, "dgst", "--algorithm", "sha256", "--hmac",
                         "--key", KEY.hex(), "--input", str(tampered),
                         "--verify", str(result_file), check=False)
        assert verify.returncode != 0, "Tampered message passed verification"
        report("Tampered message rejected")

        wrong_key = "ff" * 20
        verify = run_cli(binary, "dgst", "--algorithm", "sha256", "--hmac",
                         "--key", wrong_key, "--input", str(message),
                         "--verify", str(result_file), check=False)
        assert verify.returncode != 0, "Wrong key passed verification"
        report("Wrong key rejected")

        for key_len in (16, 64, 100):
            key = secrets.token_bytes(key_len).hex()
            generated = work / f"k{key_len}.txt"
            hmac_cli(binary, key, message, generated)
            verify = run_cli(binary, "dgst", "--algorithm", "sha256", "--hmac",
                             "--key", key, "--input", str(message),
                             "--verify", str(generated), check=False)
            assert verify.returncode == 0, f"HMAC verification failed for {key_len}-byte key"
            report(f"HMAC key size {key_len} bytes")

        empty = work / "empty.bin"
        empty.write_bytes(b"")
        empty_key = secrets.token_bytes(16).hex()
        empty_result = hmac_cli(binary, empty_key, empty).decode(errors="replace")
        expected_empty = hmac.new(bytes.fromhex(empty_key), b"", hashlib.sha256).hexdigest()
        assert expected_empty in empty_result, "HMAC of empty file differs from Python hmac"
        report("HMAC empty file")

        if args.large_size_mb:
            if args.large_size_mb < 1:
                raise SystemExit("--large-size-mb must be >= 1 or 0")
            large = work / "large.bin"
            key = secrets.token_bytes(32)
            digest = hmac.new(key, digestmod=hashlib.sha256)
            remaining = args.large_size_mb * 1024 * 1024
            with large.open("wb") as stream:
                while remaining:
                    chunk = secrets.token_bytes(min(1024 * 1024, remaining))
                    stream.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
            actual_output = hmac_cli(binary, key.hex(), large).decode(errors="replace")
            assert digest.hexdigest() in actual_output, "Large-file HMAC differs from Python hmac"
            report(f"HMAC streaming ({args.large_size_mb} MiB)")
        else:
            print("[SKIP] Large-file streaming test")

        saved = work / "saved.txt"
        hmac_cli(binary, KEY.hex(), message, saved)

        expected = hmac.new(KEY, message.read_bytes(), hashlib.sha256).hexdigest()
        actual = saved.read_text().strip()

        assert expected in actual, "--output contains incorrect HMAC"
        report("--output writes correct HMAC")

    print("All Sprint 5 acceptance tests passed.")


if __name__ == "__main__":
    main()

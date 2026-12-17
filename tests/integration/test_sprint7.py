"""Sprint 7: PBKDF2-HMAC-SHA256 known-answer and parameter tests."""
import argparse
import hashlib
import pathlib
import re
import secrets
import tempfile

from test_support import add_binary_argument, resolve_binary, run_cli, report


def derive(binary, password, salt, iterations, length, output=None):
    args = ["derive", "--password", password]
    if salt is not None:
        args += ["--salt", salt]
    args += ["--iterations", str(iterations), "--length", str(length)]
    if output is not None:
        args += ["--output", str(output)]
    return run_cli(binary, *args)


def output_key(stdout):
    text = stdout.decode(errors="replace").strip()
    match = re.search(r"^([0-9a-fA-F]+)(?:\s|$)", text)
    if not match:
        raise AssertionError(f"Could not parse derived key from output: {text!r}")
    return match.group(1).lower()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_binary_argument(parser)
    args = parser.parse_args()
    binary = resolve_binary(args.binary)

    known = [
        (1, "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"),
        (2, "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"),
    ]
    for iterations, expected in known:
        actual = output_key(derive(binary, "password", "73616c74", iterations, 32).stdout)
        assert actual == expected, f"PBKDF2 known-answer mismatch for iterations={iterations}"
        report(f"PBKDF2-HMAC-SHA256 known-answer (iterations={iterations})")

    for length in range(1, 101):
        salt = "00112233445566778899aabbccddeeff"
        result1 = output_key(derive(binary, "p@ss word!", salt, 3, length).stdout)
        result2 = output_key(derive(binary, "p@ss word!", salt, 3, length).stdout)
        assert len(result1) == length * 2, f"Wrong output length at {length}"
        assert result1 == result2, f"Non-deterministic output at length {length}"
        expected = hashlib.pbkdf2_hmac("sha256", b"p@ss word!", bytes.fromhex(salt), 3, length).hex()
        assert result1 == expected, f"Python PBKDF2 cross-check failed at length {length}"
    report("Output lengths 1..100, determinism and hashlib cross-check")

    salts = set()
    for _ in range(1000):
        result = derive(binary, "test", None, 1, 1).stdout.decode(errors="replace")
        match = re.search(r"\b([0-9a-fA-F]{32})\b", result)
        assert match, f"Could not find 16-byte random salt in output: {result!r}"
        salts.add(match.group(1).lower())
    assert len(salts) == 1000, f"Expected 1000 unique salts, got {len(salts)}"
    report("1000 random salts are unique and correctly sized")

    with tempfile.TemporaryDirectory(prefix="cryptocore-s7-") as tmp:
        output = pathlib.Path(tmp) / "key.bin"
        derive(binary, "test", "01020304", 2, 24, output)
        assert output.is_file() and output.stat().st_size == 24, "--output did not write exactly 24 raw key bytes"
        report("--output stores raw key bytes only")

    print("All Sprint 7 acceptance tests passed.")


if __name__ == "__main__":
    main()

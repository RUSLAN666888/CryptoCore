"""Sprint 4: SHA-256/SHA3-256 compatibility and large-file streaming."""
import argparse
import hashlib
import pathlib
import tempfile

from test_support import add_binary_argument, resolve_binary, run_cli, report


def cli_digest(binary, algorithm, path, output=None):
    args = ["dgst", "--algorithm", algorithm, "--input", str(path)]
    if output is not None:
        args += ["--output", str(output)]
    result = run_cli(binary, *args)
    return result.stdout.decode(errors="replace")


def expected_sha_line(algorithm, path):
    digest = hashlib.new(algorithm)
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"{digest.hexdigest()}  {path}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    add_binary_argument(parser)
    parser.add_argument("--large-size-mb", type=int, default=0,
                        help="Generate and test a large file of this size; 0 skips the optional 1-GiB test.")
    args = parser.parse_args()
    binary = resolve_binary(args.binary)

    with tempfile.TemporaryDirectory(prefix="cryptocore-s4-") as tmp:
        work = pathlib.Path(tmp)
        plain = work / "plain.txt"
        plain.write_bytes(b"Hello, CryptoCore! Sprint 4 test file.\n")

        for algorithm in ("sha256", "sha3-256"):
            output = cli_digest(binary, algorithm, plain)
            expected = expected_sha_line(algorithm, plain)
            assert output.strip() == expected, f"{algorithm}: expected {expected!r}, got {output.strip()!r}"
            report(f"{algorithm} digest matches Python hashlib")

        empty = work / "empty.txt"
        empty.write_bytes(b"")
        output = cli_digest(binary, "sha256", empty)
        assert output.strip() == expected_sha_line("sha256", empty)
        report("SHA-256 empty file")

        output_file = work / "out.txt"
        cli_digest(binary, "sha256", plain, output_file)

        expected = expected_sha_line("sha256", plain)
        actual = output_file.read_text().strip()

        assert actual == expected, (
            f"--output mismatch: expected {expected!r}, got {actual!r}"
        )

        report("--output writes correct SHA-256 digest")

        if args.large_size_mb:
            if args.large_size_mb < 1:
                raise SystemExit("--large-size-mb must be >= 1 or 0")
            large = work / "large.bin"
            with large.open("wb") as stream:
                remaining = args.large_size_mb * 1024 * 1024
                while remaining:
                    chunk = __import__("secrets").token_bytes(min(1024 * 1024, remaining))
                    stream.write(chunk)
                    remaining -= len(chunk)
            actual = cli_digest(binary, "sha256", large).strip().split()[0]
            expected = expected_sha_line("sha256", large).split()[0]
            assert actual == expected, "Large-file SHA-256 mismatch"
            report(f"SHA-256 streaming ({args.large_size_mb} MiB)")
        else:
            print("[SKIP] Optional large-file test (pass --large-size-mb 1024 to run 1-GiB test)")

    print("All Sprint 4 acceptance tests passed.")


if __name__ == "__main__":
    main()

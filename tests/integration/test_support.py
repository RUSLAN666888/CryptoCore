"""Shared helpers for CryptoCore command-line acceptance tests."""
from __future__ import annotations

import argparse
import os
import pathlib
import subprocess
import sys


def add_binary_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--binary",
        default=os.environ.get("CRYPTOCORE_BIN") or os.environ.get("BINARY"),
        help="Path to CryptoCore executable (or set CRYPTOCORE_BIN).",
    )


def resolve_binary(value: str | None) -> pathlib.Path:
    if not value:
        raise SystemExit(
            "CryptoCore executable not specified. Pass --binary PATH "
            "or set CRYPTOCORE_BIN."
        )
    path = pathlib.Path(value).expanduser().resolve()
    if not path.is_file():
        raise SystemExit(f"CryptoCore executable not found: {path}")
    return path


def run_cli(binary: pathlib.Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(
        [str(binary), *map(str, args)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=False,
    )
    if check and result.returncode != 0:
        stderr = result.stderr.decode(errors="replace")
        stdout = result.stdout.decode(errors="replace")
        raise AssertionError(
            f"CryptoCore command failed ({result.returncode}): "
            f"{' '.join(map(str, args))}\nstdout: {stdout}\nstderr: {stderr}"
        )
    return result


def require_openssl() -> str:
    import shutil
    executable = os.environ.get("OPENSSL") or shutil.which("openssl")
    if not executable:
        raise SystemExit(
            "OpenSSL CLI was not found in PATH. Install OpenSSL command-line "
            "tools or add their directory to PATH."
        )
    return executable


def report(name: str) -> None:
    print(f"[PASS] {name}")

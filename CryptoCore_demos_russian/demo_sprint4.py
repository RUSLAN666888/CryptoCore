
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib

from common import *


def digest_from_output(output):
    for line in output.splitlines():
        parts = line.strip().split()

        if not parts:
            continue

        token = parts[0]

        if (
            len(token) in (64, 96)
            and all(
                char in "0123456789abcdefABCDEF"
                for char in token
            )
        ):
            return token.lower()

    raise RuntimeError(
        "Не удалось извлечь хеш из вывода CryptoCore."
    )


def demo():
    binary = get_binary()

    with TemporaryDirectory(prefix="cryptocore-demo-") as tmp:
        work = Path(tmp)

        source = work / "report.txt"
        output_file = work / "sha256.txt"

        content = "Демонстрация вычисления хешей CryptoCore.\n".encode("utf-8")
        source.write_bytes(content)

        banner(
            4,
            "Проверка целостности с помощью SHA-256 и SHA3-256"
        )

        section(1, "Вычисление SHA-256 и SHA3-256 для report.txt")
        show_text_file(source, "Файл для хеширования")

        algorithms = (
            (
                "sha256",
                hashlib.sha256(content).hexdigest(),
            ),
            (
                "sha3-256",
                hashlib.sha3_256(content).hexdigest(),
            ),
        )

        for algorithm, expected in algorithms:
            result = run_cli(
                binary,
                "dgst",
                "--algorithm", algorithm,
                "--input", source,
            )

            actual = digest_from_output(result.stdout)
            info(f"Алгоритм: {algorithm.upper()}")
            info(f"Файл: {source.name}")
            info(f"Хеш: {actual}")

            if actual != expected:
                raise RuntimeError(
                    f"{algorithm} does not match Python hashlib."
                )

            success(
                f"{algorithm.upper()} совпадает с независимым Python hashlib."
            )

        section(2, "Сохранение SHA-256 в отдельный файл через --output")

        run_cli(
            binary,
            "dgst",
            "--algorithm", "sha256",
            "--input", source,
            "--output", output_file,
        )

        if not output_file.is_file():
            raise RuntimeError(
                "Файл с хешем не был создан."
            )

        stored = (
            output_file.read_text(encoding="utf-8")
            .strip()
            .split()[0]
            .lower()
        )

        expected = hashlib.sha256(content).hexdigest()

        if stored != expected:
            raise RuntimeError(
                "Хеш, сохранённый в файл, неверен."
            )

        success("Файл с SHA-256 содержит ожидаемый хеш.")

        info(
            output_file.read_text(encoding="utf-8").strip()
        )

        section(3, "Хеширование пустого файла")

        empty = work / "empty.bin"
        empty.write_bytes(b"")

        result = run_cli(
            binary,
            "dgst",
            "--algorithm", "sha256",
            "--input", empty,
        )

        actual = digest_from_output(result.stdout)
        expected = hashlib.sha256(b"").hexdigest()

        if actual != expected:
            raise RuntimeError(
                "Хеш пустого файла не совпадает с ожидаемым."
            )

        success(
            "SHA-256 пустого файла вычислен корректно."
        )

        finish(
            "Спринт 4: SHA-256 и SHA3-256 работают корректно."
        )


if __name__ == "__main__":
    main_guard(demo)


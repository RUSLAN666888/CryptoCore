
from pathlib import Path
from tempfile import TemporaryDirectory

from common import *


def test_mode(binary, work, mode, content, key, aad):
    source = work / f"{mode}.txt"
    encrypted = work / f"{mode}.enc"
    restored = work / f"{mode}.dec"
    bad_output = work / f"{mode}.bad.dec"

    source.write_bytes(content)
    show_text_file(source, f"Исходный файл ({mode.upper()})")

    run_cli(
        binary,
        "--algorithm", "aes",
        "--mode", mode,
        "--encrypt",
        "--key", key,
        "--input", source,
        "--output", encrypted,
        "--aad", aad,
    )

    run_cli(
        binary,
        "--algorithm", "aes",
        "--mode", mode,
        "--decrypt",
        "--key", key,
        "--input", encrypted,
        "--output", restored,
        "--aad", aad,
    )

    if restored.read_bytes() != content:
        raise RuntimeError(
            f"{mode.upper()} round-trip mismatch."
        )

    success(f"{mode.upper()}: данные восстановлены, аутентификация пройдена.")
    show_binary_file(encrypted, f"Зашифрованный контейнер {mode.upper()}")
    show_text_file(restored, f"Восстановленный файл ({mode.upper()})")

    bad = run_cli(
        binary,
        "--algorithm", "aes",
        "--mode", mode,
        "--decrypt",
        "--key", key,
        "--input", encrypted,
        "--output", bad_output,
        "--aad", "deadbeef",
        check=False,
    )

    if bad.returncode == 0 or bad_output.exists():
        raise RuntimeError(
            f"{mode.upper()} accepted incorrect AAD "
            "или создал файл с открытым текстом."
        )

    success(
        "Неверные дополнительные данные AAD отклонены; "
        "файл с открытым текстом не создан."
    )


def demo():
    binary = get_binary()

    key = "00112233445566778899aabbccddeeff"
    aad = "a1a2a3a4a5a6a7a8"

    content = (
        "Аутентифицированное шифрование защищает "
        "данные от чтения и незаметного изменения.\n"
    ).encode("utf-8")

    with TemporaryDirectory(prefix="cryptocore-demo-") as tmp:
        work = Path(tmp)

        banner(
            6,
            "Аутентифицированное шифрование AES-GCM и Encrypt-then-MAC"
        )

        section(1, "Шифрование и расшифрование AES-GCM с AAD")

        test_mode(
            binary,
            work,
            "gcm",
            content,
            key,
            aad,
        )

        section(2, "Проверка отклонения неверного AAD в GCM")

        section(3, "Шифрование и расшифрование ETM с AAD")

        test_mode(
            binary,
            work,
            "etm",
            content,
            key,
            aad,
        )

        section(4, "Проверка отклонения неверного AAD в ETM")

        finish(
            "Спринт 6: GCM и Encrypt-then-MAC обнаруживают подмену данных."
        )


if __name__ == "__main__":
    main_guard(demo)

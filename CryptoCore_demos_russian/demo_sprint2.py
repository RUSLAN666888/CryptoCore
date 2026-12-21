
from pathlib import Path
from tempfile import TemporaryDirectory

from common import *


def demo():
    binary = get_binary()

    content = (
        "CryptoCore поддерживает несколько режимов блочного шифрования AES.\n".encode("utf-8") +
        "Для каждого режима при шифровании используется новый случайный IV.\n".encode("utf-8")
    )

    key = "00112233445566778899aabbccddeeff"
    modes = ("cbc", "cfb", "ofb", "ctr")

    with TemporaryDirectory(prefix="cryptocore-demo-") as tmp:
        work = Path(tmp)

        source = work / "message.txt"
        source.write_bytes(content)

        banner(2, "AES-128 — режимы CBC, CFB, OFB и CTR")

        section(1, "Исходный файл")
        show_text_file(source, "Исходный файл")

        section(2, "Проверка четырех режимов шифрования")

        for mode in modes:
            encrypted = work / f"message.{mode}"
            restored = work / f"restored.{mode}.txt"

            print(f"\n  --- РЕЖИМ {mode.upper()} ---")

            run_cli(
                binary,
                "--algorithm", "aes",
                "--mode", mode,
                "--encrypt",
                "--key", key,
                "--input", source,
                "--output", encrypted,
            )

            show_binary_file(encrypted, f"Контейнер {mode.upper()}")

            run_cli(
                binary,
                "--algorithm", "aes",
                "--mode", mode,
                "--decrypt",
                "--key", key,
                "--input", encrypted,
                "--output", restored,
            )

            if restored.read_bytes() != content:
                raise RuntimeError(
                    f"После расшифрования в режиме {mode.upper()} данные не совпадают."
                )

            success(f"{mode.upper()}: расшифрование успешно, данные совпадают.")
            show_text_file(restored, f"Восстановленный файл ({mode.upper()})")

        finish(
            "Спринт 2: все четыре режима прошли проверку round-trip."
        )


if __name__ == "__main__":
    main_guard(demo)


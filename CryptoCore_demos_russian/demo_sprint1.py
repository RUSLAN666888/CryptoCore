
from pathlib import Path
from tempfile import TemporaryDirectory

from common import *


def demo():
    binary = get_binary()

    with TemporaryDirectory(prefix="cryptocore-demo-") as tmp:
        work = Path(tmp)

        source = work / "message.txt"
        encrypted = work / "message.ecb"
        restored = work / "restored.txt"

        content = (
            "Привет, CryptoCore!\n".encode("utf-8") +
            "Демонстрация AES-128 ECB.\n".encode("utf-8")
        )

        key = "000102030405060708090a0b0c0d0e0f"

        source.write_bytes(content)

        banner(1, "AES-128 — шифрование и расшифрование в режиме ECB")

        section(1, "Исходный файл")
        show_text_file(source, "Исходный файл")

        print(f"  {content.decode('utf-8')!r}")
        info(f"Файл: {source.name} — {len(content)} байт")

        section(2, "Шифрование AES-128 в режиме ECB")

        run_cli(
            binary,
            "--algorithm", "aes",
            "--mode", "ecb",
            "--encrypt",
            "--key", key,
            "--input", source,
            "--output", encrypted,
        )

        if not encrypted.is_file():
            raise RuntimeError("Зашифрованный файл не был создан.")

        success("Зашифрованный файл создан.")
        show_binary_file(encrypted)

        info(
            f"Файл: {encrypted.name} — "
            f"{encrypted.stat().st_size} байт"
        )

        section(3, "Расшифрование тем же ключом")

        run_cli(
            binary,
            "--algorithm", "aes",
            "--mode", "ecb",
            "--decrypt",
            "--key", key,
            "--input", encrypted,
            "--output", restored,
        )

        if restored.read_bytes() != content:
            raise RuntimeError("После расшифрования содержимое не совпадает с исходным.")

        success("Проверка пройдена: исходные данные восстановлены.")
        show_text_file(restored, "Восстановленный файл")

        info(
            f"Файл: {restored.name} — "
            f"{restored.stat().st_size} байт"
        )

        finish("Спринт 1: AES-128 ECB работает корректно.")


if __name__ == "__main__":
    main_guard(demo)


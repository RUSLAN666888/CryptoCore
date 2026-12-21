
from pathlib import Path
from tempfile import TemporaryDirectory
import re

from common import *


def demo():
    binary = get_binary()

    with TemporaryDirectory(prefix="cryptocore-demo-") as tmp:
        work = Path(tmp)

        source = work / "message.txt"
        encrypted = work / "message.enc"
        restored = work / "restored.txt"

        content = (
            "Автоматическое создание ключа AES-128 с помощью криптографического генератора.\n".encode("utf-8")
        )

        source.write_bytes(content)

        banner(
            3,
            "Автоматическое создание ключа AES-128"
        )

        section(1, "Шифрование без параметра --key")
        show_text_file(source, "Исходный файл")

        result = run_cli(
            binary,
            "--algorithm", "aes",
            "--mode", "ctr",
            "--encrypt",
            "--input", source,
            "--output", encrypted,
        )

        match = re.search(
            r"(?:Generated random key:|Сгенерированный случайный ключ:)\s*([0-9a-fA-F]{32})",
            result.stdout,
            re.IGNORECASE,
        )

        if not match:
            raise RuntimeError(
                "Не удалось извлечь созданный ключ из вывода программы. "
                "Проверьте фактический формат вывода ключа CryptoCore."
            )

        key = match.group(1).lower()

        success("CryptoCore создал 128-битный ключ.")

        info(f"Созданный ключ (HEX): {key}")

        info(
            "Ключ выводится пользователю и не "
            "сохраняется внутри зашифрованных данных."
        )

        section(2, "Проверка зашифрованного файла")

        show_binary_file(encrypted)
        ciphertext = encrypted.read_bytes()

        key_bytes = bytes.fromhex(key)

        if (
            key_bytes in ciphertext
            or key.encode("ascii") in ciphertext
        ):
            warning(
                "Последовательность ключа обнаружена в зашифрованных данных."
            )
        else:
            success(
                "Ключ не найден в зашифрованных данных ни в исходном, ни в HEX-виде "
                "."
            )

        section(3, "Расшифрование с сохраненным ключом")

        run_cli(
            binary,
            "--algorithm", "aes",
            "--mode", "ctr",
            "--decrypt",
            "--key", key,
            "--input", encrypted,
            "--output", restored,
        )

        if restored.read_bytes() != content:
            raise RuntimeError(
                "Расшифрованные данные не совпадают с исходными."
            )

        success("Расшифрование прошло успешно.")
        show_text_file(restored, "Восстановленный файл")

        finish(
            "Спринт 3: генерация ключа и расшифрование выполнены."
        )


if __name__ == "__main__":
    main_guard(demo)

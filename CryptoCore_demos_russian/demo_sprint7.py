
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import re

from common import *


def parse_derived_output(output):
    match = re.search(
        r"(?im)^\s*([0-9a-f]{64})\s+([0-9a-f]{32})\s*$",
        output,
    )

    if not match:
        raise RuntimeError(
            "Не удалось извлечь производный ключ и соль "
            "из вывода CryptoCore."
        )

    return (
        match.group(1).lower(),
        match.group(2).lower(),
    )


def demo():
    binary = get_binary()

    password = "MySecurePassword123!"
    salt = "00112233445566778899aabbccddeeff"

    iterations = 100000
    length = 32

    expected = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        bytes.fromhex(salt),
        iterations,
        dklen=length,
    ).hex()

    with TemporaryDirectory(prefix="cryptocore-demo-") as tmp:
        work = Path(tmp)

        key_file = work / "derived.key"

        banner(
            7,
            "Получение ключа из пароля с помощью PBKDF2-HMAC-SHA256"
        )

        section(1, "Получение 256-битного ключа из пароля")

        result = run_cli(
            binary,
            "derive",
            "--password", password,
            "--salt", salt,
            "--iterations", str(iterations),
            "--length", str(length),
        )

        key, returned_salt = parse_derived_output(
            result.stdout
        )

        if key != expected or returned_salt != salt:
            raise RuntimeError(
                "Результат PBKDF2 не совпадает с контрольным значением."
            )

        success(
            "PBKDF2 вернул 32 байта (64 hex-символа)."
        )

        info(
            f"Параметры: PBKDF2-HMAC-SHA256 - {iterations:,} итераций - salt 16 байт."
        )

        section(2, "Проверка детерминированности при одинаковых параметрах")

        again = run_cli(
            binary,
            "derive",
            "--password", password,
            "--salt", salt,
            "--iterations", str(iterations),
            "--length", str(length),
        )

        key_again, _ = parse_derived_output(
            again.stdout
        )

        if key_again != key:
            raise RuntimeError(
                "PBKDF2 выдаёт разные результаты для одинаковых входных данных."
            )

        success(
            "Одинаковые пароль, salt и параметры дают одинаковый ключ."
        )

        section(3, "Сохранение производного ключа в бинарный файл")

        run_cli(
            binary,
            "derive",
            "--password", password,
            "--salt", salt,
            "--iterations", str(iterations),
            "--length", str(length),
            "--output", key_file,
        )

        if key_file.read_bytes() != bytes.fromhex(expected):
            raise RuntimeError(
                "В бинарный файл записаны не только исходные байты ключа."
            )

        success(
            "В --output записаны только исходные байты ключа."
        )

        info(
            f"Ключ (HEX): {key_file.read_bytes().hex()}"
        )

        info(
            f"Размер: {key_file.stat().st_size} байт"
        )

        section(4, "Автоматическая генерация salt")

        random_result = run_cli(
            binary,
            "derive",
            "--password", password,
            "--iterations", str(iterations),
            "--length", str(length),
        )

        _, random_salt = parse_derived_output(
            random_result.stdout
        )

        if len(random_salt) != 32 or random_salt == salt:
            raise RuntimeError(
                "Автоматическая генерация не вернула "
                "новую 16-байтовую соль."
            )

        success(
            "CryptoCore генерирует случайный salt, если --salt не указан."
        )

        finish(
            "Спринт 7: получение ключа с помощью PBKDF2 завершено."
        )


if __name__ == "__main__":
    main_guard(demo)

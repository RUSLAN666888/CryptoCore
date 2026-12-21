
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import hmac

from common import *


def demo():
    binary = get_binary()

    with TemporaryDirectory(prefix="cryptocore-demo-") as tmp:
        work = Path(tmp)

        source = work / "message.txt"
        mac_file = work / "message.mac"

        key_bytes = bytes.fromhex("0b" * 20)
        key = key_bytes.hex()

        content = "Привет".encode("utf-8")

        source.write_bytes(content)

        expected = hmac.new(
            key_bytes,
            content,
            hashlib.sha256,
        ).hexdigest()

        banner(
            5,
            "Проверка подлинности и целостности с помощью HMAC-SHA256"
        )

        section(1, "Вычисление HMAC-SHA256 для сообщения")
        show_text_file(source, "Исходное сообщение")

        run_cli(
            binary,
            "dgst",
            "--algorithm", "sha256",
            "--hmac",
            "--key", key,
            "--input", source,
            "--output", mac_file,
        )

        if not mac_file.is_file():
            raise RuntimeError(
                "Файл с HMAC-тегом не был создан."
            )

        mac_text = mac_file.read_text(
            encoding="utf-8"
        ).strip()

        if expected not in mac_text.lower():
            raise RuntimeError(
                "HMAC не совпадает с контрольным значением."
            )

        success("HMAC-тег сохранен в файл.")

        info(f"HMAC: {mac_text}")

        section(2, "Проверка исходного сообщения через --verify")

        run_cli(
            binary,
            "dgst",
            "--algorithm", "sha256",
            "--hmac",
            "--key", key,
            "--input", source,
            "--verify", mac_file,
        )

        success(
            "Подлинность исходного сообщения подтверждена."
        )

        section(3, "Изменение сообщения и повторная проверка")

        altered = work / "altered.txt"
        altered.write_bytes("Привет!".encode("utf-8"))

        result = run_cli(
            binary,
            "dgst",
            "--algorithm", "sha256",
            "--hmac",
            "--key", key,
            "--input", altered,
            "--verify", mac_file,
            check=False,
        )

        if result.returncode == 0:
            raise RuntimeError(
                "Изменённое сообщение было ошибочно принято."
            )

        success(
            "Измененное сообщение отклонено (ненулевой код возврата)."
        )

        info(
            "Это демонстрирует обнаружение подмены данных."
        )

        finish(
            "Спринт 5: HMAC обнаруживает изменение сообщения."
        )


if __name__ == "__main__":
    main_guard(demo)

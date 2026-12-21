
import argparse
import os
import shlex
import subprocess
import sys
from pathlib import Path

RESET = "\033[0m"
BOLD = "\033[1m"
CYAN = "\033[36m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
RED = "\033[31m"
DIM = "\033[2m"


def enable_colors():
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
        for name in (
            "RESET", "BOLD", "CYAN", "GREEN",
            "YELLOW", "RED", "DIM"
        ):
            globals()[name] = ""


def info(message):
    print(f"  {CYAN}[INFO]{RESET} {message}")


def success(message):
    print(f"  {GREEN}[PASS]{RESET} {message}")


def warning(message):
    print(f"  {YELLOW}[WARN]{RESET} {message}")


def failure(message):
    print(f"  {RED}[FAIL]{RESET} {message}")


def section(number, title):
    print(f"\n[{number:02d}] {title}")


def banner(sprint, subtitle):
    line = "-" * 70
    print("\n" + line)
    print(f"  СПРИНТ {sprint}: {subtitle}")
    print(line)


def finish(message):
    print("\n" + "-" * 70)
    print(f"  {message}")
    print("-" * 70)


def print_command(binary, args):
    parts = [str(binary), *map(str, args)]

    if os.name == "nt":
        rendered = subprocess.list2cmdline(parts)
    else:
        rendered = shlex.join(parts)

    print(f"  {YELLOW}[CMD]{RESET} {rendered}")


def run_cli(binary, *args, check=True):
    print_command(binary, args)

    result = subprocess.run(
        [str(binary), *map(str, args)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )

    if result.stdout:
        for line in result.stdout.rstrip().splitlines():
            line = line.replace("Generated random key:", "Сгенерированный случайный ключ:")
            print(f"  {line}")

    if result.stderr:
        for line in result.stderr.rstrip().splitlines():
            line = line.replace("the provided key looks weak; consider a random key", "указанный ключ выглядит слабым; рекомендуется случайный ключ")
            print(f"  {YELLOW}[STDERR]{RESET} {line}")

    if check and result.returncode != 0:
        raise subprocess.CalledProcessError(
            result.returncode,
            [str(binary), *map(str, args)],
            output=result.stdout,
            stderr=result.stderr,
        )

    return result


def get_binary():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--binary",
        default=os.environ.get(
            "CRYPTOCORE_BIN",
            "../build/CryptoCore"
        ),
        help="Путь к исполняемому файлу CryptoCore",
    )

    args = parser.parse_args()
    binary = Path(args.binary).expanduser().resolve()

    if not binary.is_file():
        raise SystemExit(
            f"Исполняемый файл CryptoCore не найден: {binary}"
        )

    if os.name != "nt" and not os.access(binary, os.X_OK):
        raise SystemExit(
            f"Файл CryptoCore не имеет права на запуск: {binary}"
        )

    return binary


def short_hex(path, limit=96):
    data = Path(path).read_bytes().hex()

    if len(data) > limit:
        return data[:limit] + "..."

    return data


def main_guard(func):
    enable_colors()

    try:
        func()

    except subprocess.CalledProcessError as exc:
        failure(
            f"Команда CryptoCore завершилась с кодом ошибки {exc.returncode}."
        )
        raise SystemExit(exc.returncode)

    except Exception as exc:
        failure(str(exc))
        raise


def show_text_file(path, label="Файл", limit=160):
    """Показывает размер и читаемый фрагмент текстового файла."""
    path = Path(path)
    data = path.read_bytes()
    print(f"  [INFO] {label}: {path.name}")
    print(f"  [INFO] Размер: {len(data)} байт")
    preview = data[:limit].decode("utf-8", errors="replace")
    preview = preview.replace("\r", "")
    if len(data) > limit:
        preview += "..."
    print("  [INFO] Содержимое:")
    for line in preview.splitlines() or ["(пустой файл)"]:
        print(f"         {line}")


def show_binary_file(path, label="Зашифрованный файл", limit=64):
    """Показывает размер бинарного файла и первые байты в HEX."""
    path = Path(path)
    data = path.read_bytes()
    print(f"  [INFO] {label}: {path.name}")
    print(f"  [INFO] Размер контейнера: {len(data)} байт")
    print(f"  [INFO] Первые {min(len(data), limit)} байт (HEX):")
    hex_data = data[:limit].hex(" ")
    print(f"         {hex_data}")
    if len(data) > limit:
        print(f"         ... ещё {len(data) - limit} байт")

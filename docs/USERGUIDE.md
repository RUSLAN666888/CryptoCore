# CryptoCore — руководство пользователя

Это руководство относится к CLI, который находится в предоставленном исходном дереве CryptoCore. Команды ниже используют имя собранного исполняемого файла `CryptoCore` (на Linux/macOS — `./build/CryptoCore`).

## Содержание

- [Возможности и ограничения](#возможности-и-ограничения)
- [Установка и сборка](#установка-и-сборка)
- [Быстрый старт](#быстрый-старт)
- [Шифрование и расшифрование файлов](#шифрование-и-расшифрование-файлов)
- [Хеширование](#хеширование)
- [HMAC: вычисление и проверка](#hmac-вычисление-и-проверка)
- [Получение ключей](#получение-ключей)
- [Associated data (AAD)](#associated-data-aad)
- [Форматы файлов](#форматы-файлов)
- [Справочник CLI](#справочник-cli)
- [Устранение неполадок](#устранение-неполадок)
- [Практики безопасности](#практики-безопасности)
- [Краткая шпаргалка](#краткая-шпаргалка)
- [Знакомым с OpenSSL и GPG](#знакомым-с-openssl-и-gpg)

## Возможности и ограничения

В текущем исходном коде реализованы:

- AES-128: ECB, CBC, CFB, OFB, CTR;
- AES-GCM с AAD;
- Encrypt-then-MAC: AES-CTR + HMAC-SHA256;
- SHA-256 и SHA3-256;
- HMAC-SHA256;
- PBKDF2-HMAC-SHA256 и функция иерархического вывода ключей в C++ API;
- генерация случайных байтов через OpenSSL CSPRNG.

**Важно о составе CLI:** команда `derive` входит в набор файлов Sprint 7, которые необходимо добавить к исходному архиву (`src/cli/derive.cpp`, `src/cli/derive.h`, обновлённые `main.cpp` и `CMakeLists.txt`). Руководство ниже описывает проект после применения этих изменений. Если эти файлы ещё не перенесены в ваш рабочий проект, команда `derive` пока не будет доступна. CMAC не реализован в предоставленном исходном дереве.

## Установка и сборка

### Требования

- C++20-компилятор: GCC 10+, Clang 10+ или актуальный MSVC;
- CMake 3.16+;
- OpenSSL Crypto, README проекта указывает версию OpenSSL 1.1.1+;
- Git.

### Ubuntu / Debian

```bash
sudo apt update
sudo apt install build-essential cmake libssl-dev git
```

### Fedora

```bash
sudo dnf install gcc-c++ cmake openssl-devel git
```

### Arch Linux / Manjaro

```bash
sudo pacman -S base-devel cmake openssl git
```

### macOS

Установите Xcode Command Line Tools и Homebrew, затем:

```bash
xcode-select --install
brew install cmake openssl
```

Если CMake не находит OpenSSL из Homebrew, укажите его префикс через `OPENSSL_ROOT_DIR` (путь зависит от архитектуры и установки Homebrew):

```bash
cmake -S . -B build -DOPENSSL_ROOT_DIR="$(brew --prefix openssl)"
```

### Windows

Установите Visual Studio 2022 с компонентом Desktop development with C++, CMake и OpenSSL (например, через vcpkg). Затем откройте Developer PowerShell и настройте OpenSSL так, чтобы CMake мог найти `OpenSSL::Crypto`. Для vcpkg используйте toolchain-файл вашей установки:

```powershell
cmake -S . -B build -DCMAKE_TOOLCHAIN_FILE="C:/path/to/vcpkg/scripts/buildsystems/vcpkg.cmake"
cmake --build build --config Release
```

Путь `C:/path/to/vcpkg` замените на фактический каталог vcpkg.

### Сборка Linux / macOS

Из корня репозитория:

```bash
git clone https://github.com/RUSLAN666888/CryptoCore.git
cd CryptoCore
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

Исполняемый файл будет `build/CryptoCore`.

### Установка

```bash
cmake --install build --prefix "$HOME/.local"
```

Убедитесь, что `$HOME/.local/bin` добавлен в `PATH`. В CMake цель называется `CryptoCore`, поэтому на системах с чувствительностью к регистру используйте именно это имя файла. В корневом проекте Makefile отсутствует; используйте команды CMake выше.

## Быстрый старт

Создайте тестовый файл:

```bash
printf 'Hello CryptoCore\n' > plaintext.txt
```

Зашифруйте с GCM (рекомендуемый вариант из доступных режимов для конфиденциальности и контроля целостности):

```bash
./build/CryptoCore --algorithm aes --mode gcm --encrypt \
  --key 00112233445566778899aabbccddeeff \
  --input plaintext.txt --output plaintext.gcm
```

Расшифруйте:

```bash
./build/CryptoCore --algorithm aes --mode gcm --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --input plaintext.gcm --output recovered.txt

diff plaintext.txt recovered.txt
```

При успешном сравнении `diff` ничего не выводит и возвращает код 0.

## Шифрование и расшифрование файлов

### Общие параметры

- `--algorithm aes` — единственный поддерживаемый алгоритм шифрования в CLI.
- `--mode` — `ecb`, `cbc`, `cfb`, `ofb`, `ctr`, `gcm` или `etm`.
- Ровно один из `--encrypt` и `--decrypt` обязателен.
- `--key` — hex-строка AES-128 длиной ровно 32 символа (16 байт). При расшифровании обязателен. При шифровании можно не указывать: CLI создаст случайный ключ и выведет его в stdout.
- `--input` — входной файл.
- `--output` — выходной файл. Если не задан, используется `<input>.enc` при шифровании и `<input>.dec` при расшифровании.
- `--iv` — IV/nonce в hex при расшифровании внешнего формата: 16 байт для CBC/CFB/OFB/CTR, 12 байт для GCM. Не допускается при шифровании, ECB и ETM.
- `--aad` — AAD в hex; разрешён только для GCM и ETM. Если не указан, AAD пустой.

### ECB

```bash
./build/CryptoCore --algorithm aes --mode ecb --encrypt \
  --key 00112233445566778899aabbccddeeff \
  --input plaintext.txt --output ciphertext.ecb

./build/CryptoCore --algorithm aes --mode ecb --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --input ciphertext.ecb --output decrypted.txt
```

ECB использует PKCS#7 padding. Не используйте ECB для реальных секретных данных: одинаковые блоки открытого текста преобразуются в одинаковые блоки шифротекста, а целостность не проверяется.

### CBC

Шифрование генерирует случайный 16-байтовый IV и записывает его в начало выходного файла:

```text
<16-byte IV><ciphertext>
```

```bash
./build/CryptoCore --algorithm aes --mode cbc --encrypt \
  --key 00112233445566778899aabbccddeeff \
  --input plaintext.txt --output ciphertext.cbc

./build/CryptoCore --algorithm aes --mode cbc --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --input ciphertext.cbc --output decrypted.txt
```

CBC использует PKCS#7, но не аутентифицирует шифротекст. Не считайте успешное удаление padding доказательством подлинности файла.

### CFB, OFB и CTR

Для каждого из этих режимов шифрование создаёт случайный 16-байтовый IV и записывает его перед шифротекстом. При расшифровании CLI читает IV из первых 16 байт входного файла.

CFB:

```bash
./build/CryptoCore --algorithm aes --mode cfb --encrypt \
  --key 00112233445566778899aabbccddeeff \
  --input plaintext.txt --output ciphertext.cfb
./build/CryptoCore --algorithm aes --mode cfb --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --input ciphertext.cfb --output recovered.txt
```

OFB:

```bash
./build/CryptoCore --algorithm aes --mode ofb --encrypt \
  --key 00112233445566778899aabbccddeeff \
  --input plaintext.txt --output ciphertext.ofb
./build/CryptoCore --algorithm aes --mode ofb --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --input ciphertext.ofb --output recovered.txt
```

CTR:

```bash
./build/CryptoCore --algorithm aes --mode ctr --encrypt \
  --key 00112233445566778899aabbccddeeff \
  --input plaintext.txt --output ciphertext.ctr
./build/CryptoCore --algorithm aes --mode ctr --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --input ciphertext.ctr --output recovered.txt
```

Эти режимы не добавляют padding и допускают неполный последний блок. Они не обеспечивают аутентификацию. Не используйте повторно один IV/counter с тем же ключом.

### GCM

GCM обеспечивает конфиденциальность и аутентификацию. При шифровании автоматически создаётся 12-байтовый nonce. Файл имеет формат:

```text
<12-byte nonce><ciphertext><16-byte authentication tag>
```

```bash
./build/CryptoCore --algorithm aes --mode gcm --encrypt \
  --key 00112233445566778899aabbccddeeff \
  --input plaintext.txt --output ciphertext.gcm

./build/CryptoCore --algorithm aes --mode gcm --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --input ciphertext.gcm --output recovered.txt
```

GCM с AAD:

```bash
./build/CryptoCore --algorithm aes --mode gcm --encrypt \
  --key 00112233445566778899aabbccddeeff \
  --input database.sql --output database.gcm \
  --aad 64617461626173655f7631

./build/CryptoCore --algorithm aes --mode gcm --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --input database.gcm --output database.dec.sql \
  --aad 64617461626173655f7631
```

Значение AAD передаётся как hex-байты и не шифруется, но проверяется при расшифровании. При неправильном AAD или изменённом шифротексте аутентификация завершается ошибкой; CLI удаляет выходной файл и возвращает ненулевой код.

Хотя парсер принимает `--iv` для GCM при расшифровании, текущая ветка CLI всё равно пропускает первые 12 байт входного файла как nonce-префикс, а переданный `--iv` использует как nonce для проверки. Поэтому для обычного контейнера CryptoCore используйте встроенный nonce и **не передавайте `--iv`**. Совместимость с внешними форматами с отдельным nonce требует отдельной проверки/адаптера.

### Encrypt-then-MAC (ETM)

ETM использует AES-CTR и HMAC-SHA256. Из заданного master key выводятся отдельные ключи шифрования и MAC. Master key должен содержать не менее 16 байт; CLI принимает AES-128-ключ (16 байт).

```bash
./build/CryptoCore --algorithm aes --mode etm --encrypt \
  --key 00112233445566778899aabbccddeeff \
  --input plaintext.txt --output ciphertext.etm \
  --aad 66696c655f7631

./build/CryptoCore --algorithm aes --mode etm --decrypt \
  --key 00112233445566778899aabbccddeeff \
  --input ciphertext.etm --output recovered.txt \
  --aad 66696c655f7631
```

Формат файла:

```text
<16-byte IV><ciphertext><32-byte HMAC-SHA256>
```

`--iv` для ETM не используется. При неверном ключе, AAD или изменённом файле проверка MAC завершается ошибкой до расшифрования; CLI удаляет выходной файл.

## Хеширование

Подкоманда `dgst` поддерживает SHA-256 и SHA3-256.

```bash
./build/CryptoCore dgst --algorithm sha256 --input document.pdf
./build/CryptoCore dgst --algorithm sha3-256 --input document.pdf
```

Формат stdout:

```text
<64-lowercase-hex-digest>  <input-path>
```

Запись результата в файл:

```bash
./build/CryptoCore dgst --algorithm sha256 \
  --input archive.tar --output archive.sha256
```

SHA-256 обрабатывается потоково. Текущая реализация SHA3-256 загружает весь файл в память перед вычислением; учитывайте это для больших файлов.

## HMAC: вычисление и проверка

HMAC доступен через `dgst` только вместе с SHA-256. Ключ задаётся hex-строкой произвольной длины.

Вычисление HMAC:

```bash
./build/CryptoCore dgst --algorithm sha256 --hmac \
  --key 00112233445566778899aabbccddeeff \
  --input document.pdf
```

Сохраните выведенный digest в отдельный текстовый файл, например `document.hmac`. Для проверки CLI читает первый токен файла `--verify`:

```bash
./build/CryptoCore dgst --algorithm sha256 --hmac \
  --key 00112233445566778899aabbccddeeff \
  --input document.pdf --verify document.hmac
```

При совпадении выводится `[OK] HMAC verification successful`, код возврата 0. При несовпадении выводится `[ERROR] HMAC verification failed`, код возврата 1.

Ограничения: `--verify` разрешён только с `--hmac`; `--output` и `--verify` нельзя использовать одновременно. HMAC CLI доступен только для `sha256`, не для `sha3-256`.

## Получение ключей

В проекте реализованы функции PBKDF2-HMAC-SHA256 и `derive_key` как C++ API, а после применения изменений Sprint 7 доступна CLI-подкоманда `derive`.

Пример CLI с автоматически сгенерированным 16-байтовым salt:

```bash
./build/CryptoCore derive --password 'correct horse battery staple' \
  --iterations 100000 --length 32
```

Вывод имеет вид `KEY_HEX  SALT_HEX`. При отсутствии `--salt` salt генерируется через CSPRNG. Запись ключа в бинарный файл:

```bash
./build/CryptoCore derive --password 'correct horse battery staple' \
  --salt 00112233445566778899aabbccddeeff \
  --iterations 100000 --length 32 --output derived-key.bin
```

`derived-key.bin` содержит ровно 32 сырых байта ключа. В stdout всё равно выводятся hex-ключ и salt. Не перенаправляйте stdout в общедоступный лог: он содержит секретный производный ключ.

Параметры:

- `--password TEXT` — пароль; обязателен. Байты пароля формируются из переданной строки.
- `--salt HEX` — необязательный salt в hex; если не задан, создаётся 16 случайных байт. Переданный salt должен быть непустым корректным hex с чётной длиной.
- `--iterations N` — число итераций PBKDF2, по умолчанию `100000`, должно быть больше нуля.
- `--length N` — длина производного ключа в байтах, по умолчанию `32`, должна быть больше нуля и не превышать лимит PBKDF2.
- `--algorithm pbkdf2` — необязательный параметр; если указан, допустимо только значение `pbkdf2`.
- `--output FILE` — необязательный путь для записи сырых байтов ключа.

Функции C++ API:

- `cryptocore::kdf::pbkdf2_hmac_sha256(password, salt, iterations, dklen)` — выводит ключ из пароля;
- `cryptocore::kdf::hierarchy::derive_key(master_key, context, length)` — выводит отдельный ключ из master key и контекста.

Пример PBKDF2 в C++:

```cpp
#include "pbkdf2.h"
#include "csprng.h"

std::vector<std::uint8_t> password = {'c','o','r','r','e','c','t'};
auto salt = cryptocore::csprng::generate_random_bytes(16);
auto key = cryptocore::kdf::pbkdf2_hmac_sha256(
    password, salt, 100000, 16); // 100000 итераций, 16 байт результата
```

**Если файлы Sprint 7 ещё не перенесены в ваш рабочий проект, команда `derive` не будет найдена.** Перенесите `derive.cpp`/`derive.h` и обновления `main.cpp`/`CMakeLists.txt`. Сохраняйте salt и параметры KDF рядом с зашифрованными данными: они не являются секретом, но необходимы для повторного получения ключа.

## Форматы файлов

| Режим | Формат выходного файла при шифровании | Padding | Аутентификация |
|---|---|---|---|
| ECB | `ciphertext` | PKCS#7 | Нет |
| CBC | `IV(16) || ciphertext` | PKCS#7 | Нет |
| CFB | `IV(16) || ciphertext` | Нет | Нет |
| OFB | `IV(16) || ciphertext` | Нет | Нет |
| CTR | `counter/IV(16) || ciphertext` | Нет | Нет |
| GCM | `nonce(12) || ciphertext || tag(16)` | Нет | Да |
| ETM | `IV(16) || ciphertext || HMAC(32)` | Нет | Да |

Все длины в таблице указаны в байтах. Бинарные данные не являются текстом; не открывайте/не сохраняйте зашифрованные файлы в текстовом режиме.

## Справочник CLI

### Шифрование/расшифрование

| Аргумент | Назначение | Ограничения |
|---|---|---|
| `--algorithm aes` | Алгоритм | Обязателен; поддерживается только `aes` |
| `--mode MODE` | Режим | `ecb`, `cbc`, `cfb`, `ofb`, `ctr`, `gcm`, `etm` |
| `--encrypt` | Шифрование | Ровно один из `--encrypt` / `--decrypt` |
| `--decrypt` | Расшифрование | Ровно один из `--encrypt` / `--decrypt` |
| `--key HEX` | Ключ AES-128 | 32 hex-символа; обязателен для decrypt |
| `--input FILE` | Входной файл | Обязателен |
| `--output FILE` | Выходной файл | Необязателен; по умолчанию `.enc` / `.dec` |
| `--iv HEX` | Внешний IV/nonce | Только decrypt; 32 hex для 16 байт или 24 hex для GCM nonce 12 байт |
| `--aad HEX` | Associated data | Только GCM/ETM; hex-строка, может быть пустой |

Парсер отклоняет неизвестные, повторные, конфликтующие аргументы и неверный hex. Ошибки выводятся в stderr, процесс завершается с ненулевым кодом.

### `derive`

```text
CryptoCore derive --password TEXT [--salt HEX] [--iterations N] \
                  [--length N] [--algorithm pbkdf2] [--output FILE]
```

| Аргумент | Назначение | По умолчанию / ограничения |
|---|---|---|
| `--password TEXT` | Пароль для PBKDF2 | Обязателен |
| `--salt HEX` | Salt в hex | Случайные 16 байт, если не задан |
| `--iterations N` | Число итераций | `100000`, больше нуля |
| `--length N` | Длина ключа в байтах | `32`, больше нуля |
| `--algorithm pbkdf2` | Алгоритм KDF | Необязателен; единственное значение `pbkdf2` |
| `--output FILE` | Файл бинарного ключа | Необязателен |

Stdout: `KEY_HEX  SALT_HEX`. Файл `--output` содержит только сырые байты ключа.

### `dgst`

```text
CryptoCore dgst --algorithm sha256|sha3-256 --input FILE
                [--output FILE]
                [--hmac --key HEX [--verify FILE]]
```

| Аргумент | Назначение |
|---|---|
| `--algorithm sha256` | SHA-256 |
| `--algorithm sha3-256` | SHA3-256 |
| `--input FILE` | Входной файл, обязателен |
| `--output FILE` | Записать строку с digest в файл |
| `--hmac` | Вместо обычного хеша вычислить HMAC-SHA256 |
| `--key HEX` | HMAC-ключ произвольной длины в hex; обязателен с `--hmac` |
| `--verify FILE` | Сравнить вычисленный HMAC с первым токеном файла |

## Устранение неполадок

| Сообщение/симптом | Вероятная причина | Что сделать |
|---|---|---|
| `missing required argument` | Не передан обязательный параметр | Проверьте `--algorithm`, `--mode`, `--input` и флаг операции |
| `--key must be exactly 32 hex characters` | Ключ не 16 байт или содержит неверное число hex-символов | Передайте ровно 32 hex-символа для AES-128 |
| `not valid hex` | Нечётная длина или символы вне `[0-9a-fA-F]` | Уберите `0x`, пробелы и разделители; используйте пары hex-цифр |
| `--iv must be ...` | IV неверной длины или используется не с тем режимом | 16 байт для CBC/CFB/OFB/CTR; 12 байт для GCM |
| `input file ...` / `cannot open` | Файл отсутствует или нет прав | Проверьте путь, права чтения и текущий каталог |
| `cannot open output` / ошибка записи | Нет прав на каталог или закончилось место | Проверьте права, свободное место и путь назначения |
| `PaddingError` / invalid padding | Неверный ключ, повреждённый файл или неправильный режим | Проверьте ключ, режим и целостность источника; не используйте полученные данные |
| `Authentication failed` | GCM/ETM tag не прошёл проверку | Убедитесь, что ключ и AAD те же, файл не изменён |
| `HMAC verification failed` | Digest не совпал | Проверьте HMAC-ключ и входной файл, пересоздайте ожидаемый MAC из доверенного источника |
| CMake не находит OpenSSL | Не установлен пакет разработки или путь не найден | Установите `libssl-dev`/`openssl-devel` или задайте `OPENSSL_ROOT_DIR` |
| `CryptoCore: command not found` | Каталог бинарного файла не в `PATH` | Запускайте `./build/CryptoCore` или добавьте каталог установки в `PATH` |

## Практики безопасности

### Управление ключами

- Не храните ключи в Git, исходном коде, скриншотах, тикетах и логах.
- Hex-ключ в аргументах командной строки может быть виден через список процессов и историю shell. Для чувствительных сценариев предпочтительнее безопасный канал передачи секрета; текущий CLI не реализует интерактивный ввод ключа из защищённого хранилища.
- Ограничьте права на файлы с ключами и расшифрованными данными.
- Используйте отдельные ключи для разных назначений. ETM внутри проекта выводит encryption/MAC subkeys из master key с разными контекстами.

### Выбор режима

- Предпочитайте GCM, когда требуется конфиденциальность и проверка целостности.
- ETM также проверяет целостность до расшифрования.
- Не используйте ECB для секретных файлов.
- CBC/CFB/OFB/CTR сами по себе не защищают от подмены. Не применяйте их без аутентификации в прикладном протоколе.
- Никогда не повторяйте nonce GCM или IV/counter потоковых режимов с тем же ключом.

### Пароли и KDF

- Не используйте пароль напрямую как AES-ключ.
- Применяйте PBKDF2-HMAC-SHA256 с уникальным случайным salt.
- Выбирайте число итераций с учётом допустимой задержки и актуальных рекомендаций вашей среды; тестируйте производительность на целевых системах.
- Храните salt, число итераций и длину производного ключа рядом с ciphertext. Salt не требуется скрывать.
- Защищайте пароль и очищайте его из памяти, насколько это позволяет используемый слой приложения.

### Работа с данными

- Не считайте успешную расшифровку CBC/ECB доказательством целостности.
- После ошибки аутентификации не используйте выходные данные.
- Делайте резервные копии важных файлов до операций, перезаписывающих данные.
- Для больших файлов учитывайте, что GCM/ETM и SHA3-256 в текущей CLI-реализации могут загружать данные целиком в память; SHA-256 и потоковые режимы используют потоковый ввод-вывод.

## Краткая шпаргалка

```bash
# Сборка
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel

# GCM encrypt/decrypt
./build/CryptoCore --algorithm aes --mode gcm --encrypt --key HEX --input in --output out.gcm
./build/CryptoCore --algorithm aes --mode gcm --decrypt --key HEX --input out.gcm --output recovered

# SHA-256 / SHA3-256
./build/CryptoCore dgst --algorithm sha256 --input FILE
./build/CryptoCore dgst --algorithm sha3-256 --input FILE

# PBKDF2 derive (после переноса файлов Sprint 7)
./build/CryptoCore derive --password "passphrase" --iterations 100000 --length 32

# HMAC-SHA256
./build/CryptoCore dgst --algorithm sha256 --hmac --key HEX --input FILE
./build/CryptoCore dgst --algorithm sha256 --hmac --key HEX --input FILE --verify expected.hmac

# Другие режимы: ecb, cbc, cfb, ofb, ctr, etm
./build/CryptoCore --algorithm aes --mode MODE --encrypt --key HEX --input in --output out
./build/CryptoCore --algorithm aes --mode MODE --decrypt --key HEX --input out --output recovered
```

Замените `HEX`, `MODE` и пути фактическими значениями. Для GCM/ETM с AAD добавьте `--aad AAD_HEX` при шифровании и расшифровании.

## Знакомым с OpenSSL и GPG

- **OpenSSL:** CryptoCore использует OpenSSL Crypto как зависимость для AES-примитива, GCM/EVP и генератора случайных чисел, но реализует часть логики режимов, SHA-256, HMAC и KDF в собственных модулях. Для совместимости с OpenSSL важно согласовать режим, ключ, IV/nonce, padding и формат контейнера. CryptoCore для CBC/CFB/OFB/CTR записывает IV в начало файла; обычные команды `openssl enc` часто ожидают IV отдельно и не добавляют такой префикс автоматически.
- **GPG:** GPG — полноценный инструмент управления ключами и OpenPGP-контейнерами, поддерживающий сценарии с публичными ключами, подписями и управлением получателями. CryptoCore — низкоуровневая учебная криптографическая библиотека/CLI и не является заменой GPG для обмена файлами с другими пользователями.

Для проверки совместимости используйте тестовые векторы проекта и отдельные тесты OpenSSL. Не сравнивайте только итоговые файлы, если формат контейнера или параметры режима различаются.

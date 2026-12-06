# CryptoCore

CryptoCore — минималистичный криптографический провайдер, написанный на C++.

Учебный проект, реализующий режимы блочного шифрования, хеш-функции,
MAC и вывод ключей поверх OpenSSL. Включает как статическую
библиотеку, так и утилиту командной строки.

## Зависимости

- Компилятор с поддержкой C++20 (GCC 10+, Clang 10+)
- CMake 3.16+ (система сборки)
- OpenSSL 1.1.1+ (пакет для разработки)
- Git

### Установка зависимостей

**Ubuntu / Debian:**

```bash
sudo apt install build-essential cmake libssl-dev git
```

**Fedora:**

```bash
sudo dnf install gcc-c++ cmake openssl-devel git
```

**Arch / Manjaro:**

```bash
sudo pacman -S base-devel cmake openssl git
```

## Сборка

Два эквивалентных способа сборки.

### С помощью Make (рекомендуется)

```bash
git clone https://github.com/RUSLAN666888/CryptoCore.git
cd CryptoCore
make
```

Бинарный файл создаётся по пути `build/CryptoCore`.

### Напрямую через CMake

```bash
git clone https://github.com/RUSLAN666888/CryptoCore.git
cd CryptoCore

cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

Бинарный файл создаётся по пути `build/CryptoCore` (или
`build/<config>/CryptoCore` при использовании многоконфигурационного генератора).

## Использование

В CryptoCore есть основная команда для шифрования/расшифрования и
подкоманда `dgst` для хеширования.

### Шифрование файла (режим CBC, случайный IV)

```bash
./build/CryptoCore --algorithm aes --mode cbc --encrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input plaintext.txt \
    --output ciphertext.bin
```

Случайный IV генерируется и записывается в начало выходного файла:

```
<16-байтовый IV><Шифротекст>
```

### Расшифрование файла (режим CBC, IV из файла)

```bash
./build/CryptoCore --algorithm aes --mode cbc --decrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input ciphertext.bin \
    --output plaintext.txt
```

IV читается из первых 16 байт входного файла.

### Расшифрование файла, созданного OpenSSL (IV передаётся в командной строке)

```bash
./build/CryptoCore --algorithm aes --mode cbc --decrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --iv aabbccddeeff00112233445566778899 \
    --input ciphertext.bin \
    --output plaintext.txt
```

Когда указан `--iv`, входной файл рассматривается как сырой шифротекст
(без IV в начале), что соответствует формату OpenSSL.

### Хеширование файла

```bash
./build/CryptoCore dgst --algorithm sha256 --input document.pdf
```

Вывод:

```
5d5b09f6...b0b5  document.pdf
```

Поддерживаемые алгоритмы: `sha256` (с нуля, FIPS 180-4) и
`sha3-256` (через OpenSSL EVP). Запись в файл с помощью `--output`:

```bash
./build/CryptoCore dgst --algorithm sha3-256 \
    --input backup.tar --output backup.sha3
```

### Шифрование с GCM и AAD

GCM обеспечивает и конфиденциальность, и аутентификацию. AAD
(associated data) передаётся открыто, но защищается от подмены:

```bash
./build/CryptoCore --algorithm aes --mode gcm --encrypt \
    --key 00112233445566778899aabbccddeeff \
    --input plaintext.txt --output ciphertext.bin \
    --aad aabbccddeeff
```

Формат файла: `<12-байтовый nonce><шифротекст><16-байтовый тег>`.
Nonce генерируется случайно при каждом шифровании.

Расшифрование с тем же AAD:

```bash
./build/CryptoCore --algorithm aes --mode gcm --decrypt \
    --key 00112233445566778899aabbccddeeff \
    --input ciphertext.bin --output plaintext.txt \
    --aad aabbccddeeff
> [SUCCESS] Decryption completed successfully
```

Если AAD не совпадает или шифротекст изменён:

```
[ERROR] Authentication failed: ...
Exit code: 1
```

Выходной файл **не создаётся**.

### Шифрование с Encrypt-then-MAC

Encrypt-then-MAC комбинирует CTR и HMAC-SHA256. Ключи шифрования
и MAC выводятся из master key через `derive_key`:

```bash
./build/CryptoCore --algorithm aes --mode etm --encrypt \
    --key 00112233445566778899aabbccddeeff \
    --input plaintext.txt --output ciphertext.bin \
    --aad aabbccddeeff

./build/CryptoCore --algorithm aes --mode etm --decrypt \
    --key 00112233445566778899aabbccddeeff \
    --input ciphertext.bin --output plaintext.txt \
    --aad aabbccddeeff
```

Формат файла: `<16-байтовый IV><шифротекст><32-байтовый HMAC>`.
`--iv` для ETM не используется — IV читается из файла.

## Получение ключей из паролей (Sprint 7)

Подкоманда `derive` реализует PBKDF2-HMAC-SHA256 (RFC 2898) поверх
собственной реализации HMAC-SHA256 проекта. Полученный ключ можно
использовать как master key, а `derive_key` разделяет его на независимые
ключи для разных назначений.

```bash
# Явный salt: вывод KEY_HEX, два пробела, SALT_HEX
./build/CryptoCore derive --password 'MySecurePassword123!' \\
    --salt a1b2c3d4e5f601234567890123456789 \\
    --iterations 100000 --length 32

# Автоматический случайный 16-байтовый salt
./build/CryptoCore derive --password 'AnotherPassword' \\
    --iterations 500000 --length 16

# Сохранить только сырые байты ключа (salt в файл не добавляется)
./build/CryptoCore derive --password 'app_key' --salt 0011223344556677 \\
    --iterations 100000 --length 32 --output app.key
```

Опции:

- `--password PASSWORD` — пароль (обязателен; заключайте его в кавычки,
  если содержит пробелы или shell-метасимволы).
- `--salt HEX` — salt в hex; если пропущен, генерируется случайный salt
  длиной 16 байт.
- `--iterations COUNT` — число итераций PBKDF2, по умолчанию `100000`.
- `--length LENGTH` — длина производного ключа в байтах, по умолчанию `32`.
- `--algorithm pbkdf2` — алгоритм KDF (PBKDF2-HMAC-SHA256); значение по
  умолчанию также `pbkdf2`.
- `--output FILE` — необязательный файл с сырыми байтами ключа. Salt туда
  не записывается.

PBKDF2 растягивает пароль: многократно применяет HMAC, повышая стоимость
полного перебора. Salt — публичное случайное значение, уникальное для
каждого пароля/вывода; он не является секретом и предотвращает совпадение
производных ключей для одинаковых паролей. Используйте случайный salt
не короче 16 байт и не снижайте число итераций без обоснованной причины.
Для новых установок выбирайте максимально высокое число итераций,
которое приемлемо по времени на целевой машине; значение по умолчанию
100000 — совместимый базовый уровень проекта, а не универсальная
рекомендация на будущее.

### Иерархия ключей

После получения master key выводите отдельные ключи с разными контекстами:

```cpp
const auto encryption_key = cryptocore::kdf::hierarchy::derive_key(
    master_key, "encryption", 32);
const auto authentication_key = cryptocore::kdf::hierarchy::derive_key(
    master_key, "authentication", 32);
```

Одинаковые master key и context дают детерминированный результат.
Разные context (например, `encryption` и `authentication`) дают
криптографически независимые назначения ключей. Не переиспользуйте один
и тот же контекст для разных целей.

### Проверка Sprint 7

```bash
./scripts/test_sprint7.sh
```

Скрипт проверяет контрольные значения PBKDF2-HMAC-SHA256, длины ключа,
детерминизм, случайный salt, бинарный `--output` и совместимость с OpenSSL
(если доступна соответствующая команда `openssl kdf`).


## Аргументы

### Шифрование / расшифрование

| Флаг          | Описание                                                  |
|---------------|-----------------------------------------------------------|
| `--algorithm` | Алгоритм шифра. Сейчас только `aes`.                       |
| `--mode`      | Режим шифра: `ecb`, `cbc`, `cfb`, `ofb`, `ctr`, `gcm`, `etm`|
| `--encrypt`   | Зашифровать входной файл.                                  |
| `--decrypt`   | Расшифровать входной файл.                                 |
| `--key`       | 16-байтовый ключ AES-128 в виде 32-символьной hex-строки.  |
| `--iv`        | 32 hex-символа (16 байт) для `cbc`/`cfb`/`ofb`/`ctr`,      |
|               | 24 hex-символа (12 байт) для `gcm`. Разрешён только с      |
|               | `--decrypt` и только для этих режимов. Для `etm` не        |
|               | используется.                                              |
| `--input`     | Путь к входному файлу.                                     |
| `--output`    | Путь к выходному файлу. Необязателен; по умолчанию          |
|               | `<input>.enc` для шифрования и `<input>.dec` для           |
|               | расшифрования.                                             |
| `--aad`       | Associated data в виде hex-строки. Только для `gcm` и      |
|               | `etm`. Необязателен; если не задан — пустой.               |

Должен быть указан ровно один из `--encrypt` или `--decrypt`.
`--algorithm`, `--mode` и `--input` обязательны.
`--key` обязателен для расшифрования; для шифрования его можно
опустить, и тогда генерируется случайный 16-байтовый ключ, который
выводится в stdout.

### Подкоманда dgst

| Флаг          | Описание                                                  |
|---------------|-----------------------------------------------------------|
| `--algorithm` | Алгоритм хеширования: `sha256` или `sha3-256`.             |
| `--input`     | Путь к входному файлу.                                     |
| `--output`    | Необязательный путь для записи дайджеста в файл.           |

Формат вывода: `<hash>  <input>\n`, совпадает с `sha256sum` и
аналогичными утилитами.

## Обработка IV

**Шифрование.** Случайный IV генерируется через CSPRNG и записывается
в начало выходного файла. Флаг `--iv` при шифровании отклоняется.

**Расшифрование.**

- Если указан `--iv`, входной файл рассматривается как сырой
  шифротекст (формат OpenSSL). Используйте это при расшифровании
  файлов, созданных `openssl enc`.
- Если `--iv` опущен, IV читается из первых 16 байт входного файла.
  Используйте это при расшифровании файлов, созданных CryptoCore.

ECB не использует IV и отклоняет `--iv`.

**GCM.** Использует 12-байтовый nonce вместо 16-байтового IV.
Nonce генерируется случайно при шифровании и записывается в начало
файла. При расшифровании nonce читается из первых 12 байт файла
либо передаётся через `--iv` (24 hex-символа).

**ETM.** Использует 16-байтовый IV, который всегда читается из
первых 16 байт файла. Флаг `--iv` для ETM отклоняется.

## Обработка ключа

Если указан `--key`, инструмент использует его как есть. Эвристика
слабого ключа предупреждает в stderr для ключей, состоящих из
одинаковых байт, последовательного ряда или повторяющегося
4-байтового шаблона.

Если `--key` опущен при шифровании, инструмент генерирует случайный
16-байтовый ключ через CSPRNG, выводит его в stdout и использует для
шифрования:

```bash
./build/CryptoCore --algorithm aes --mode ctr --encrypt \
    --input plaintext.txt --output ciphertext.bin
> [INFO] Generated random key: 1a2b3c4d5e6f7890fedcba9876543210
```

Ключ **не** записывается в файл шифротекста. Сохраните его вручную,
чтобы расшифровать позже. Расшифрование всегда требует `--key`.

## Алгоритмы хеширования

**SHA-256** реализован с нуля согласно FIPS 180-4 (конструкция
Меркла-Дамгарда, 512-битные блоки, 64 раунда). Поддерживает потоковую
обработку: файлы обрабатываются порциями, и потребление памяти не
зависит от размера файла.

**SHA3-256** предоставляется через OpenSSL EVP (`EVP_sha3_256`), как
разрешено HASH-3 в спецификации курса.

## AEAD: GCM и Encrypt-then-MAC

AEAD (Authenticated Encryption with Associated Data) — это шифрование,
которое одновременно обеспечивает конфиденциальность и аутентификацию.
Изменение любого бита шифротекста, тега или AAD приводит к отказу
аутентификации и **отсутствию вывода**.

### GCM

Реализован с нуля по NIST SP 800-38D:

- CTR для шифрования (счётчик инкрементируется только в последних 4 байтах).
- GHASH для аутентификации: умножение в GF(2^128) с неприводимым
  многочленом `x^128 + x^7 + x^2 + x + 1`.
- Предвычисленная таблица (Shoup, 32 × 16 нибблов) для умножения.
- Тег — 16 байт, добавляется в конец файла.
- При расшифровании тег проверяется **до** вывода plaintext.

Проходит тестовые векторы NIST SP 800-38D (Test Case 1–4).

### Encrypt-then-MAC

Комбинирует CTR и HMAC-SHA256 по формуле:

```
C = CTR(K_enc, IV, P)
T = HMAC-SHA256(K_mac, C || AAD)
output = IV || C || T
```

`K_enc` и `K_mac` — независимые ключи, выводимые из master key через
`derive_key(master, "encryption" | "authentication", ...)`.

При расшифровании тег проверяется **до** вывода plaintext.
Сравнение — constant-time (XOR-накопление).

### Предупреждение

При провале аутентификации GCM или Encrypt-then-MAC:

- никакой открытый текст не выводится;
- выходной файл не создаётся (или удаляется, если был создан);
- инструмент завершается с ненулевым кодом возврата;
- в stderr печатается `[ERROR] Authentication failed: ...`.

Это **катастрофический отказ**. Не игнорируйте его. Не пытайтесь
«частично расшифровать» данные. Если тег не сошёлся — данные
повреждены или подменены.

### Ограничения

- **GCM nonce:** поддерживается только 12-байтовый nonce (96 бит),
  как рекомендует NIST SP 800-38D. Другие длины не поддерживаются.
- **AAD:** передаётся как непрерывный буфер, ограниченный доступной
  памятью. Тесты используют до 1 МБ. Streaming AAD не реализован.
- **Nonce reuse:** GCM катастрофически ломается при повторном
  использовании nonce с одним ключом. CLI генерирует случайный nonce
  на каждый вызов, но не отслеживает повторы между вызовами —
  это ответственность пользователя/протокола.
- **Память:** основной файл читается целиком для AEAD-режимов
  (GCM, ETM). Для файлов больше доступной RAM используйте потоковые
  утилиты (`openssl enc`).

## Тестирование

### Тест кругового преобразования

```bash
echo "Hello, CryptoCore!" > plain.txt

./build/CryptoCore --algorithm aes --mode cbc --encrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input plain.txt --output plain.enc

./build/CryptoCore --algorithm aes --mode cbc --decrypt \
    --key 000102030405060708090a0b0c0d0e0f \
    --input plain.enc --output plain.dec

diff plain.txt plain.dec
# Нет вывода — файлы идентичны.
```

Замените `cbc` на `ecb`, `cfb`, `ofb` или `ctr`, чтобы проверить
остальные режимы.

### Совместимость с OpenSSL — CryptoCore в OpenSSL

```bash
KEY=000102030405060708090a0b0c0d0e0f

./build/CryptoCore --algorithm aes --mode cbc --encrypt \
    --key $KEY --input plain.txt --output cipher.bin

dd if=cipher.bin of=iv.bin bs=16 count=1 2>/dev/null
dd if=cipher.bin of=ct.bin bs=16 skip=1 2>/dev/null
IV_HEX=$(xxd -p iv.bin | tr -d '\n')

openssl enc -aes-128-cbc -d -K $KEY -iv $IV_HEX \
    -in ct.bin -out plain.openssl.dec

diff plain.txt plain.openssl.dec
# Нет вывода — OpenSSL расшифровал наш шифротекст.
```

### Совместимость с OpenSSL — OpenSSL в CryptoCore

```bash
KEY=000102030405060708090a0b0c0d0e0f
IV=aabbccddeeff00112233445566778899

openssl enc -aes-128-cbc -K $KEY -iv $IV \
    -in plain.txt -out openssl.bin

./build/CryptoCore --algorithm aes --mode cbc --decrypt \
    --key $KEY --iv $IV \
    --input openssl.bin --output plain.ours.dec

diff plain.txt plain.ours.dec
# Нет вывода — мы расшифровали шифротекст OpenSSL.
```

### Совместимость хешей

```bash
./build/CryptoCore dgst --algorithm sha256 --input plain.txt
sha256sum plain.txt
# Оба выводят одну и ту же строку.
```

### Автоматические приёмочные тесты

```bash
./scripts/test_sprint1.sh    # круговое преобразование ECB и совместимость с OpenSSL
./scripts/test_sprint2.sh    # круговое преобразование CBC, CFB, OFB, CTR и OpenSSL
./scripts/test_sprint3.sh    # генерация ключей и расшифрование
./scripts/test_sprint4.sh    # хеширование и потоковая обработка больших файлов
./scripts/test_sprint5.sh    # HMAC и проверка (RFC 4231, verify)
./scripts/test_sprint6.sh    # GCM и Encrypt-then-MAC (NIST, tampering, формат)
```

Каждый скрипт требует собранный бинарный файл и `openssl` в `PATH`.

### Статистический набор тестов NIST

CSPRNG проверяется с помощью NIST STS. Процедура и результаты — в
[docs/TESTING.md](docs/TESTING.md).

### Модульные тесты

```bash
ctest --test-dir build --output-on-failure
```

Модульные тесты используют GoogleTest, который автоматически
загружается CMake при первой конфигурации.

## Структура проекта

```
CryptoCore/
├── CMakeLists.txt              Конфигурация сборки верхнего уровня
├── Makefile                    Обёртка вокруг CMake
├── main.cpp                    Точка входа CLI и диспетчеризация подкоманд
├── src/
│   ├── cli/                    Разбор аргументов, логика запуска, dgst
│   │   ├── args.h
│   │   ├── parser.h
│   │   ├── parser.cpp
│   │   ├── run.h
│   │   ├── run.cpp
│   │   ├── dgst.h
│   │   └── dgst.cpp
│   │
│   ├── crypto/
│   │   ├── aes128/             AES-128 блок (обёртка OpenSSL EVP)
│   │   │   ├── aes128.h
│   │   │   └── aes128.cpp
│   │   ├── aead/
│   │   │   ├── encrypt_then_mac.h
│   │   │   ├── encrypt_then_mac.cpp
│   │   │   └── gcm/            GCM (NIST SP 800-38D)
│   │   │       ├── gcm.h
│   │   │       └── gcm.cpp
│   │   ├── hash/
│   │   │   ├── sha256/         SHA-256 с нуля (FIPS 180-4)
│   │   │   │   ├── sha256.h
│   │   │   │   └── sha256.cpp
│   │   │   ├── sha3_256/       SHA3-256 через OpenSSL EVP
│   │   │   │   ├── sha3_256.h
│   │   │   │   └── sha3_256.cpp
│   │   │   └── hash_stream/    Потоковое хеширование файлов
│   │   │       ├── hash_stream.h
│   │   │       └── hash_stream.cpp
│   │   ├── hmac/               HMAC-SHA256 (RFC 2104)
│   │   │   ├── hmac.h
│   │   │   └── hmac.cpp
│   │   ├── kdf/
│   │   │   ├── pbkdf2.h        PBKDF2-HMAC-SHA256 (RFC 2898)
│   │   │   ├── pbkdf2.cpp
│   │   │   ├── hierarchy.h     derive_key (иерархия ключей)
│   │   │   └── hierarchy.cpp
│   │   ├── modes/
│   │   │   ├── ecb/
│   │   │   │   ├── ecb.h
│   │   │   │   └── ecb.cpp
│   │   │   ├── cbc/
│   │   │   │   ├── cbc.h
│   │   │   │   └── cbc.cpp
│   │   │   ├── cfb/
│   │   │   │   ├── cfb.h
│   │   │   │   └── cfb.cpp
│   │   │   ├── ofb/
│   │   │   │   ├── ofb.h
│   │   │   │   └── ofb.cpp
│   │   │   ├── ctr/
│   │   │   │   ├── ctr.h
│   │   │   │   └── ctr.cpp
│   │   │   └── padding/        Дополнение PKCS#7
│   │   │       ├── padding.h
│   │   │       └── padding.cpp
│   │   └── csprng/             CSPRNG (OpenSSL RAND_bytes)
│   │       ├── csprng.h
│   │       └── csprng.cpp
│   │
│   └── utils/
│       ├── hex/                Преобразование hex ↔ bytes
│       │   ├── hex.h
│       │   └── hex.cpp
│       └── file_io/            Бинарный файловый ввод-вывод
│           ├── file_io.h
│           └── file_io.cpp
│
├── tests/                      Модульные тесты (GoogleTest)
│   ├── CMakeLists.txt
│   ├── test_aes128.cpp
│   ├── test_padding.cpp
│   ├── test_hex.cpp
│   ├── test_ecb.cpp
│   ├── test_cbc.cpp
│   ├── test_cfb.cpp
│   ├── test_ofb.cpp
│   ├── test_ctr.cpp
│   ├── test_csprng.cpp
│   ├── test_sha256.cpp
│   ├── test_sha3_256.cpp
│   ├── test_hmac.cpp
│   ├── test_pbkdf2.cpp
│   ├── test_gcm.cpp
│   └── test_encrypt_then_mac.cpp
│
├── scripts/                    Приёмочные тесты
│   ├── test_sprint1.sh
│   ├── test_sprint2.sh
│   ├── test_sprint3.sh
│   ├── test_sprint4.sh
│   ├── test_sprint5.sh
│   ├── test_sprint6.sh
│   └── gen_nist_data.sh        Генерация данных для NIST STS
│
├── docs/
│   └── TESTING.md              Результаты NIST STS
│
└── README.md
```

## Возможности

- AES-128 в режимах ECB, CBC, CFB, OFB, CTR, GCM
- Encrypt-then-MAC (CTR + HMAC-SHA256) как `--mode etm`
- Дополнение PKCS#7 для блочных режимов (ECB, CBC)
- Потоковое шифрование, расшифрование и хеширование
- Генерация случайного IV/nonce через CSPRNG с записью в файл
- Необязательная генерация ключа с предупреждением о слабом ключе
- SHA-256, реализованный с нуля (FIPS 180-4)
- SHA3-256 через OpenSSL EVP
- HMAC-SHA256 с проверкой (`dgst --hmac --verify`)
- PBKDF2-HMAC-SHA256 и `derive_key` для иерархии ключей
- Подкоманда `dgst`, совместимая с `sha256sum` / `openssl dgst`
- Модульные тесты с векторами NIST и тестами совместимости с OpenSSL
- Проверка CSPRNG с помощью NIST STS

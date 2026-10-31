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

## Аргументы

### Шифрование / расшифрование

| Флаг          | Описание                                                  |
|---------------|-----------------------------------------------------------|
| `--algorithm` | Алгоритм шифра. Сейчас только `aes`.                       |
| `--mode`      | Режим шифра: `ecb`, `cbc`, `cfb`, `ofb`, `ctr`.            |
| `--encrypt`   | Зашифровать входной файл.                                  |
| `--decrypt`   | Расшифровать входной файл.                                 |
| `--key`       | 16-байтовый ключ AES-128 в виде 32-символьной hex-строки.  |
| `--iv`        | 16-байтовый IV в виде 32-символьной hex-строки. Разрешён   |
|               | только с `--decrypt` и только для `cbc`, `cfb`, `ofb`, `ctr`.|
| `--input`     | Путь к входному файлу.                                     |
| `--output`    | Путь к выходному файлу. Необязателен; по умолчанию          |
|               | `<input>.enc` для шифрования и `<input>.dec` для           |
|               | расшифрования.                                             |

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
├── Makefile                    Удобная обёртка вокруг CMake
├── main.cpp                    Точка входа CLI и диспетчеризация подкоманд
├── src/
│   ├── cli/                    Разбор аргументов, логика запуска, dgst
│   ├── crypto/
│   │   ├── aes128/             Примитива блока AES-128 (обёртка OpenSSL)
│   │   ├── hash/
│   │   │   ├── sha256/         SHA-256 с нуля (FIPS 180-4)
│   │   │   ├── sha3_256/       SHA3-256 через OpenSSL EVP
│   │   │   └── hash_stream.*   Потоковое хеширование файлов
│   │   ├── modes/
│   │   │   ├── ecb/            Режим ECB
│   │   │   ├── cbc/            Режим CBC
│   │   │   ├── cfb/            Режим CFB
│   │   │   ├── ofb/            Режим OFB
│   │   │   ├── ctr/            Режим CTR
│   │   │   └── padding/        Дополнение PKCS#7
│   │   └── utils/
│   │       ├── file_io/        Бинарный файловый ввод-вывод
│   │       └── hex/            Преобразование hex
│   ├── csprng/                 Криптографически стойкие случайные числа
│   └── ...
├── tests/                      Модульные тесты (GoogleTest)
├── scripts/                    Скрипты приёмочных тестов
├── docs/                       Документация по тестированию
└── README.md
```

## Возможности

- AES-128 в режимах ECB, CBC, CFB, OFB и CTR
- Дополнение PKCS#7 для блочных режимов (ECB, CBC)
- Потоковое шифрование, расшифрование и хеширование
- Генерация случайного IV через CSPRNG с записью в выходной файл
- Необязательная генерация ключа с предупреждением о слабом ключе
- SHA-256, реализованный с нуля (FIPS 180-4)
- SHA3-256 через OpenSSL EVP
- Подкоманда `dgst`, совместимая с `sha256sum` / `openssl dgst`
- Модульные тесты с векторами NIST и тестами совместимости с OpenSSL
- Проверка CSPRNG с помощью NIST STS


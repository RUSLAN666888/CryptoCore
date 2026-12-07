# CryptoCore — API Reference

Документация описывает **публичный C++ API, который присутствует в исходниках проекта**. CryptoCore не предоставляет Python-пакет `cryptocore.*`: названия `cryptocore.aes`, `cryptocore.modes` и т. п. из требований Sprint 8 здесь сопоставлены с C++ namespace и заголовочными файлами.

## Содержание

- [Версия и совместимость](#версия-и-совместимость)
- [Архитектура и зависимости модулей](#архитектура-и-зависимости-модулей)
- [AES-128](#aes-128)
- [Режимы шифрования](#режимы-шифрования)
- [Padding PKCS7](#padding-pkcs7)
- [Хеш-функции](#хеш-функции)
- [HMAC](#hmac)
- [AEAD и Encrypt-then-MAC](#aead-и-encrypt-then-mac)
- [Получение ключей](#получение-ключей)
- [CSPRNG](#csprng)
- [Утилиты](#утилиты)
- [CLI API](#cli-api)
- [Ограничения и замечания безопасности](#ограничения-и-замечания-безопасности)

## Версия и совместимость

- Версия проекта: в текущем исходном дереве отдельный номер версии не задан.
- Язык: C++20.
- Сборка: CMake 3.16 или новее.
- Криптографическая зависимость: OpenSSL Crypto (README проекта указывает OpenSSL 1.1.1+).
- Библиотека собирается как статическая цель CMake `cryptocore_lib`; CLI — как исполняемая цель `CryptoCore`.
- Публичные объявления находятся в `src/`. Заголовки подключаются по include-директориям, заданным в корневом `CMakeLists.txt`.

Пример подключения в C++:

```cpp
#include "aes128.h"
#include "cbc.h"
#include "sha256.h"
```

Сигнатуры ниже приведены в терминах C++ типов. `std::uint8_t` — беззнаковый байт, `std::size_t` — размер/длина в байтах.

## Архитектура и зависимости модулей

```text
CLI (parser / run / dgst)
  ├── AES-128 primitive ── OpenSSL Crypto
  ├── modes: ECB / CBC / CFB / OFB / CTR
  │     └── PKCS#7 padding (для ECB и CBC)
  ├── AEAD: GCM
  │     └── AES-128 primitive + GHASH
  ├── Encrypt-then-MAC
  │     ├── CTR logic + AES-128
  │     ├── HMAC-SHA256
  │     └── key hierarchy (derive_key)
  ├── Hash: SHA-256 / SHA3-256
  │     └── SHA3-256 ──── OpenSSL EVP
  ├── KDF: PBKDF2-HMAC-SHA256 / hierarchy
  │     └── HMAC-SHA256 ─ SHA-256
  ├── CSPRNG ──────────── OpenSSL RAND_bytes
  └── utilities: hex / binary file I/O
```

В исходном проекте CMAC не обнаружен и не документируется как доступный API. Для MAC реализован HMAC-SHA256.

## AES-128

**Заголовок:** `src/crypto/aes128/aes128.h`  
**Namespace:** `cryptocore::aes128`

Константы и типы:

```cpp
inline constexpr std::size_t BLOCK_SIZE = 16;
inline constexpr std::size_t KEY_SIZE = 16;
using Block = std::array<std::uint8_t, BLOCK_SIZE>;
using Key = std::array<std::uint8_t, KEY_SIZE>;
```

### `Block encrypt_block(const Block& block, const Key& key)`

Шифрует ровно один 16-байтовый блок AES-128.

- `block`: 16 байт открытого текста.
- `key`: 16-байтовый ключ AES-128.
- Возвращает: 16-байтовый шифротекст (`Block`).
- Ошибки: `std::runtime_error`, если OpenSSL не смог инициализировать или выполнить операцию.
- Пример:

```cpp
cryptocore::aes128::Key key{};
cryptocore::aes128::Block plaintext{};
auto ciphertext = cryptocore::aes128::encrypt_block(plaintext, key);
```

### `Block decrypt_block(const Block& block, const Key& key)`

Расшифровывает ровно один 16-байтовый блок AES-128.

- `block`: 16 байт шифротекста.
- `key`: 16-байтовый ключ AES-128.
- Возвращает: 16-байтовый открытый текст.
- Ошибки: `std::runtime_error` при сбое OpenSSL.
- Пример:

```cpp
auto plaintext = cryptocore::aes128::decrypt_block(ciphertext, key);
```

**Важно:** примитив не добавляет/удаляет padding и не реализует режим шифрования. Для файлов и сообщений произвольной длины используйте `cryptocore::modes` или `cryptocore::aead`.

## Режимы шифрования

Общие параметры потоковых функций: `utils::FileReader& in`, `utils::FileWriter& out`, `const aes128::Key& key`. Потоки должны быть открыты до вызова. Функции читают вход до EOF и пишут результат в выходной поток. Ошибки ввода-вывода представлены `utils::FileError`; сбои AES обычно представлены `std::runtime_error`.

### ECB — `cryptocore::modes::ecb`

**Заголовок:** `ecb.h`

```cpp
void encrypt_stream(utils::FileReader& in, utils::FileWriter& out,
                    const aes128::Key& key);
void decrypt_stream(utils::FileReader& in, utils::FileWriter& out,
                    const aes128::Key& key);
```

Обе функции используют PKCS#7. `decrypt_stream` может выбросить `padding::PaddingError` при некорректном padding или `std::runtime_error` при некорректной длине шифротекста.

Пример:

```cpp
utils::FileReader in("plain.bin");
utils::FileWriter out("cipher.bin");
cryptocore::modes::ecb::encrypt_stream(in, out, key);
```

**Безопасность:** ECB раскрывает повторяющиеся блоки и не обеспечивает целостность. Использовать только для учебных тестов/совместимости, не для защиты реальных данных.

### CBC — `cryptocore::modes::cbc`

**Заголовок:** `cbc.h`

```cpp
void encrypt_stream(utils::FileReader& in, utils::FileWriter& out,
                    const aes128::Key& key, const aes128::Block& iv);
void decrypt_stream(utils::FileReader& in, utils::FileWriter& out,
                    const aes128::Key& key, const aes128::Block& iv);
```

- `iv`: ровно 16 байт.
- Используется PKCS#7.
- Расшифрование может выбросить `padding::PaddingError` или `std::runtime_error` при неверной длине.
- CBC сам по себе не аутентифицирует данные. Для реального применения необходим отдельный MAC с корректной схемой Encrypt-then-MAC; предпочтительнее GCM.

### CFB — `cryptocore::modes::cfb`

**Заголовок:** `cfb.h`

```cpp
void encrypt_stream(utils::FileReader& in, utils::FileWriter& out,
                    const aes128::Key& key, const aes128::Block& iv);
void decrypt_stream(utils::FileReader& in, utils::FileWriter& out,
                    const aes128::Key& key, const aes128::Block& iv);
```

- `iv`: 16 байт.
- CFB использует 128-битные сегменты.
- Padding не применяется; последний сегмент может быть неполным.
- Не обеспечивает аутентификацию или целостность.

### OFB — `cryptocore::modes::ofb`

**Заголовок:** `ofb.h`

```cpp
void encrypt_stream(utils::FileReader& in, utils::FileWriter& out,
                    const aes128::Key& key, const aes128::Block& iv);
void decrypt_stream(utils::FileReader& in, utils::FileWriter& out,
                    const aes128::Key& key, const aes128::Block& iv);
```

- `iv`: 16 байт.
- Padding не применяется; последний блок может быть неполным.
- Не обеспечивает аутентификацию или целостность.

### CTR — `cryptocore::modes::ctr`

**Заголовок:** `ctr.h`

```cpp
void encrypt_stream(utils::FileReader& in, utils::FileWriter& out,
                    const aes128::Key& key, const aes128::Block& iv);
void decrypt_stream(utils::FileReader& in, utils::FileWriter& out,
                    const aes128::Key& key, const aes128::Block& iv);
```

- `iv`: 16-байтовое начальное значение счётчика.
- Padding не применяется; последний блок может быть неполным.
- Повторное использование пары key/counter небезопасно.
- CTR не обеспечивает аутентификацию или целостность.

### Padding PKCS#7

**Заголовок:** `padding.h`  
**Namespace:** `cryptocore::modes::padding`

#### `class PaddingError : public std::runtime_error`

Исключение для некорректного padding. Причиной может быть повреждённый шифротекст или неверный ключ. Частично расшифрованные данные нельзя использовать.

#### `std::vector<std::uint8_t> pad(const std::vector<std::uint8_t>& data)`

Добавляет PKCS#7 padding для блока AES размером 16 байт. Если исходная длина кратна 16, добавляется полный блок из `0x10`.

- Параметр: исходные байты произвольной длины.
- Возвращает: вектор, длина которого кратна 16.
- Исключения: согласно заголовку функция не выбрасывает исключений.

#### `std::vector<std::uint8_t> unpad(const std::vector<std::uint8_t>& data)`

Проверяет и удаляет PKCS#7 padding.

- Параметр: непустой вектор длиной, кратной 16.
- Возвращает: данные без padding.
- Ошибки: `std::runtime_error`, если длина или байты padding некорректны.

## Хеш-функции

### SHA-256 — `cryptocore::hash::sha256`

**Заголовок:** `sha256.h`

```cpp
inline constexpr std::size_t DIGEST_SIZE = 32;
inline constexpr std::size_t BLOCK_SIZE = 64;
using Digest = std::array<std::uint8_t, DIGEST_SIZE>;

class SHA256 {
public:
    SHA256();
    void update(const std::uint8_t* data, std::size_t size);
    void update(const std::string& data);
    Digest digest();
};

Digest hash(const std::uint8_t* data, std::size_t size);
std::string to_hex(const Digest& digest);
```

`SHA256` — потоковый/инкрементальный хешер, реализующий SHA-256 по FIPS 180-4.

- `update(data, size)`: добавляет `size` байт; допускается несколько вызовов.
- `update(string)`: строковая перегрузка.
- `digest()`: финализирует объект и возвращает 32 байта. После финализации объект нельзя продолжать обновлять.
- `hash(data, size)`: одноразовый хеш буфера.
- `to_hex(digest)`: нижний регистр, 64 hex-символа.
- `update` принимает указатель и длину; вызывающая сторона отвечает за валидность указателя для ненулевой длины.

Пример:

```cpp
cryptocore::hash::sha256::SHA256 h;
h.update("abc");
auto digest = h.digest();
auto hex = cryptocore::hash::sha256::to_hex(digest);
```

### SHA3-256 — `cryptocore::hash::sha3_256`

**Заголовок:** `sha3_256.h`

```cpp
inline constexpr std::size_t DIGEST_SIZE = 32;
using Digest = std::array<std::uint8_t, DIGEST_SIZE>;
Digest hash(const std::uint8_t* data, std::size_t size);
std::string to_hex(const Digest& digest);
```

- `hash(data, size)`: вычисляет SHA3-256 для буфера и возвращает 32-байтовый дайджест.
- Реализация использует OpenSSL EVP.
- Ошибки: `std::runtime_error` при сбое OpenSSL.
- `to_hex`: преобразует дайджест в 64 hex-символа нижнего регистра.

### SHA-256 для файла — `cryptocore::hash`

**Заголовок:** `hash_stream.h`

```cpp
sha256::Digest sha256_file(utils::FileReader& in);
```

Потоково вычисляет SHA-256 файла через `FileReader`, используя память, не зависящую от размера файла. Выбрасывает `utils::FileError` при ошибке чтения.

## HMAC

**Заголовок:** `hmac.h`  
**Namespace:** `cryptocore::mac::hmac`

```cpp
using Digest = cryptocore::hash::sha256::Digest;

Digest compute(const std::vector<std::uint8_t>& key,
               const std::uint8_t* data, std::size_t size);
Digest compute(const std::vector<std::uint8_t>& key,
               const std::string& data);
Digest compute_file(const std::vector<std::uint8_t>& key,
                    utils::FileReader& in);
bool verify(const Digest& expected, const Digest& computed);
std::string to_hex(const Digest& digest);
```

- `compute(key, data, size)`: HMAC-SHA256 для буфера; ключ любой длины.
- `compute(key, string)`: строковая перегрузка.
- `compute_file(key, in)`: потоковый HMAC файла; может выбросить `utils::FileError` или `std::runtime_error` при сбое SHA-256.
- Возвращаемый `Digest`: 32 байта.
- `verify(expected, computed)`: возвращает `true`, если теги совпадают. Реализация предназначена для сравнения за постоянное время.
- `to_hex`: 64 hex-символа нижнего регистра.

Пример:

```cpp
std::vector<std::uint8_t> mac_key = {1, 2, 3};
auto tag = cryptocore::mac::hmac::compute(mac_key, std::string("message"));
bool valid = cryptocore::mac::hmac::verify(tag, tag);
```

## AEAD и Encrypt-then-MAC

### GCM — `cryptocore::aead::gcm`

**Заголовок:** `gcm.h`

```cpp
class GcmError : public std::runtime_error;
using AuthenticationError = GcmError;
inline constexpr std::size_t NONCE_SIZE = 12;
inline constexpr std::size_t TAG_SIZE = 16;
using Nonce = std::array<std::uint8_t, NONCE_SIZE>;

std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>>
encrypt(const std::vector<std::uint8_t>& plaintext,
        const std::vector<std::uint8_t>& aad,
        const aes128::Key& key,
        const std::vector<std::uint8_t>& iv);

std::vector<std::uint8_t>
decrypt(const std::vector<std::uint8_t>& ciphertext,
        const std::vector<std::uint8_t>& aad,
        const std::vector<std::uint8_t>& tag,
        const aes128::Key& key,
        const std::vector<std::uint8_t>& iv);

std::vector<std::uint8_t> encrypt_with_nonce(
    const std::vector<std::uint8_t>& plaintext,
    const aes128::Key& key, const Nonce& nonce,
    const std::vector<std::uint8_t>& aad);

std::vector<std::uint8_t> decrypt_with_nonce(
    const Nonce& nonce, const std::vector<std::uint8_t>& ciphertext,
    const std::vector<std::uint8_t>& tag,
    const aes128::Key& key, const std::vector<std::uint8_t>& aad);

void encrypt_file(utils::FileReader& in, utils::FileWriter& out,
                  const aes128::Key& key,
                  const std::vector<std::uint8_t>& aad);
void decrypt_file(utils::FileReader& in, utils::FileWriter& out,
                  const aes128::Key& key,
                  const std::vector<std::uint8_t>& aad);
```

`encrypt` возвращает пару `{ciphertext, tag}`. `decrypt` проверяет тег и возвращает открытый текст только при успешной аутентификации; при провале выбрасывает `GcmError` (`AuthenticationError` — alias).

- `plaintext`, `ciphertext`, `aad`, `tag`, `iv`: байтовые векторы.
- `key`: 16-байтовый AES-128 ключ.
- Для GCM nonce в CLI и файловом формате — 12 байт; tag — 16 байт.
- AAD аутентифицируется, но не шифруется.
- `encrypt_with_nonce`/`decrypt_with_nonce` предоставляют API с nonce фиксированного типа `Nonce`.
- `encrypt_file`/`decrypt_file` предоставляют файловый интерфейс, но текущая реализация загружает весь файл в память; подробный формат контейнера приведён в [USERGUIDE.md](USERGUIDE.md).

Пример работы с буферами:

```cpp
std::vector<std::uint8_t> plaintext = {'h','i'};
std::vector<std::uint8_t> aad = {'v','1'};
std::vector<std::uint8_t> nonce(12, 0); // только демонстрационный пример

auto [ciphertext, tag] = cryptocore::aead::gcm::encrypt(
    plaintext, aad, key, nonce);
auto recovered = cryptocore::aead::gcm::decrypt(
    ciphertext, aad, tag, key, nonce);
```

**Безопасность:** nonce нельзя повторно использовать с тем же ключом. Для реальных данных используйте уникальный nonce, например полученный из CSPRNG; не используйте демонстрационный нулевой nonce.

### Encrypt-then-MAC — `cryptocore::aead`

**Заголовок:** `encrypt_then_mac.h`

```cpp
class AuthenticationError : public std::runtime_error;
inline constexpr std::size_t IV_SIZE = 16;
inline constexpr std::size_t TAG_SIZE = 32;

void encrypt_file(utils::FileReader& in, utils::FileWriter& out,
                  const std::vector<std::uint8_t>& master_key,
                  const std::vector<std::uint8_t>& aad);
void decrypt_file(utils::FileReader& in, utils::FileWriter& out,
                  const std::vector<std::uint8_t>& master_key,
                  const std::vector<std::uint8_t>& aad);
```

Схема использует AES-CTR для конфиденциальности и HMAC-SHA256 для аутентификации. Из master key выводятся независимые ключи с контекстами `"encryption"` (16 байт) и `"authentication"` (32 байта). Формат: `IV || ciphertext || HMAC`.

- `master_key`: вектор не короче 16 байт; иначе `std::invalid_argument`.
- `aad`: дополнительные аутентифицируемые данные.
- `decrypt_file`: проверяет MAC до расшифрования; при ошибке выбрасывает `AuthenticationError`.
- Также возможны `utils::FileError` и `std::runtime_error` при проблемах ввода-вывода/криптографических операциях.

**Замечание реализации:** текущая реализация ETM читает содержимое файла в память целиком; не подходит для файлов размером больше доступной памяти.

## Получение ключей

### PBKDF2-HMAC-SHA256 — `cryptocore::kdf`

**Заголовок:** `pbkdf2.h`

```cpp
class KdfError : public std::runtime_error;

std::vector<std::uint8_t> pbkdf2_hmac_sha256(
    const std::vector<std::uint8_t>& password,
    const std::vector<std::uint8_t>& salt,
    std::uint32_t iterations,
    std::size_t dklen);
```

Реализует PBKDF2-HMAC-SHA256.

- `password`: байты пароля (кодировку строки выбирает вызывающая сторона).
- `salt`: байты salt.
- `iterations`: число итераций, должно быть больше нуля.
- `dklen`: требуемая длина результата в байтах, должна быть больше нуля.
- Возвращает: ровно `dklen` байт.
- Ошибки: `KdfError`, если `iterations == 0` или `dklen == 0`; возможны исключения HMAC/выделения памяти.

Пример:

```cpp
std::vector<std::uint8_t> password = {'p','a','s','s'};
std::vector<std::uint8_t> salt(16, 0x5a);
auto derived = cryptocore::kdf::pbkdf2_hmac_sha256(
    password, salt, 100000, 32);
```

CLI-обёртка `derive` описана в разделе [CLI API](#cli-api); она вызывает эту функцию.

### Иерархия ключей — `cryptocore::kdf::hierarchy`

**Заголовок:** `hierarchy.h`

```cpp
std::vector<std::uint8_t> derive_key(
    const std::vector<std::uint8_t>& master_key,
    const std::string& context,
    std::size_t length);
```

Выводит ключ произвольной положительной длины на основе HMAC-SHA256 блоков `HMAC(master_key, context || INT_32_BE(counter))`.

- `master_key`: исходный ключ в байтах.
- `context`: строковый контекст разделения назначения ключа.
- `length`: требуемая длина в байтах; должен быть больше нуля.
- Возвращает: вектор длиной `length`.
- Ошибки: `std::invalid_argument`, если `length == 0`; возможны исключения HMAC/выделения памяти.

Пример:

```cpp
auto subkey = cryptocore::kdf::hierarchy::derive_key(
    master_key, "encryption", 16);
```

## CSPRNG

**Заголовок:** `csprng.h`  
**Namespace:** `cryptocore::csprng`

```cpp
class RandomError : public std::runtime_error;
void generate_random_bytes(std::uint8_t* buffer, std::size_t size);
std::vector<std::uint8_t> generate_random_bytes(std::size_t size);
```

Генерирует криптографически стойкие случайные байты с помощью OpenSSL `RAND_bytes()`.

- Указательная перегрузка заполняет `buffer` длиной не менее `size` байт; `size == 0` разрешён.
- Векторная перегрузка возвращает вектор указанного размера.
- Ошибки: `RandomError`, если генератор OpenSSL не смог выдать случайные данные.
- Применение: ключи, IV/nonce и salt. Не заменяйте CSPRNG обычным `rand()`.

## Утилиты

### Hex — `cryptocore::utils`

**Заголовок:** `hex.h`

```cpp
class HexError : public std::invalid_argument;
std::vector<std::uint8_t> hex_to_bytes(const std::string& hex);
std::string bytes_to_hex(const std::vector<std::uint8_t>& bytes);
```

- `hex_to_bytes`: принимает hex в верхнем или нижнем регистре; длина должна быть чётной. Пустая строка даёт пустой вектор. `HexError` при нечётной длине или недопустимом символе.
- `bytes_to_hex`: кодирует байты в нижний регистр, два символа на байт; согласно заголовку не выбрасывает исключений.

### Файловый ввод-вывод — `cryptocore::utils`

**Заголовок:** `file_io.h`

#### `class FileError : public std::runtime_error`

Исключение при невозможности открыть, прочитать, позиционировать или записать файл.

#### `class FileReader`

```cpp
explicit FileReader(const std::string& path);
std::size_t read(std::uint8_t* buffer, std::size_t max_bytes);
void seek(std::size_t offset);
std::size_t tell();
std::size_t size();
bool eof();
```

- Конструктор открывает файл для бинарного чтения; `FileError`, если открыть не удалось.
- `read`: читает не более `max_bytes`, возвращает фактическое количество; 0 означает EOF.
- `seek`: абсолютное смещение от начала файла в байтах.
- `tell`: текущая позиция в байтах.
- `size`: количество байт от текущей позиции до конца файла.
- `eof`: сообщает, достигнут ли EOF последним чтением.
- Ошибки операций: `FileError`.

#### `class FileWriter`

```cpp
explicit FileWriter(const std::string& path);
void write(const std::uint8_t* data, std::size_t size);
```

Конструктор открывает бинарный файл для записи и усекает существующий файл. `write` записывает ровно `size` байт; ошибки открытия/записи — `FileError`.

#### `std::vector<std::uint8_t> read_file(const std::string& path)`

Считывает весь файл в память. `FileError` при ошибке. Не рекомендуется для больших файлов; используйте `FileReader`.

#### `void write_file(const std::string& path, const std::vector<std::uint8_t>& data)`

Записывает байты в файл, перезаписывая существующее содержимое. `FileError` при ошибке.

## CLI API

CLI — отдельная исполняемая программа, а не часть публичной C++ библиотеки.

### Основная команда

```text
CryptoCore --algorithm aes --mode <ecb|cbc|cfb|ofb|ctr|gcm|etm> \
  --encrypt|--decrypt [--key HEX] [--iv HEX] [--aad HEX] \
  --input FILE [--output FILE]
```

### `cryptocore dgst`

```text
CryptoCore dgst --algorithm <sha256|sha3-256> --input FILE \
  [--output FILE] [--hmac --key HEX [--verify FILE]]
```

### `CryptoCore derive`

```text
CryptoCore derive --password TEXT [--salt HEX] [--iterations N]
                  [--length N] [--algorithm pbkdf2] [--output FILE]
```

`derive` находится в отдельном CLI-модуле `src/cli/derive.cpp` (добавлен в Sprint 7). Пароль обязателен; по умолчанию используется PBKDF2-HMAC-SHA256, 100000 итераций и 32 байта результата. Если `--salt` не задан, генерируется случайный 16-байтовый salt. `--output` записывает только бинарные байты производного ключа; stdout в любом случае содержит `KEY_HEX  SALT_HEX`. Подробности и ограничения приведены в [USERGUIDE.md](USERGUIDE.md).

## Ограничения и замечания безопасности

1. AES-128 принимает ключ ровно 16 байт. Hex-ключ в CLI должен содержать 32 hex-символа.
2. GCM предпочтителен для большинства сценариев, где нужны конфиденциальность и целостность. Не повторяйте nonce с тем же ключом.
3. ECB, CBC, CFB, OFB и CTR не обеспечивают аутентификацию сами по себе. Для целостности используйте GCM или корректную схему AEAD/Encrypt-then-MAC.
4. CBC/ECB используют PKCS#7; неверный ключ или повреждение могут проявиться как ошибка padding, но padding не является механизмом аутентификации.
5. Не храните ключи в исходном коде, истории команд или общедоступных логах. Командная строка может быть видна другим процессам/пользователям системы.
6. Для парольных ключей используйте PBKDF2 с уникальным случайным salt и достаточно большим числом итераций; сохраняйте salt вместе с параметрами derivation.
7. Документация не является аудитом безопасности. Перед использованием для защиты важных данных требуется независимая проверка реализации.

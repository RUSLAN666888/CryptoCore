// src/cli/parser.cpp
#include "parser.h"

#include "hex.h"

#include <algorithm>
#include <string>
#include <vector>

namespace cryptocore::cli {

namespace {

using cryptocore::utils::hex_to_bytes;

/**
 * @brief Считывает значение, следующее за флагом, и продвигает индекс.
 *
 * @param argv Вектор аргументов.
 * @param argc Количество аргументов.
 * @param i    Индекс флага. При успехе продвигается за значение.
 * @param flag Имя флага, используется в сообщении об ошибке.
 * @return Строка значения.
 * @throws ParseError Если значение отсутствует.
 */
std::string take_value(char* argv[], int argc, int& i, const char* flag) {
    if (i + 1 >= argc) {
        throw ParseError(std::string(flag) + " requires a value");
    }
    ++i;
    return argv[i];
}

/**
 * @brief Разбирает ключ AES-128 из 32-символьной hex-строки.
 *
 * @throws ParseError Если строка не является корректным hex или её длина
 *         не равна 16 байтам.
 */
aes128::Key parse_key(const std::string& hex) {
    std::vector<std::uint8_t> bytes;
    try {
        bytes = hex_to_bytes(hex);
    } catch (const std::exception& e) {
        throw ParseError(std::string("--key is not valid hex: ") + e.what());
    }

    if (bytes.size() != aes128::KEY_SIZE) {
        throw ParseError(
            "--key must be exactly 32 hex characters ("
            + std::to_string(bytes.size() * 2) + " given)");
    }

    aes128::Key key{};
    std::copy(bytes.begin(), bytes.end(), key.begin());
    return key;
}

/**
 * @brief Выбрасывает исключение, если флаг уже встречался.
 *
 * @throws ParseError Если @p already_set равно true.
 */
void reject_duplicate(bool already_set, const char* flag) {
    if (already_set) {
        throw ParseError(std::string(flag) + " specified more than once");
    }
}

/**
 * @brief Разбирает 16-байтовый IV из 32-символьной hex-строки.
 *
 * @throws ParseError Если строка не является корректным hex или её длина
 *         не равна 16 байтам.
 */
aes128::Block parse_iv(const std::string& hex) {
    std::vector<std::uint8_t> bytes;
    try {
        bytes = hex_to_bytes(hex);
    } catch (const std::exception& e) {
        throw ParseError(std::string("--iv is not valid hex: ") + e.what());
    }

    if (bytes.size() != aes128::BLOCK_SIZE) {
        throw ParseError(
            "--iv must be exactly 32 hex characters ("
            + std::to_string(bytes.size() * 2) + " given)");
    }

    aes128::Block iv{};
    std::copy(bytes.begin(), bytes.end(), iv.begin());
    return iv;
}

} // namespace

Args parse(int argc, char* argv[]) {
    if (argc < 2) {
        throw ParseError("no arguments given");
    }

    Args args;
    bool algorithm_set = false;
    bool mode_set = false;
    bool key_set = false;
    bool iv_set = false;
    bool input_set = false;
    bool output_set = false;
    bool encrypt_set = false;
    bool decrypt_set = false;

    for (int i = 1; i < argc; ++i) {
        const std::string flag = argv[i];

        if (flag == "--algorithm") {
            reject_duplicate(algorithm_set, "--algorithm");
            const std::string value = take_value(argv, argc, i, "--algorithm");
            if (value != "aes") {
                throw ParseError("--algorithm must be 'aes' (got '" + value + "')");
            }
            args.algorithm = Algorithm::AES;
            algorithm_set = true;

        } else if (flag == "--mode") {
            reject_duplicate(mode_set, "--mode");
            const std::string value = take_value(argv, argc, i, "--mode");
            if (value == "ecb")      args.mode = Mode::ECB;
            else if (value == "cbc") args.mode = Mode::CBC;
            else if (value == "cfb") args.mode = Mode::CFB;
            else if (value == "ofb") args.mode = Mode::OFB;
            else if (value == "ctr") args.mode = Mode::CTR;
            else {
                throw ParseError(
                    "--mode must be one of: ecb, cbc, cfb, ofb, ctr (got '"
                    + value + "')");
            }
            mode_set = true;

        } else if (flag == "--encrypt") {
            reject_duplicate(encrypt_set, "--encrypt");
            args.operation = Operation::Encrypt;
            encrypt_set = true;

        } else if (flag == "--decrypt") {
            reject_duplicate(decrypt_set, "--decrypt");
            args.operation = Operation::Decrypt;
            decrypt_set = true;

        } else if (flag == "--key") {
            reject_duplicate(key_set, "--key");
            const std::string value = take_value(argv, argc, i, "--key");
            args.key = parse_key(value);
            key_set = true;

        } else if (flag == "--iv") {
            reject_duplicate(iv_set, "--iv");
            const std::string value = take_value(argv, argc, i, "--iv");
            args.iv = parse_iv(value);
            iv_set = true;

        } else if (flag == "--input") {
            reject_duplicate(input_set, "--input");
            const std::string value = take_value(argv, argc, i, "--input");
            if (value.empty()) {
                throw ParseError("--input must not be empty");
            }
            args.input = value;
            input_set = true;

        } else if (flag == "--output") {
            reject_duplicate(output_set, "--output");
            const std::string value = take_value(argv, argc, i, "--output");
            if (value.empty()) {
                throw ParseError("--output must not be empty");
            }
            args.output = value;
            output_set = true;

        } else {
            throw ParseError("unknown argument: " + flag);
        }
    }

    // ---- Обязательные аргументы ----
    if (!algorithm_set) {
        throw ParseError("missing required argument: --algorithm");
    }
    if (!mode_set) {
        throw ParseError("missing required argument: --mode");
    }
    if (!input_set) {
        throw ParseError("missing required argument: --input");
    }

    // ---- Операция ----
    if (encrypt_set && decrypt_set) {
        throw ParseError("--encrypt and --decrypt are mutually exclusive");
    }
    if (!encrypt_set && !decrypt_set) {
        throw ParseError("one of --encrypt or --decrypt is required");
    }

    // ---- Ключ: обязателен только для расшифрования ----
    if (decrypt_set && !key_set) {
        throw ParseError("missing required argument: --key");
    }

    // ---- Правила для IV ----
    if (iv_set && encrypt_set) {
        throw ParseError("--iv is not allowed when encrypting");
    }
    if (iv_set && args.mode == Mode::ECB) {
        throw ParseError("--iv is not used in ECB mode");
    }

    return args;
}

} // namespace cryptocore::cli

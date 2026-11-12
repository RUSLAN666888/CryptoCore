#include "parser.h"
#include "hex.h"

#include <algorithm>
#include <string>
#include <vector>

namespace cryptocore::cli {

namespace {

using cryptocore::utils::hex_to_bytes;

std::string take_value(char* argv[], int argc, int& i, const char* flag) {
    if (i + 1 >= argc) {
        throw ParseError(std::string(flag) + " requires a value");
    }
    ++i;
    return argv[i];
}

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

void reject_duplicate(bool already_set, const char* flag) {
    if (already_set) {
        throw ParseError(std::string(flag) + " specified more than once");
    }
}

std::vector<std::uint8_t> parse_iv(const std::string& hex) {
    std::vector<std::uint8_t> bytes;
    try {
        bytes = hex_to_bytes(hex);
    } catch (const std::exception& e) {
        throw ParseError(std::string("--iv is not valid hex: ") + e.what());
    }

    if (bytes.size() != 16 && bytes.size() != 12) {
        throw ParseError(
            "--iv must be 32 or 24 hex characters ("
            + std::to_string(bytes.size() * 2) + " given)");
    }
    return bytes;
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
    bool aad_set = false;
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
            else if (value == "gcm") args.mode = Mode::GCM;
            else if (value == "etm") args.mode = Mode::ETM;
            else {
                throw ParseError(
                    "--mode must be one of: ecb, cbc, cfb, ofb, ctr, gcm, etm"
                    " (got '" + value + "')");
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

        } else if (flag == "--aad") {
            reject_duplicate(aad_set, "--aad");
            const std::string value = take_value(argv, argc, i, "--aad");
            try {
                args.aad = hex_to_bytes(value);
            } catch (const std::exception& e) {
                throw ParseError(std::string("--aad is not valid hex: ") + e.what());
            }
            aad_set = true;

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

    // ---- Обязательные ----
    if (!algorithm_set) throw ParseError("missing required argument: --algorithm");
    if (!mode_set)      throw ParseError("missing required argument: --mode");
    if (!input_set)     throw ParseError("missing required argument: --input");

    // ---- Операция ----
    if (encrypt_set && decrypt_set) {
        throw ParseError("--encrypt and --decrypt are mutually exclusive");
    }
    if (!encrypt_set && !decrypt_set) {
        throw ParseError("one of --encrypt or --decrypt is required");
    }

    // ---- Ключ ----
    if (decrypt_set && !key_set) {
        throw ParseError("missing required argument: --key");
    }

    // ---- AAD: только для GCM и ETM ----
    if (aad_set && args.mode != Mode::GCM && args.mode != Mode::ETM) {
        throw ParseError("--aad is only used with --mode gcm or etm");
    }

    // ---- IV ----
    if (iv_set && encrypt_set) {
        throw ParseError("--iv is not allowed when encrypting");
    }
    if (iv_set && args.mode == Mode::ECB) {
        throw ParseError("--iv is not used in ECB mode");
    }
    if (iv_set && args.mode == Mode::ETM) {
        throw ParseError("--iv is not used in ETM mode");
    }
    if (iv_set && args.mode == Mode::GCM && args.iv->size() != 12) {
        throw ParseError("--iv for GCM must be 12 bytes (24 hex characters)");
    }
    if (iv_set &&
        (args.mode == Mode::CBC || args.mode == Mode::CFB ||
         args.mode == Mode::OFB || args.mode == Mode::CTR) &&
        args.iv->size() != 16) {
        throw ParseError("--iv must be 16 bytes (32 hex characters)");
    }

    return args;
}

} // namespace cryptocore::cli

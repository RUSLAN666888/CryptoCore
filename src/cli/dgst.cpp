// src/cli/dgst.cpp
#include "dgst.h"

#include "file_io.h"
#include "hash_stream.h"
#include "hex.h"
#include "hmac.h"
#include "sha256.h"
#include "sha3_256.h"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace cryptocore::cli {

namespace {

enum class Algo { SHA256, SHA3_256 };

Algo parse_algo(const std::string& name) {
    if (name == "sha256")   return Algo::SHA256;
    if (name == "sha3-256") return Algo::SHA3_256;
    throw std::invalid_argument(
        "--algorithm must be one of: sha256, sha3-256 (got '" + name + "')");
}

std::string take_value(char* argv[], int argc, int& i, const char* flag) {
    if (i + 1 >= argc) {
        throw std::invalid_argument(std::string(flag) + " requires a value");
    }
    ++i;
    return argv[i];
}

std::vector<std::uint8_t> parse_hmac_key(const std::string& hex) {
    try {
        return cryptocore::utils::hex_to_bytes(hex);
    } catch (const std::exception& e) {
        throw std::invalid_argument(std::string("--key is not valid hex: ")
                                    + e.what());
    }
}

/**
 * @brief Считывает ожидаемый hex-дайджест из первого токена файла.
 *
 * @throws std::runtime_error Если файл не удаётся открыть или он
 *         не содержит ни одного токена.
 */
std::string read_expected_hmac(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        throw std::runtime_error("cannot open verify file: " + path);
    }

    std::string token;
    in >> token;
    if (token.empty()) {
        throw std::runtime_error("verify file contains no digest: " + path);
    }
    return token;
}

/**
 * @brief Вычисляет дайджест или HMAC в виде hex-строки в нижнем регистре.
 *
 * SHA-256 и HMAC-SHA256 обрабатываются потоково. SHA3-256 вычисляется
 * по всему файлу через OpenSSL EVP.
 */
std::string compute_hex(Algo algo, bool hmac,
                        const std::string& input,
                        const std::vector<std::uint8_t>& key) {
    if (hmac) {
        cryptocore::utils::FileReader in(input);
        return cryptocore::mac::hmac::to_hex(
            cryptocore::mac::hmac::compute_file(key, in));
    }

    if (algo == Algo::SHA256) {
        cryptocore::utils::FileReader in(input);
        return cryptocore::hash::sha256::to_hex(
            cryptocore::hash::sha256_file(in));
    }

    // SHA3-256: читаем весь файл, хешируем через OpenSSL EVP.
    const auto data = cryptocore::utils::read_file(input);
    return cryptocore::hash::sha3_256::to_hex(
        cryptocore::hash::sha3_256::hash(data.data(), data.size()));
}

} // namespace

int run_dgst(int argc, char* argv[]) {
    // argv[0] = "cryptocore", argv[1] = "dgst"
    Algo algo = Algo::SHA256;
    bool algo_set = false;
    std::string input;
    bool input_set = false;
    std::string output;
    bool output_set = false;
    bool hmac = false;
    std::vector<std::uint8_t> key;
    bool key_set = false;
    std::string verify_file;
    bool verify_set = false;

    for (int i = 2; i < argc; ++i) {
        const std::string flag = argv[i];

        if (flag == "--algorithm") {
            algo = parse_algo(take_value(argv, argc, i, "--algorithm"));
            algo_set = true;
        } else if (flag == "--input") {
            input = take_value(argv, argc, i, "--input");
            input_set = true;
        } else if (flag == "--output") {
            output = take_value(argv, argc, i, "--output");
            output_set = true;
        } else if (flag == "--hmac") {
            hmac = true;
        } else if (flag == "--key") {
            key = parse_hmac_key(take_value(argv, argc, i, "--key"));
            key_set = true;
        } else if (flag == "--verify") {
            verify_file = take_value(argv, argc, i, "--verify");
            verify_set = true;
        } else {
            throw std::invalid_argument("unknown argument: " + flag);
        }
    }

    // ---- Обязательные аргументы ----
    if (!algo_set) {
        throw std::invalid_argument("missing required argument: --algorithm");
    }
    if (!input_set) {
        throw std::invalid_argument("missing required argument: --input");
    }

    // ---- Правила HMAC ----
    if (hmac) {
        if (!key_set) {
            throw std::invalid_argument(
                "--key is required when --hmac is given");
        }
        if (algo != Algo::SHA256) {
            throw std::invalid_argument(
                "--hmac is only supported with --algorithm sha256");
        }
    } else if (key_set) {
        throw std::invalid_argument("--key is only used with --hmac");
    }

    // ---- Правила verify ----
    if (verify_set) {
        if (!hmac) {
            throw std::invalid_argument("--verify is only used with --hmac");
        }
        if (output_set) {
            throw std::invalid_argument(
                "--verify and --output are mutually exclusive");
        }
    }

    // ---- Вычисление ----
    const std::string computed = compute_hex(algo, hmac, input, key);

    // ---- Режим verify ----
    if (verify_set) {
        const std::string expected = read_expected_hmac(verify_file);

        if (expected == computed) {
            std::cout << "[OK] HMAC verification successful\n";
            return 0;
        }

        std::cerr << "[ERROR] HMAC verification failed\n";
        return 1;
    }

    // ---- Обычный вывод ----
    const std::string line = computed + "  " + input + "\n";

    if (output_set) {
        std::ofstream out(output, std::ios::binary | std::ios::trunc);
        if (!out) {
            throw std::runtime_error("cannot open output file: " + output);
        }
        out << line;
    } else {
        std::cout << line;
    }

    return 0;
}

} // namespace cryptocore::cli

#include "dgst.h"

#include "file_io.h"
#include "sha256.h"
#include "sha3_256.h"
#include "hash_stream.h"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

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

} // namespace

int run_dgst(int argc, char* argv[]) {
    // argv[0] = "cryptocore", argv[1] = "dgst"
    Algo algo = Algo::SHA256;
    bool algo_set = false;
    std::string input;
    bool input_set = false;
    std::string output;
    bool output_set = false;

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
        } else {
            throw std::invalid_argument("unknown argument: " + flag);
        }
    }

    if (!algo_set) {
        throw std::invalid_argument("missing required argument: --algorithm");
    }
    if (!input_set) {
        throw std::invalid_argument("missing required argument: --input");
    }

    std::string hex;

    if (algo == Algo::SHA256) {
        // Stream the file through our own SHA-256.
        cryptocore::utils::FileReader in(input);
        hex = cryptocore::hash::sha256::to_hex(cryptocore::hash::sha256_file(in));
    } else {
        // SHA3-256 via OpenSSL: read the file whole for simplicity.
        const auto data = cryptocore::utils::read_file(input);
        hex = cryptocore::hash::sha3_256::to_hex(
            cryptocore::hash::sha3_256::hash(data.data(), data.size()));
    }

    const std::string line = hex + "  " + input + "\n";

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

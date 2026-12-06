#include "derive.h"

#include "csprng.h"
#include "file_io.h"
#include "hex.h"
#include "pbkdf2.h"

#include <openssl/crypto.h>

#include <charconv>
#include <cstdint>
#include <iostream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace cryptocore::cli {
namespace {

std::string take_value(int argc, char* argv[], int& i, const char* option) {
    if (i + 1 >= argc || argv[i + 1][0] == '\0') {
        throw std::invalid_argument(std::string(option) + " requires a value");
    }
    return argv[++i];
}

template <typename T>
T parse_integer(const std::string& value, const char* option) {
    T result{};
    const char* first = value.data();
    const char* last = first + value.size();
    const auto parsed = std::from_chars(first, last, result);
    if (parsed.ec != std::errc{} || parsed.ptr != last) {
        throw std::invalid_argument(std::string(option) + " must be a positive integer");
    }
    return result;
}

class ByteVectorWiper {
public:
    explicit ByteVectorWiper(std::vector<std::uint8_t>& value) : value_(value) {}
    ~ByteVectorWiper() {
        if (!value_.empty()) OPENSSL_cleanse(value_.data(), value_.size());
    }
private:
    std::vector<std::uint8_t>& value_;
};

class PasswordWiper {
public:
    explicit PasswordWiper(std::string& value) : value_(value) {}
    ~PasswordWiper() {
        if (!value_.empty()) OPENSSL_cleanse(value_.data(), value_.size());
    }
private:
    std::string& value_;
};

} // namespace

int run_derive(int argc, char* argv[]) {
    std::optional<std::string> password;
    std::optional<std::string> salt_hex;
    std::optional<std::string> output_path;
    std::uint32_t iterations = 100000;
    std::size_t length = 32;
    bool iterations_set = false;
    bool length_set = false;
    bool password_set = false;
    bool salt_set = false;
    bool output_set = false;
    bool algorithm_set = false;

    for (int i = 2; i < argc; ++i) {
        const std::string option = argv[i];
        if (option == "--password") {
            if (password_set) throw std::invalid_argument("--password specified more than once");
            password = take_value(argc, argv, i, "--password");
            password_set = true;
        } else if (option == "--salt") {
            if (salt_set) throw std::invalid_argument("--salt specified more than once");
            salt_hex = take_value(argc, argv, i, "--salt");
            salt_set = true;
        } else if (option == "--iterations") {
            if (iterations_set) throw std::invalid_argument("--iterations specified more than once");
            iterations = parse_integer<std::uint32_t>(take_value(argc, argv, i, "--iterations"), "--iterations");
            iterations_set = true;
        } else if (option == "--length") {
            if (length_set) throw std::invalid_argument("--length specified more than once");
            length = parse_integer<std::size_t>(take_value(argc, argv, i, "--length"), "--length");
            length_set = true;
        } else if (option == "--algorithm") {
            if (algorithm_set) throw std::invalid_argument("--algorithm specified more than once");
            const auto algorithm = take_value(argc, argv, i, "--algorithm");
            if (algorithm != "pbkdf2") throw std::invalid_argument("--algorithm must be 'pbkdf2'");
            algorithm_set = true;
        } else if (option == "--output") {
            if (output_set) throw std::invalid_argument("--output specified more than once");
            output_path = take_value(argc, argv, i, "--output");
            output_set = true;
        } else {
            throw std::invalid_argument("unknown derive argument: " + option);
        }
    }

    if (!password_set) throw std::invalid_argument("missing required argument: --password");
    if (iterations == 0) throw std::invalid_argument("--iterations must be greater than zero");
    if (length == 0) throw std::invalid_argument("--length must be greater than zero");
    // PBKDF2's RFC 2898 block index is a 32-bit unsigned integer.
    constexpr std::uint64_t max_length = std::uint64_t{32} * std::numeric_limits<std::uint32_t>::max();
    if (length > max_length) throw std::invalid_argument("--length exceeds the PBKDF2 maximum");

    std::string password_value = *password;
    PasswordWiper wipe_password(password_value);
    // The original argv storage also contains the password; clear it as soon as copied.
    for (int i = 2; i + 1 < argc; ++i) {
        if (std::string_view(argv[i]) == "--password") {
            OPENSSL_cleanse(argv[i + 1], std::char_traits<char>::length(argv[i + 1]));
            break;
        }
    }
    password.reset();

    std::vector<std::uint8_t> salt;
    if (salt_set) {
        try {
            salt = cryptocore::utils::hex_to_bytes(*salt_hex);
        } catch (const std::exception& e) {
            throw std::invalid_argument(std::string("--salt is not valid hex: ") + e.what());
        }
        if (salt.empty()) throw std::invalid_argument("--salt must not be empty");
    } else {
        salt = cryptocore::csprng::generate_random_bytes(16);
    }

    std::vector<std::uint8_t> password_bytes(password_value.begin(), password_value.end());
    ByteVectorWiper wipe_password_bytes(password_bytes);
    auto key = cryptocore::kdf::pbkdf2_hmac_sha256(password_bytes, salt, iterations, length);
    if (!password_bytes.empty()) OPENSSL_cleanse(password_bytes.data(), password_bytes.size());
    if (!password_value.empty()) OPENSSL_cleanse(password_value.data(), password_value.size());

    if (output_path) cryptocore::utils::write_file(*output_path, key);

    std::cout << cryptocore::utils::bytes_to_hex(key) << "  "
              << cryptocore::utils::bytes_to_hex(salt) << '\n';
    if (!key.empty()) OPENSSL_cleanse(key.data(), key.size());
    return 0;
}

} // namespace cryptocore::cli

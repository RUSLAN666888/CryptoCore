include "run.h"

#include "cbc.h"
#include "cfb.h"
#include "csprng.h"
#include "ctr.h"
#include "ecb.h"
#include "file_io.h"
#include "ofb.h"
#include "hex.h"

#include <algorithm>
#include <stdexcept>
#include <string>
#include <iostream>

    namespace cryptocore::cli {

    namespace {

    using cryptocore::aes128::Block;

    std::string default_output_path(const Args& args) {
        const std::string suffix =
            (args.operation == Operation::Encrypt) ? ".enc" : ".dec";
        return args.input + suffix;
    }

    Block generate_iv() {
        const auto bytes = cryptocore::csprng::generate_random_bytes(
            cryptocore::aes128::BLOCK_SIZE);
        Block iv{};
        std::copy(bytes.begin(), bytes.end(), iv.begin());
        return iv;
    }

    Block read_iv_from_stream(cryptocore::utils::FileReader& in) {
        Block iv{};
        if (in.read(iv.data(), iv.size()) != iv.size()) {
            throw std::runtime_error("input file is too short to contain an IV");
        }
        return iv;
    }

    /**
 * @brief Генерирует случайный ключ AES-128 и выводит его на stdout в виде hex.
 */
    cryptocore::aes128::Key generate_and_print_key() {
        const auto bytes = cryptocore::csprng::generate_random_bytes(cryptocore::aes128::KEY_SIZE);
        cryptocore::aes128::Key key{};
        std::copy(bytes.begin(), bytes.end(), key.begin());

        std::cout << "[INFO] Generated random key: " << cryptocore::utils::bytes_to_hex(bytes) << "\n";

        return key;
    }

    /**
 * @brief Предупреждает в stderr, если ключ выглядит явно слабым.
 *
 * Эвристики:
 *  - все байты одинаковы,
 *  - последовательность 00 01 02 ... 0F,
 *  - повторяющийся 4-байтовый шаблон.
 *
 * Ключ не отклоняется.
 */
    void warn_if_weak(const cryptocore::aes128::Key& key) {
        const bool all_equal = std::all_of(key.begin(), key.end(),[&](std::uint8_t b) {
            return b == key[0];
        });

        bool sequential = true;
        for (std::size_t i = 0; i < key.size(); ++i) {
            if (key[i] != i) {
                sequential = false;
                break;
            }
        }

        bool repeating4 = true;
        for (std::size_t i = 4; i < key.size(); ++i) {
            if (key[i] != key[i % 4]) {
                repeating4 = false;
                break;
            }
        }

        if (all_equal || sequential || repeating4) {
            std::cerr << "[WARN] the provided key looks weak; consider a random key\n";
        }
    }


    void do_encrypt(const Args& args, const std::string& output_path) {
        cryptocore::utils::FileReader in(args.input);
        cryptocore::utils::FileWriter out(output_path);

        const cryptocore::aes128::Key key = args.key.has_value()
                                                ? *args.key
                                                : generate_and_print_key();

        if (args.key.has_value()) {
            warn_if_weak(*args.key);
        }

        switch (args.mode) {
        case Mode::ECB:
            cryptocore::modes::ecb::encrypt_stream(in, out, key);
            break;

        case Mode::CBC: {
            const Block iv = generate_iv();
            out.write(iv.data(), iv.size());
            cryptocore::modes::cbc::encrypt_stream(in, out, key, iv);
            break;
        }
        case Mode::CFB: {
            const Block iv = generate_iv();
            out.write(iv.data(), iv.size());
            cryptocore::modes::cfb::encrypt_stream(in, out, key, iv);
            break;
        }
        case Mode::OFB: {
            const Block iv = generate_iv();
            out.write(iv.data(), iv.size());
            cryptocore::modes::ofb::encrypt_stream(in, out, key, iv);
            break;
        }
        case Mode::CTR: {
            const Block iv = generate_iv();
            out.write(iv.data(), iv.size());
            cryptocore::modes::ctr::encrypt_stream(in, out, key, iv);
            break;
        }
        }
    }

    void do_decrypt(const Args& args, const std::string& output_path) {
        cryptocore::utils::FileReader in(args.input);
        cryptocore::utils::FileWriter out(output_path);

        // Парсер гарантирует наличие --key при расшифровании.
        const cryptocore::aes128::Key& key = *args.key;

        switch (args.mode) {
        case Mode::ECB:
            cryptocore::modes::ecb::decrypt_stream(in, out, key);
            break;

        case Mode::CBC: {
            const Block iv = args.iv.has_value()
                                 ? *args.iv
                                 : read_iv_from_stream(in);
            cryptocore::modes::cbc::decrypt_stream(in, out, key, iv);
            break;
        }
        case Mode::CFB: {
            const Block iv = args.iv.has_value()
                                 ? *args.iv
                                 : read_iv_from_stream(in);
            cryptocore::modes::cfb::decrypt_stream(in, out, key, iv);
            break;
        }
        case Mode::OFB: {
            const Block iv = args.iv.has_value()
                                 ? *args.iv
                                 : read_iv_from_stream(in);
            cryptocore::modes::ofb::decrypt_stream(in, out, key, iv);
            break;
        }
        case Mode::CTR: {
            const Block iv = args.iv.has_value()
                                 ? *args.iv
                                 : read_iv_from_stream(in);
            cryptocore::modes::ctr::decrypt_stream(in, out, key, iv);
            break;
        }
        }
    }

    } // namespace

    int run(const Args& args) {
        const std::string output_path =
            args.output.has_value() ? args.output.value() : default_output_path(args);

        if (args.operation == Operation::Encrypt) {
            do_encrypt(args, output_path);
        } else {
            do_decrypt(args, output_path);
        }
        return 0;
    }

} // namespace cryptocore::cli

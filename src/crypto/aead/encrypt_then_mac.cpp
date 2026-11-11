#include "encrypt_then_mac.h"
#include "aes128.h"
#include "csprng.h"
#include "hierarchy.h"
#include "hmac.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace cryptocore::aead {

namespace {

using aes128::Block;
using aes128::Key;
constexpr std::size_t BLOCK_SIZE = 16;

// ============================================================
// CTR (локальная копия, чтобы не трогать modes::ctr)
// ============================================================

void increment_counter(Block& counter) {
    for (std::size_t i = BLOCK_SIZE; i-- > 0; ) {
        counter[i] = static_cast<std::uint8_t>(counter[i] + 1);
        if (counter[i] != 0) return;
    }
}

std::vector<std::uint8_t> ctr_xor(const std::vector<std::uint8_t>& data,
                                  const Key& key,
                                  const Block& iv) {
    Block counter = iv;
    std::vector<std::uint8_t> out(data.size());

    for (std::size_t off = 0; off < data.size(); off += BLOCK_SIZE) {
        const Block gamma = aes128::encrypt_block(counter, key);
        const std::size_t n = std::min(BLOCK_SIZE, data.size() - off);
        for (std::size_t j = 0; j < n; ++j) {
            out[off + j] = static_cast<std::uint8_t>(data[off + j] ^ gamma[j]);
        }
        increment_counter(counter);
    }
    return out;
}

// ============================================================
// Ключи
// ============================================================

Key derive_enc_key(const std::vector<std::uint8_t>& master) {
    const auto bytes = kdf::hierarchy::derive_key(master, "encryption", aes128::KEY_SIZE);
    Key key{};
    std::copy(bytes.begin(), bytes.end(), key.begin());
    return key;
}

std::vector<std::uint8_t> derive_mac_key(
    const std::vector<std::uint8_t>& master) {
    return kdf::hierarchy::derive_key(master, "authentication", TAG_SIZE);
}

// ============================================================
// I/O и MAC-вход
// ============================================================

std::vector<std::uint8_t> read_all(utils::FileReader& in) {
    std::vector<std::uint8_t> data;
    std::array<std::uint8_t, 8192> buf;
    while (true) {
        const std::size_t got = in.read(buf.data(), buf.size());
        if (got == 0) break;
        data.insert(data.end(), buf.begin(),
                    buf.begin() + static_cast<std::ptrdiff_t>(got));
    }
    return data;
}

std::vector<std::uint8_t> build_mac_input(
    const std::vector<std::uint8_t>& ciphertext,
    const std::vector<std::uint8_t>& aad) {
    std::vector<std::uint8_t> input;
    input.reserve(ciphertext.size() + aad.size());
    input.insert(input.end(), ciphertext.begin(), ciphertext.end());
    input.insert(input.end(), aad.begin(), aad.end());
    return input;
}

} // namespace

void encrypt_file(utils::FileReader& in, utils::FileWriter& out,
                  const std::vector<std::uint8_t>& master_key,
                  const std::vector<std::uint8_t>& aad) {

    if (master_key.size() < 16) {
        throw std::invalid_argument(
            "etm: master key must be at least 16 bytes");
    }

    const Key enc_key = derive_enc_key(master_key);
    const auto mac_key = derive_mac_key(master_key);

    // 1. Случайный IV (16 байт).
    const auto iv_bytes = csprng::generate_random_bytes(IV_SIZE);
    Block iv{};
    std::copy(iv_bytes.begin(), iv_bytes.end(), iv.begin());

    // 2. Читаем plaintext целиком.
    const auto plaintext = read_all(in);

    // 3. C = CTR(K_enc, IV, P).
    const auto ciphertext = ctr_xor(plaintext, enc_key, iv);

    // 4. T = HMAC(K_mac, C || AAD).
    const auto mac_input = build_mac_input(ciphertext, aad);
    const auto tag = mac::hmac::compute(
        mac_key, mac_input.data(), mac_input.size());

    // 5. IV || C || T.
    out.write(iv.data(), iv.size());
    if (!ciphertext.empty()) {
        out.write(ciphertext.data(), ciphertext.size());
    }
    out.write(tag.data(), tag.size());
}

void decrypt_file(utils::FileReader& in, utils::FileWriter& out,
                  const std::vector<std::uint8_t>& master_key,
                  const std::vector<std::uint8_t>& aad) {

    if (master_key.size() < 16) {
        throw std::invalid_argument(
            "etm: master key must be at least 16 bytes");
    }

    const Key enc_key = derive_enc_key(master_key);
    const auto mac_key = derive_mac_key(master_key);

    const auto data = read_all(in);

    if (data.size() < IV_SIZE + TAG_SIZE) {
        throw std::invalid_argument("etm: input too short");
    }

    // 1. Разбор: IV || C || T.
    Block iv{};
    std::copy(data.begin(), data.begin() + IV_SIZE, iv.begin());

    const std::size_t ct_len = data.size() - IV_SIZE - TAG_SIZE;

    std::vector<std::uint8_t> ciphertext(
        data.begin() + IV_SIZE,
        data.begin() + IV_SIZE + ct_len);

    // 2. T' = HMAC(K_mac, C || AAD).
    const auto mac_input = build_mac_input(ciphertext, aad);
    const auto computed = mac::hmac::compute(
        mac_key, mac_input.data(), mac_input.size());

    // 3. Constant-time сравнение с T (последние TAG_SIZE байт data).
    const std::uint8_t* expected = data.data() + IV_SIZE + ct_len;
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < TAG_SIZE; ++i) {
        diff |= static_cast<std::uint8_t>(computed[i] ^ expected[i]);
    }
    if (diff != 0) {
        throw AuthenticationError("etm: authentication failed");
    }

    // 4. Только теперь расшифровываем.
    const auto plaintext = ctr_xor(ciphertext, enc_key, iv);
    if (!plaintext.empty()) {
        out.write(plaintext.data(), plaintext.size());
    }
}

}

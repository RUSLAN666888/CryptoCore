// src/crypto/mac/hmac/hmac.cpp
#include "hmac.h"

#include <cstring>

namespace cryptocore::mac::hmac {

namespace {

using cryptocore::hash::sha256::SHA256;

// RFC 2104, раздел 2: размер блока для SHA-256 равен 64 байтам.
constexpr std::size_t BLOCK_SIZE = 64;

/**
 * @brief Подготавливает ключ согласно RFC 2104, раздел 2.
 *
 * Если ключ длиннее размера блока, сначала хеширует его.
 * Затем дополняет нулями ровно до BLOCK_SIZE байт.
 */
std::array<std::uint8_t, BLOCK_SIZE> prepare_key(const std::vector<std::uint8_t>& key) {

    std::array<std::uint8_t, BLOCK_SIZE> k{};

    if (key.size() > BLOCK_SIZE) {
        // RFC 2104: "если ключ длиннее B, то он хешируется
        // в строку длины L с помощью H".
        const auto hashed = cryptocore::hash::sha256::hash(key.data(), key.size());
        std::memcpy(k.data(), hashed.data(), hashed.size());
    } else {
        std::memcpy(k.data(), key.data(), key.size());
    }

    // Если короче размера блока, дополняем нулями (уже инициализировано нулями).
    return k;
}

/**
 * @brief XOR подготовленного ключа с повторяющимся байтом-падом.
 */
std::array<std::uint8_t, BLOCK_SIZE> xor_pad(const std::array<std::uint8_t, BLOCK_SIZE>& key, std::uint8_t pad) {

    std::array<std::uint8_t, BLOCK_SIZE> out{};
    for (std::size_t i = 0; i < BLOCK_SIZE; ++i) {
        out[i] = static_cast<std::uint8_t>(key[i] ^ pad);
    }
    return out;
}

} // namespace

Digest compute(const std::vector<std::uint8_t>& key,
               const std::uint8_t* data, std::size_t size) {

    const auto k = prepare_key(key);

    // Внутренняя часть: H((K ^ ipad) || message)
    const auto ipad = xor_pad(k, 0x36);
    SHA256 inner;
    inner.update(ipad.data(), ipad.size());
    inner.update(data, size);
    const auto inner_hash = inner.digest();

    // Внешняя часть: H((K ^ opad) || inner_hash)
    const auto opad = xor_pad(k, 0x5c);
    SHA256 outer;
    outer.update(opad.data(), opad.size());
    outer.update(inner_hash.data(), inner_hash.size());

    return outer.digest();
}

Digest compute(const std::vector<std::uint8_t>& key, const std::string& data) {
    return compute(key, reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

Digest compute_file(const std::vector<std::uint8_t>& key, utils::FileReader& in) {

    const auto k = prepare_key(key);

    // Внутренний хеш: потоково читаем файл.
    const auto ipad = xor_pad(k, 0x36);
    SHA256 inner;
    inner.update(ipad.data(), ipad.size());

    std::uint8_t buf[8192];
    while (true) {
        const std::size_t got = in.read(buf, sizeof(buf));
        if (got == 0) break;
        inner.update(buf, got);
    }

    const auto inner_hash = inner.digest();

    // Внешний хеш.
    const auto opad = xor_pad(k, 0x5c);
    SHA256 outer;
    outer.update(opad.data(), opad.size());
    outer.update(inner_hash.data(), inner_hash.size());

    return outer.digest();
}

bool verify(const Digest& expected, const Digest& computed) {
    // Сравнение за постоянное время для защиты от атак по времени
    // (примечание по безопасности RFC 2104).
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < expected.size(); ++i) {
        diff |= static_cast<std::uint8_t>(expected[i] ^ computed[i]);
    }
    return diff == 0;
}

std::string to_hex(const Digest& digest) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(digest.size() * 2);

    for (std::uint8_t b : digest) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

} // namespace cryptocore::mac::hmac

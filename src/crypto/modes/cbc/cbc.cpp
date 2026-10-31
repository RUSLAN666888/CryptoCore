// src/crypto/modes/cbc/cbc.cpp
#include "cbc.h"
#include "padding.h"

#include <algorithm>
#include <stdexcept>
#include <vector>

namespace cryptocore::modes::cbc {

namespace {

using aes128::BLOCK_SIZE;
using aes128::Block;

/**
 * @brief Побайтово выполняет XOR двух блоков.
 */
Block xor_blocks(const Block& a, const Block& b) {
    Block result{};
    for (std::size_t i = 0; i < BLOCK_SIZE; ++i) {
        result[i] = static_cast<std::uint8_t>(a[i] ^ b[i]);
    }
    return result;
}

/**
 * @brief Шифрует один блок в CBC: C = AES(P XOR prev).
 */
Block encrypt_one(const Block& plain, const Block& prev, const aes128::Key& key) {
    return aes128::encrypt_block(xor_blocks(plain, prev), key);
}

/**
 * @brief Расшифровывает один блок в CBC: P = AES^-1(C) XOR prev.
 */
Block decrypt_one(const Block& cipher, const Block& prev, const aes128::Key& key) {
    return xor_blocks(aes128::decrypt_block(cipher, key), prev);
}

/**
 * @brief Копирует `n` байт из `src` в Block, дополняя остаток нулями.
 */
Block to_block(const std::uint8_t* src, std::size_t n) {
    Block block{};
    std::copy(src, src + n, block.begin());
    return block;
}

} // namespace

void encrypt_stream(utils::FileReader& in, utils::FileWriter& out, const aes128::Key& key, const aes128::Block& iv) {
    std::uint8_t buffer[BLOCK_SIZE * 2] = {};
    const std::size_t got = in.read(buffer, sizeof(buffer));

    // Пустой ввод: один блок дополнения PKCS#7 (0x10 * 16).
    if (got == 0) {
        Block padded{};
        padded.fill(static_cast<std::uint8_t>(BLOCK_SIZE));
        const Block cipher = encrypt_one(padded, iv, key);
        out.write(cipher.data(), BLOCK_SIZE);
        return;
    }

    // Ввод умещается менее чем в 2 блока: дополняем и шифруем один раз.
    if (got < BLOCK_SIZE * 2) {
        const std::vector<std::uint8_t> data(buffer, buffer + got);
        const auto padded = padding::pad(data);

        Block prev = iv;
        for (std::size_t i = 0; i < padded.size(); i += BLOCK_SIZE) {
            const Block block = to_block(padded.data() + i, BLOCK_SIZE);
            const Block cipher = encrypt_one(block, prev, key);
            out.write(cipher.data(), BLOCK_SIZE);
            prev = cipher;
        }
        return;
    }

    // В руках два полных блока. Первый из них не последний.
    Block prev = iv;

    while (true) {
        // Шифруем buffer[0..15].
        const Block current = to_block(buffer, BLOCK_SIZE);
        const Block cipher = encrypt_one(current, prev, key);
        out.write(cipher.data(), BLOCK_SIZE);
        prev = cipher;

        // Сдвигаем второй блок в начало.
        std::copy(buffer + BLOCK_SIZE, buffer + BLOCK_SIZE * 2, buffer);

        // Читаем ещё один блок во вторую половину.
        const std::size_t next_got = in.read(buffer + BLOCK_SIZE, BLOCK_SIZE);

        if (next_got == BLOCK_SIZE) {
            continue;  // снова есть два полных блока
        }

        // Последний блок(и): объединяем остаток, дополняем, шифруем.
        const std::vector<std::uint8_t> tail(buffer, buffer + BLOCK_SIZE + next_got);
        const auto padded = padding::pad(tail);

        for (std::size_t i = 0; i < padded.size(); i += BLOCK_SIZE) {
            const Block block = to_block(padded.data() + i, BLOCK_SIZE);
            const Block c = encrypt_one(block, prev, key);
            out.write(c.data(), BLOCK_SIZE);
            prev = c;
        }
        return;
    }
}

void decrypt_stream(utils::FileReader& in, utils::FileWriter& out, const aes128::Key& key, const aes128::Block& iv) {
    const std::size_t total = in.size();

    if (total == 0) {
        throw std::runtime_error("cbc: empty ciphertext");
    }
    if (total % BLOCK_SIZE != 0) {
        throw std::runtime_error("cbc: ciphertext size is not a multiple of the block size");
    }

    // Если блок только один, он же является последним.
    if (total == BLOCK_SIZE) {
        std::uint8_t buf[BLOCK_SIZE];
        in.read(buf, BLOCK_SIZE);
        const Block cipher = to_block(buf, BLOCK_SIZE);
        const Block plain = decrypt_one(cipher, iv, key);

        const std::vector<std::uint8_t> plain_vec(plain.begin(), plain.end());
        const auto unpadded = padding::unpad(plain_vec);
        if (!unpadded.empty()) {
            out.write(unpadded.data(), unpadded.size());
        }
        return;
    }

    // Читаем все блоки, кроме последнего, как полные блоки.
    std::size_t remaining = total - BLOCK_SIZE;
    Block prev = iv;

    while (remaining >= BLOCK_SIZE) {
        std::uint8_t buf[BLOCK_SIZE];
        in.read(buf, BLOCK_SIZE);
        const Block cipher = to_block(buf, BLOCK_SIZE);

        const Block plain = decrypt_one(cipher, prev, key);
        out.write(plain.data(), BLOCK_SIZE);

        prev = cipher;
        remaining -= BLOCK_SIZE;
    }

    // Последний блок: расшифровываем, снимаем дополнение, записываем остаток.
    std::uint8_t buf[BLOCK_SIZE];
    in.read(buf, BLOCK_SIZE);
    const Block cipher = to_block(buf, BLOCK_SIZE);
    const Block plain = decrypt_one(cipher, prev, key);

    const std::vector<std::uint8_t> plain_vec(plain.begin(), plain.end());
    const auto unpadded = padding::unpad(plain_vec);
    if (!unpadded.empty()) {
        out.write(unpadded.data(), unpadded.size());
    }
}

} // namespace cryptocore::modes::cbc

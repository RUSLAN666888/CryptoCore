// src/aes128/aes128.h
#ifndef CRYPTOCORE_AES128_AES128_H
#define CRYPTOCORE_AES128_AES128_H

#include <array>
#include <cstdint>

namespace cryptocore::aes128 {

/**
 * @brief Размер блока AES в байтах.
 */
inline constexpr std::size_t BLOCK_SIZE = 16;

/**
 * @brief Размер ключа AES-128 в байтах.
 */
inline constexpr std::size_t KEY_SIZE = 16;

/**
 * @brief Один блок AES (16 байт).
 */
using Block = std::array<std::uint8_t, BLOCK_SIZE>;

/**
 * @brief Ключ AES-128 (16 байт).
 */
using Key = std::array<std::uint8_t, KEY_SIZE>;

/**
 * @brief Шифрует один 16-байтовый блок с помощью AES-128.
 *
 * @param block Блок открытого текста для шифрования.
 * @param key   16-байтовый ключ AES-128.
 * @return     Зашифрованный 16-байтовый блок.
 *
 * @throws std::runtime_error Если OpenSSL не удаётся инициализировать
 *         или обработать блок.
 *
 * @note Эта функция работает только с одним блоком. Она не выполняет
 *       дополнение и не реализует какой-либо режим блочного шифрования.
 *       Для шифрования данных произвольной длины используйте режим из
 *       cryptocore::modes.
 */
Block encrypt_block(const Block& block, const Key& key);

/**
 * @brief Расшифровывает один 16-байтовый блок с помощью AES-128.
 *
 * @param block Блок шифротекста для расшифрования.
 * @param key   16-байтовый ключ AES-128.
 * @return     Расшифрованный 16-байтовый блок.
 *
 * @throws std::runtime_error Если OpenSSL не удаётся инициализировать
 *         или обработать блок.
 *
 * @note Эта функция работает только с одним блоком. Она не выполняет
 *       удаление дополнения и не реализует какой-либо режим блочного
 *       шифрования. Для расшифрования данных произвольной длины
 *       используйте режим из cryptocore::modes.
 */
Block decrypt_block(const Block& block, const Key& key);

}

#endif // CRYPTOCORE_AES128_AES128_H

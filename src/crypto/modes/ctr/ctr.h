// src/crypto/modes/ctr/ctr.hpp
#ifndef CRYPTOCORE_MODES_CTR_HPP
#define CRYPTOCORE_MODES_CTR_HPP

#include "aes128.h"
#include "file_io.h"

namespace cryptocore::modes::ctr {

/**
 * @brief Шифрует поток с помощью AES-128 в режиме CTR.
 *
 * Дополнение не применяется; последний блок может быть частичным.
 *
 * @param in  Входной поток (открытый текст).
 * @param out Выходной поток (шифротекст).
 * @param key 16-байтовый ключ AES-128.
 * @param iv  16-байтовое начальное значение счётчика.
 *
 * @throws std::runtime_error Если базовая примитива AES даёт сбой.
 * @throws utils::FileError  Если чтение или запись дают сбой.
 */
void encrypt_stream(utils::FileReader& in, utils::FileWriter& out, const aes128::Key& key, const aes128::Block& iv);

/**
 * @brief Расшифровывает поток с помощью AES-128 в режиме CTR.
 *
 * @throws std::runtime_error Если базовая примитива AES даёт сбой.
 * @throws utils::FileError  Если чтение или запись дают сбой.
 */
void decrypt_stream(utils::FileReader& in, utils::FileWriter& out, const aes128::Key& key, const aes128::Block& iv);

}

#endif // CRYPTOCORE_MODES_CTR_H

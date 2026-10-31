// src/crypto/modes/cfb/cfb.h
#ifndef CRYPTOCORE_MODES_CFB_H
#define CRYPTOCORE_MODES_CFB_H

#include "aes128.h"
#include "file_io.h"

namespace cryptocore::modes::cfb {

/**
 * @brief Шифрует поток с помощью AES-128 в режиме CFB (128-битные сегменты).
 *
 * Дополнение не применяется; последний блок может быть частичным.
 *
 * @param in  Входной поток (открытый текст).
 * @param out Выходной поток (шифротекст).
 * @param key 16-байтовый ключ AES-128.
 * @param iv  16-байтовый вектор инициализации.
 *
 * @throws std::runtime_error Если базовая примитива AES даёт сбой.
 * @throws utils::FileError  Если чтение или запись дают сбой.
 */
void encrypt_stream(utils::FileReader& in, utils::FileWriter& out, const aes128::Key& key, const aes128::Block& iv);

/**
 * @brief Расшифровывает поток с помощью AES-128 в режиме CFB (128-битные сегменты).
 *
 * @throws std::runtime_error Если базовая примитива AES даёт сбой.
 * @throws utils::FileError  Если чтение или запись дают сбой.
 */
void decrypt_stream(utils::FileReader& in, utils::FileWriter& out, const aes128::Key& key, const aes128::Block& iv);

}

#endif // CRYPTOCORE_MODES_CFB_H

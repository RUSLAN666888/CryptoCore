// src/crypto/modes/cbc/cbc.h
#ifndef CRYPTOCORE_MODES_CBC_H
#define CRYPTOCORE_MODES_CBC_H

#include "aes128.h"
#include "file_io.h"

namespace cryptocore::modes::cbc {

/**
 * @brief Шифрует поток с помощью AES-128 в режиме CBC с дополнением PKCS#7.
 *
 * Читает из @p in до EOF, записывает шифротекст в @p out.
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
 * @brief Расшифровывает поток с помощью AES-128 в режиме CBC с дополнением PKCS#7.
 *
 * Читает из @p in до EOF, записывает открытый текст в @p out.
 *
 * @throws padding::PaddingError Если расшифрованное дополнение некорректно,
 *         что обычно означает неверный ключ или повреждённый шифротекст.
 * @throws std::runtime_error    Если размер шифротекста некорректен или
 *         базовая примитива AES даёт сбой.
 * @throws utils::FileError      Если чтение или запись дают сбой.
 */
void decrypt_stream(utils::FileReader& in, utils::FileWriter& out, const aes128::Key& key, const aes128::Block& iv);

}

#endif // CRYPTOCORE_MODES_CBC_H

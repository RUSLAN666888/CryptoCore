// src/crypto/modes/ecb/ecb.h
#ifndef CRYPTOCORE_MODES_ECB_H
#define CRYPTOCORE_MODES_ECB_H

#include "aes128.h"
#include "file_io.h"

namespace cryptocore::modes::ecb {

/**
 * @brief Шифрует поток с помощью AES-128 в режиме ECB с дополнением PKCS#7.
 *
 * @warning ECB не является семантически стойким. Одинаковые блоки
 *          открытого текста дают одинаковые блоки шифротекста.
 *
 * @throws std::runtime_error Если базовая примитива AES даёт сбой.
 * @throws utils::FileError  Если чтение или запись дают сбой.
 */
void encrypt_stream(utils::FileReader& in, utils::FileWriter& out, const aes128::Key& key);

/**
 * @brief Расшифровывает поток с помощью AES-128 в режиме ECB с дополнением PKCS#7.
 *
 * @throws padding::PaddingError Если расшифрованное дополнение некорректно.
 * @throws std::runtime_error    Если размер шифротекста некорректен.
 * @throws utils::FileError      Если чтение или запись дают сбой.
 */
void decrypt_stream(utils::FileReader& in, utils::FileWriter& out, const aes128::Key& key);

}

#endif // CRYPTOCORE_MODES_ECB_H

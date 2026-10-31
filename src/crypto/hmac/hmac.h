// src/crypto/mac/hmac/hmac.h
#ifndef CRYPTOCORE_MAC_HMAC_H
#define CRYPTOCORE_MAC_HMAC_H

#include "sha256.h"
#include "file_io.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cryptocore::mac::hmac {

using Digest = cryptocore::hash::sha256::Digest;

/**
 * @brief Вычисляет HMAC-SHA256 для буфера согласно RFC 2104.
 *
 * HMAC(K, m) = H((K ^ opad) || H((K ^ ipad) || m))
 * где H — это SHA-256, ipad = повторяющийся 0x36, opad = повторяющийся 0x5c.
 *
 * @param key  Секретный ключ произвольной длины.
 * @param data Байты сообщения.
 * @param size Количество байт.
 * @return 32-байтовый тег HMAC.
 *
 * @throws std::runtime_error Если SHA-256 даёт сбой.
 */
Digest compute(const std::vector<std::uint8_t>& key,
               const std::uint8_t* data, std::size_t size);

/**
 * @brief Удобная перегрузка для строк.
 */
Digest compute(const std::vector<std::uint8_t>& key, const std::string& data);

/**
 * @brief Вычисляет HMAC-SHA256 файла потоково.
 *
 * Читает файл порциями через FileReader; потребление памяти не зависит
 * от размера файла.
 *
 * @throws utils::FileError Если файл не удаётся открыть или прочитать.
 * @throws std::runtime_error Если SHA-256 даёт сбой.
 */
Digest compute_file(const std::vector<std::uint8_t>& key, utils::FileReader& in);

/**
 * @brief Проверяет тег HMAC на соответствие вычисленному за постоянное время.
 *
 * @return true, если теги совпадают.
 */
bool verify(const Digest& expected, const Digest& computed);

/**
 * @brief Возвращает дайджест в виде hex-строки в нижнем регистре.
 */
std::string to_hex(const Digest& digest);

}

#endif // CRYPTOCORE_MAC_HMAC_H

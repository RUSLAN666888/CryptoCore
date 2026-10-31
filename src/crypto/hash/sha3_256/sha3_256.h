#ifndef CRYPTOCORE_HASH_SHA3_256_H
#define CRYPTOCORE_HASH_SHA3_256_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace cryptocore::hash::sha3_256 {

/**
 * @brief Размер дайджеста SHA3-256 в байтах.
 */
inline constexpr std::size_t DIGEST_SIZE = 32;

/**
 * @brief 256-битный дайджест SHA3-256.
 */
using Digest = std::array<std::uint8_t, DIGEST_SIZE>;

/**
 * @brief Вычисляет SHA3-256 непрерывного буфера.
 *
 * Основано на OpenSSL EVP. Предоставлено в качестве второго алгоритма
 * хеширования для подкоманды dgst, как разрешено HASH-3.
 *
 * @throws std::runtime_error Если OpenSSL даёт сбой.
 */
Digest hash(const std::uint8_t* data, std::size_t size);

/**
 * @brief Возвращает дайджест в виде hex-строки в нижнем регистре.
 */
std::string to_hex(const Digest& digest);

}

#endif // CRYPTOCORE_HASH_SHA3_256_H

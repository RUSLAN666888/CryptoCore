#ifndef CRYPTOCORE_HASH_SHA3_256_H
#define CRYPTOCORE_HASH_SHA3_256_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace cryptocore::hash::sha3_256 {

/**
 * @brief Size of the SHA3-256 digest in bytes.
 */
inline constexpr std::size_t DIGEST_SIZE = 32;

/**
 * @brief A 256-bit SHA3-256 digest.
 */
using Digest = std::array<std::uint8_t, DIGEST_SIZE>;

/**
 * @brief Compute SHA3-256 of a contiguous buffer.
 *
 * Backed by OpenSSL EVP. Provided as the second digest algorithm for
 * the dgst subcommand, as allowed by HASH-3.
 *
 * @throws std::runtime_error If OpenSSL fails.
 */
Digest hash(const std::uint8_t* data, std::size_t size);

/**
 * @brief Return the digest as a lowercase hex string.
 */
std::string to_hex(const Digest& digest);

}

#endif // CRYPTOCORE_HASH_SHA3_256_H

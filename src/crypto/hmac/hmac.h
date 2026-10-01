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
 * @brief Compute HMAC-SHA256 of a buffer, per RFC 2104.
 *
 * HMAC(K, m) = H((K ^ opad) || H((K ^ ipad) || m))
 * where H is SHA-256, ipad = 0x36 repeated, opad = 0x5c repeated.
 *
 * @param key  Secret key of any length.
 * @param data Message bytes.
 * @param size Number of bytes.
 * @return 32-byte HMAC tag.
 *
 * @throws std::runtime_error If SHA-256 fails.
 */
Digest compute(const std::vector<std::uint8_t>& key,
               const std::uint8_t* data, std::size_t size);

/**
 * @brief Convenience overload for strings.
 */
Digest compute(const std::vector<std::uint8_t>& key, const std::string& data);

/**
 * @brief Compute HMAC-SHA256 of a file, streaming.
 *
 * Reads the file in chunks via FileReader; memory use is independent
 * of file size.
 *
 * @throws utils::FileError If the file cannot be opened or read.
 * @throws std::runtime_error If SHA-256 fails.
 */
Digest compute_file(const std::vector<std::uint8_t>& key, utils::FileReader& in);

/**
 * @brief Verify an HMAC tag against a computed one in constant time.
 *
 * @return true if tags match.
 */
bool verify(const Digest& expected, const Digest& computed);

/**
 * @brief Return the digest as a lowercase hex string.
 */
std::string to_hex(const Digest& digest);

}

#endif // CRYPTOCORE_MAC_HMAC_H

#ifndef CRYPTOCORE_HASH_SHA256_H
#define CRYPTOCORE_HASH_SHA256_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cryptocore::hash::sha256 {

/**
 * @brief Size of the SHA-256 digest in bytes.
 */
inline constexpr std::size_t DIGEST_SIZE = 32;

/**
 * @brief Size of an internal message block in bytes.
 */
inline constexpr std::size_t BLOCK_SIZE = 64;

/**
 * @brief A 256-bit SHA-256 digest.
 */
using Digest = std::array<std::uint8_t, DIGEST_SIZE>;

/**
 * @brief Incremental SHA-256 hasher.
 *
 * Implements FIPS 180-4 from scratch. Feed data with update(), then
 * call digest() to obtain the final hash. update() may be called many
 * times; digest() finalizes the object and must not be followed by
 * another update().
 *
 * Example:
 * @code
 * SHA256 h;
 * h.update("abc", 3);
 * auto d = h.digest();
 * @endcode
 */
class SHA256 {
public:
    SHA256();

    /**
     * @brief Feed data into the hash.
     *
     * @param data Pointer to the input bytes.
     * @param size Number of bytes to process.
     */
    void update(const std::uint8_t* data, std::size_t size);

    /**
     * @brief Convenience overload for strings.
     */
    void update(const std::string& data);

    /**
     * @brief Finalize and return the 32-byte digest.
     *
     * Applies FIPS 180-4 padding to the internal buffer, processes the
     * remaining block(s), and returns the hash value. After this call
     * the object should not be used for further updates.
     */
    Digest digest();

private:
    void process_block(const std::uint8_t* block);
    void finalize();

    std::array<std::uint32_t, 8> state_;
    std::array<std::uint8_t, BLOCK_SIZE> buffer_;
    std::size_t buffer_size_;
    std::uint64_t total_bytes_;
    bool finalized_;
};

/**
 * @brief One-shot hash of a contiguous buffer.
 */
Digest hash(const std::uint8_t* data, std::size_t size);

/**
 * @brief Return the digest as a lowercase hex string.
 */
std::string to_hex(const Digest& digest);

}

#endif // CRYPTOCORE_HASH_SHA256_H

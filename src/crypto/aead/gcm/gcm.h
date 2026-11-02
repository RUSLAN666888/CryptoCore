#ifndef CRYPTOCORE_MODES_GCM_H
#define CRYPTOCORE_MODES_GCM_H

#include "aes128.h"
#include "file_io.h"

#include <array>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>

namespace cryptocore::aead::gcm {

/**
 * @brief Исключение при провале аутентификации GCM.
 *
 * Алиас для обратной совместимости с тестами.
 */
class GcmError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

using AuthenticationError = GcmError;

inline constexpr std::size_t NONCE_SIZE = 12;
inline constexpr std::size_t TAG_SIZE   = 16;

using Nonce = std::array<std::uint8_t, NONCE_SIZE>;

/**
 * @brief Зашифровать. IV (nonce) передаётся как vector.
 *
 * @return pair(ciphertext, tag).
 */
std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>>
encrypt(const std::vector<std::uint8_t>& plaintext,
        const std::vector<std::uint8_t>& aad,
        const aes128::Key& key,
        const std::vector<std::uint8_t>& iv);

/**
 * @brief Расшифровать с проверкой тега.
 *
 * @throws GcmError Если тег не сошёлся.
 */
std::vector<std::uint8_t>
decrypt(const std::vector<std::uint8_t>& ciphertext,
        const std::vector<std::uint8_t>& aad,
        const std::vector<std::uint8_t>& tag,
        const aes128::Key& key,
        const std::vector<std::uint8_t>& iv);

/**
 * @brief Зашифровать с явным nonce (старый API, для внутреннего использования).
 */
std::vector<std::uint8_t> encrypt_with_nonce(
    const std::vector<std::uint8_t>& plaintext,
    const aes128::Key& key,
    const Nonce& nonce,
    const std::vector<std::uint8_t>& aad);

/**
 * @brief Расшифровать с явным nonce (старый API).
 */
std::vector<std::uint8_t> decrypt_with_nonce(
    const Nonce& nonce,
    const std::vector<std::uint8_t>& ciphertext,
    const std::vector<std::uint8_t>& tag,
    const aes128::Key& key,
    const std::vector<std::uint8_t>& aad);

void encrypt_file(utils::FileReader& in, utils::FileWriter& out,
                  const aes128::Key& key,
                  const std::vector<std::uint8_t>& aad);

void decrypt_file(utils::FileReader& in, utils::FileWriter& out,
                  const aes128::Key& key,
                  const std::vector<std::uint8_t>& aad);

}

#endif

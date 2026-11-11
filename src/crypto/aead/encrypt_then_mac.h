#ifndef CRYPTOCORE_AEAD_ENCRYPT_THEN_MAC_H
#define CRYPTOCORE_AEAD_ENCRYPT_THEN_MAC_H

#include "file_io.h"

#include <cstdint>
#include <stdexcept>
#include <vector>

namespace cryptocore::aead {

class AuthenticationError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

inline constexpr std::size_t IV_SIZE  = 16;
inline constexpr std::size_t TAG_SIZE = 32;

/**
 * @brief Зашифровать файл схемой Encrypt-then-MAC.
 *
 * C = CTR(K_enc, IV, P)
 * T = HMAC-SHA256(K_mac, C || AAD)
 * output = IV || C || T
 *
 * K_enc = derive_key(master, "encryption", 16)
 * K_mac = derive_key(master, "authentication", 32)
 */
void encrypt_file(utils::FileReader& in, utils::FileWriter& out,
                  const std::vector<std::uint8_t>& master_key,
                  const std::vector<std::uint8_t>& aad);

/**
 * @brief Расшифровать файл схемой Encrypt-then-MAC.
 *
 * Проверяет тег до вывода plaintext.
 * @throws AuthenticationError Если тег не сошёлся.
 */
void decrypt_file(utils::FileReader& in, utils::FileWriter& out,
                  const std::vector<std::uint8_t>& master_key,
                  const std::vector<std::uint8_t>& aad);

}
#endif

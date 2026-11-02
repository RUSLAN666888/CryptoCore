#ifndef CRYPTOCORE_KDF_PBKDF2_H
#define CRYPTOCORE_KDF_PBKDF2_H

#include <cstdint>
#include <stdexcept>
#include <vector>

namespace cryptocore::kdf {

class KdfError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/**
 * @brief PBKDF2-HMAC-SHA256 (RFC 2898).
 *
 * DK = T1 || T2 || ... || Tl,  Ti = F(P, S, c, i)
 * F = U1 XOR U2 XOR ... XOR Uc
 * U1 = PRF(P, S || INT_32_BE(i)),  Uj = PRF(P, Uj-1)
 *
 * @param password   Пароль произвольной длины.
 * @param salt       Salt произвольной длины.
 * @param iterations Число итераций (>= 1).
 * @param dklen      Желаемая длина ключа в байтах.
 * @return Ключ ровно dklen байт.
 *
 * @throws KdfError Если dklen == 0 или iterations == 0.
 */
std::vector<std::uint8_t> pbkdf2_hmac_sha256(
    const std::vector<std::uint8_t>& password,
    const std::vector<std::uint8_t>& salt,
    std::uint32_t iterations,
    std::size_t dklen);

}
#endif

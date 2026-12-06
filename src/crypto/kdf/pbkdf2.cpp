#include "pbkdf2.h"
#include "hmac.h"

#include <cstring>
#include <limits>

namespace cryptocore::kdf {

namespace {
constexpr std::size_t HASH_LEN = 32;  // SHA-256

void store_be32(std::uint8_t* out, std::uint32_t v) {
    out[0] = static_cast<std::uint8_t>(v >> 24);
    out[1] = static_cast<std::uint8_t>(v >> 16);
    out[2] = static_cast<std::uint8_t>(v >> 8);
    out[3] = static_cast<std::uint8_t>(v);
}
} // namespace

std::vector<std::uint8_t> pbkdf2_hmac_sha256(
    const std::vector<std::uint8_t>& password,
    const std::vector<std::uint8_t>& salt,
    std::uint32_t iterations,
    std::size_t dklen) {

    if (iterations == 0) throw KdfError("pbkdf2: iterations must be > 0");
    if (dklen == 0)      throw KdfError("pbkdf2: dklen must be > 0");

    const std::size_t blocks = dklen / HASH_LEN + (dklen % HASH_LEN != 0 ? 1 : 0);
    if (blocks > std::numeric_limits<std::uint32_t>::max()) {
        throw KdfError("pbkdf2: dklen exceeds the RFC 2898 maximum");
    }

    std::vector<std::uint8_t> dk;
    dk.reserve(dklen);

    for (std::uint64_t i = 1; i <= blocks; ++i) {
        // U1 = HMAC(P, S || INT_32_BE(i))
        std::vector<std::uint8_t> input = salt;
        input.resize(salt.size() + 4);
        store_be32(input.data() + salt.size(), static_cast<std::uint32_t>(i));

        auto u = mac::hmac::compute(password, input.data(), input.size());
        std::vector<std::uint8_t> t(u.begin(), u.end());

        // U2..Uc
        for (std::uint32_t j = 1; j < iterations; ++j) {
            u = mac::hmac::compute(password, u.data(), u.size());
            for (std::size_t k = 0; k < HASH_LEN; ++k) {
                t[k] = static_cast<std::uint8_t>(t[k] ^ u[k]);
            }
        }

        dk.insert(dk.end(), t.begin(), t.end());
    }

    dk.resize(dklen);
    return dk;
}

}

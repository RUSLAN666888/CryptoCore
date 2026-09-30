#include "sha3_256.h"

#include <openssl/evp.h>

#include <memory>
#include <stdexcept>

namespace cryptocore::hash::sha3_256 {

namespace {
using CtxPtr = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
} // namespace

Digest hash(const std::uint8_t* data, std::size_t size) {
    CtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!ctx) {
        throw std::runtime_error("sha3-256: failed to allocate EVP context");
    }

    if (EVP_DigestInit_ex(ctx.get(), EVP_sha3_256(), nullptr) != 1) {
        throw std::runtime_error("sha3-256: DigestInit failed");
    }
    if (EVP_DigestUpdate(ctx.get(), data, size) != 1) {
        throw std::runtime_error("sha3-256: DigestUpdate failed");
    }

    Digest out{};
    unsigned int out_len = 0;
    if (EVP_DigestFinal_ex(ctx.get(), out.data(), &out_len) != 1) {
        throw std::runtime_error("sha3-256: DigestFinal failed");
    }

    if (out_len != DIGEST_SIZE) {
        throw std::runtime_error("sha3-256: unexpected digest length");
    }

    return out;
}

std::string to_hex(const Digest& digest) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(digest.size() * 2);

    for (std::uint8_t b : digest) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0F]);
    }
    return out;
}

} // namespace cryptocore::hash::sha3_256

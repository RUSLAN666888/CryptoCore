#include "sha256.h"

#include <cstring>
#include <stdexcept>

namespace cryptocore::hash::sha256 {

namespace {

// FIPS 180-4, Section 4.2.2: first 32 bits of the fractional parts
// of the cube roots of the first 64 primes.
constexpr std::array<std::uint32_t, 64> K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

// FIPS 180-4, Section 5.3.3.
constexpr std::array<std::uint32_t, 8> H0 = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

inline std::uint32_t rotr(std::uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

inline std::uint32_t ch(std::uint32_t x, std::uint32_t y, std::uint32_t z) {
    return (x & y) ^ (~x & z);
}

inline std::uint32_t maj(std::uint32_t x, std::uint32_t y, std::uint32_t z) {
    return (x & y) ^ (x & z) ^ (y & z);
}

inline std::uint32_t big_sigma0(std::uint32_t x) {
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22);
}

inline std::uint32_t big_sigma1(std::uint32_t x) {
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25);
}

inline std::uint32_t small_sigma0(std::uint32_t x) {
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3);
}

inline std::uint32_t small_sigma1(std::uint32_t x) {
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10);
}

inline std::uint32_t load_be32(const std::uint8_t* p) {
    return (static_cast<std::uint32_t>(p[0]) << 24)
    | (static_cast<std::uint32_t>(p[1]) << 16)
        | (static_cast<std::uint32_t>(p[2]) << 8)
        |  static_cast<std::uint32_t>(p[3]);
}

inline void store_be32(std::uint8_t* p, std::uint32_t v) {
    p[0] = static_cast<std::uint8_t>(v >> 24);
    p[1] = static_cast<std::uint8_t>(v >> 16);
    p[2] = static_cast<std::uint8_t>(v >> 8);
    p[3] = static_cast<std::uint8_t>(v);
}

} // namespace

SHA256::SHA256()
    : state_(H0)
    , buffer_{}
    , buffer_size_(0)
    , total_bytes_(0)
    , finalized_(false)
{
}

void SHA256::update(const std::uint8_t* data, std::size_t size) {
    if (finalized_) {
        throw std::runtime_error("sha256: update after digest");
    }
    if (size == 0) {
        return;
    }

    total_bytes_ += size;

    // Fill the buffer first.
    if (buffer_size_ > 0) {
        const std::size_t need = BLOCK_SIZE - buffer_size_;
        const std::size_t take = (size < need) ? size : need;

        std::memcpy(buffer_.data() + buffer_size_, data, take);
        buffer_size_ += take;
        data += take;
        size -= take;

        if (buffer_size_ == BLOCK_SIZE) {
            process_block(buffer_.data());
            buffer_size_ = 0;
        }
    }

    // Process full blocks directly.
    while (size >= BLOCK_SIZE) {
        process_block(data);
        data += BLOCK_SIZE;
        size -= BLOCK_SIZE;
    }

    // Buffer the remainder.
    if (size > 0) {
        std::memcpy(buffer_.data(), data, size);
        buffer_size_ = size;
    }
}

void SHA256::update(const std::string& data) {
    update(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

void SHA256::process_block(const std::uint8_t* block) {
    std::uint32_t W[64];

    for (int t = 0; t < 16; ++t) {
        W[t] = load_be32(block + t * 4);
    }
    for (int t = 16; t < 64; ++t) {
        W[t] = small_sigma1(W[t - 2]) + W[t - 7]
               + small_sigma0(W[t - 15]) + W[t - 16];
    }

    std::uint32_t a = state_[0];
    std::uint32_t b = state_[1];
    std::uint32_t c = state_[2];
    std::uint32_t d = state_[3];
    std::uint32_t e = state_[4];
    std::uint32_t f = state_[5];
    std::uint32_t g = state_[6];
    std::uint32_t h = state_[7];

    for (int t = 0; t < 64; ++t) {
        const std::uint32_t T1 = h + big_sigma1(e) + ch(e, f, g) + K[t] + W[t];
        const std::uint32_t T2 = big_sigma0(a) + maj(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + T1;
        d = c;
        c = b;
        b = a;
        a = T1 + T2;
    }

    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
}

void SHA256::finalize() {
    const std::uint64_t bit_len = total_bytes_ * 8;

    // Append 0x80, then zeros, then 64-bit length (big-endian).
    std::uint8_t pad[BLOCK_SIZE * 2] = {};
    const std::size_t pad_len =
        (buffer_size_ < 56) ? (56 - buffer_size_) : (120 - buffer_size_);

    pad[0] = 0x80;
    for (int i = 0; i < 8; ++i) {
        pad[pad_len + i] = static_cast<std::uint8_t>(bit_len >> (56 - i * 8));
    }

    update(pad, pad_len + 8);
    finalized_ = true;
}

Digest SHA256::digest() {
    if (!finalized_) {
        finalize();
    }

    Digest out{};
    for (std::size_t i = 0; i < 8; ++i) {
        store_be32(out.data() + i * 4, state_[i]);
    }
    return out;
}

Digest hash(const std::uint8_t* data, std::size_t size) {
    SHA256 h;
    h.update(data, size);
    return h.digest();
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

} // namespace cryptocore::hash::sha256

#include "gcm.h"
#include "csprng.h"

#include <array>
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace cryptocore::modes::gcm {

namespace {

using aes128::Block;
using aes128::Key;
constexpr std::size_t BLOCK_SIZE = 16;

// ============================================================
// GF(2^128) — предвычисленная таблица (4 бита), McGrew-Viega §4.1
// ============================================================

/**
 * @brief Таблица для умножения на H: 32 таблицы по 16 entries.
 *
 * table[pos][nibble] = nibble * H * P^(4*pos), где P — элемент x.
 * Умножение X • H = XOR table[pos][nibble(pos, X)] для pos = 0..31.
 * pos = 0 — старший ниббл X (биты 127..124).
 */
class GfTable {
public:
    explicit GfTable(const Block& h) {
        // contributions[k] = H * P^k, k = 0..127
        std::array<Block, 128> contributions{};
        Block v = h;
        for (int k = 0; k < 128; ++k) {
            contributions[k] = v;
            v = mul_by_x(v);
        }

        for (int pos = 0; pos < 32; ++pos) {
            const int base = pos * 4;
            for (int nibble = 0; nibble < 16; ++nibble) {
                Block entry{};
                for (int bit = 0; bit < 4; ++bit) {
                    if (nibble & (8 >> bit)) {
                        for (std::size_t i = 0; i < BLOCK_SIZE; ++i) {
                            entry[i] = static_cast<std::uint8_t>(
                                entry[i] ^ contributions[base + bit][i]);
                        }
                    }
                }
                table_[pos][nibble] = entry;
            }
        }
    }

    Block multiply(const Block& x) const {
        Block z{};
        for (int pos = 0; pos < 32; ++pos) {
            const std::size_t byte_idx = static_cast<std::size_t>(pos) / 2;
            const int nibble = (pos % 2 == 0)
                                   ? (x[byte_idx] >> 4)
                                   : (x[byte_idx] & 0x0F);

            const Block& t = table_[pos][nibble];
            for (std::size_t i = 0; i < BLOCK_SIZE; ++i) {
                z[i] = static_cast<std::uint8_t>(z[i] ^ t[i]);
            }
        }
        return z;
    }

private:
    /**
     * @brief Умножить блок на P (элемент x) в GF(2^128).
     *
     * Big-endian: байт 0 — старший. Сдвиг вправо; если выпал младший бит,
     * XOR с R = 0xE1 в старшем байте.
     */
    static Block mul_by_x(const Block& v) {
        Block out{};
        std::uint8_t carry = 0;
        for (std::size_t i = 0; i < BLOCK_SIZE; ++i) {
            const std::uint8_t b = v[i];
            out[i] = static_cast<std::uint8_t>((b >> 1) | (carry << 7));
            carry = b & 1;
        }
        if (carry) {
            out[0] = static_cast<std::uint8_t>(out[0] ^ 0xE1);
        }
        return out;
    }

    std::array<std::array<Block, 16>, 32> table_{};
};

// ============================================================
// GHASH — NIST SP 800-38D, Algorithm 2
// ============================================================

void store_be64(std::uint8_t* out, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out[i] = static_cast<std::uint8_t>(v >> (56 - i * 8));
    }
}

Block ghash(const GfTable& table,
            const std::vector<std::uint8_t>& aad,
            const std::vector<std::uint8_t>& ciphertext) {
    Block y{};

    auto process = [&](const std::uint8_t* data, std::size_t size) {
        std::size_t i = 0;
        while (i + BLOCK_SIZE <= size) {
            Block block{};
            std::copy(data + i, data + i + BLOCK_SIZE, block.begin());
            for (std::size_t k = 0; k < BLOCK_SIZE; ++k) {
                y[k] = static_cast<std::uint8_t>(y[k] ^ block[k]);
            }
            y = table.multiply(y);
            i += BLOCK_SIZE;
        }
        if (i < size) {
            Block block{};
            std::copy(data + i, data + size, block.begin());
            for (std::size_t k = 0; k < BLOCK_SIZE; ++k) {
                y[k] = static_cast<std::uint8_t>(y[k] ^ block[k]);
            }
            y = table.multiply(y);
        }
    };

    process(aad.data(), aad.size());
    process(ciphertext.data(), ciphertext.size());

    Block len_block{};
    store_be64(len_block.data(),
               static_cast<std::uint64_t>(aad.size()) * 8);
    store_be64(len_block.data() + 8,
               static_cast<std::uint64_t>(ciphertext.size()) * 8);
    for (std::size_t k = 0; k < BLOCK_SIZE; ++k) {
        y[k] = static_cast<std::uint8_t>(y[k] ^ len_block[k]);
    }
    y = table.multiply(y);

    return y;
}

// ============================================================
// GCTR — NIST SP 800-38D, Algorithm 3
// ============================================================

void increment_counter(Block& counter) {
    for (std::size_t i = BLOCK_SIZE; i-- > 12; ) {
        counter[i] = static_cast<std::uint8_t>(counter[i] + 1);
        if (counter[i] != 0) return;
    }
}

std::vector<std::uint8_t> gctr(const Block& initial_counter,
                               const std::vector<std::uint8_t>& data,
                               const Key& key) {
    Block counter = initial_counter;
    std::vector<std::uint8_t> out(data.size());

    for (std::size_t off = 0; off < data.size(); off += BLOCK_SIZE) {
        const Block keystream = aes128::encrypt_block(counter, key);
        const std::size_t n = std::min(BLOCK_SIZE, data.size() - off);
        for (std::size_t j = 0; j < n; ++j) {
            out[off + j] = static_cast<std::uint8_t>(data[off + j] ^ keystream[j]);
        }
        increment_counter(counter);
    }
    return out;
}

// ============================================================
// J0, тег
// ============================================================

Block make_j0(const Nonce& nonce) {
    Block j0{};
    std::copy(nonce.begin(), nonce.end(), j0.begin());
    j0[15] = 0x01;
    return j0;
}

bool tags_equal(const Block& a, const Block& b) {
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < BLOCK_SIZE; ++i) {
        diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

Block compute_tag(const Block& h, const Block& j0, const Key& key,
                  const std::vector<std::uint8_t>& aad,
                  const std::vector<std::uint8_t>& ciphertext) {
    const GfTable table(h);
    const Block g = ghash(table, aad, ciphertext);
    const Block s = aes128::encrypt_block(j0, key);

    Block tag{};
    for (std::size_t i = 0; i < BLOCK_SIZE; ++i) {
        tag[i] = static_cast<std::uint8_t>(g[i] ^ s[i]);
    }
    return tag;
}

std::vector<std::uint8_t> read_all(utils::FileReader& in) {
    std::vector<std::uint8_t> data;
    std::array<std::uint8_t, 8192> buf;
    while (true) {
        const std::size_t got = in.read(buf.data(), buf.size());
        if (got == 0) break;
        data.insert(data.end(), buf.begin(),
                    buf.begin() + static_cast<std::ptrdiff_t>(got));
    }
    return data;
}

} // namespace

// ============================================================
// Public API
// ============================================================

std::vector<std::uint8_t> encrypt_with_nonce(
    const std::vector<std::uint8_t>& plaintext,
    const aes128::Key& key,
    const Nonce& nonce,
    const std::vector<std::uint8_t>& aad) {

    const Block zero{};
    const Block h = aes128::encrypt_block(zero, key);
    const Block j0 = make_j0(nonce);

    Block j1 = j0;
    increment_counter(j1);
    const auto ciphertext = gctr(j1, plaintext, key);

    const Block tag = compute_tag(h, j0, key, aad, ciphertext);

    std::vector<std::uint8_t> out;
    out.reserve(NONCE_SIZE + ciphertext.size() + TAG_SIZE);
    out.insert(out.end(), nonce.begin(), nonce.end());
    out.insert(out.end(), ciphertext.begin(), ciphertext.end());
    out.insert(out.end(), tag.begin(), tag.end());
    return out;
}

std::vector<std::uint8_t> decrypt_with_nonce(
    const Nonce& nonce,
    const std::vector<std::uint8_t>& ciphertext,
    const std::vector<std::uint8_t>& tag,
    const aes128::Key& key,
    const std::vector<std::uint8_t>& aad) {

    if (tag.size() != TAG_SIZE) {
        throw std::invalid_argument("gcm: tag must be 16 bytes");
    }

    const Block zero{};
    const Block h = aes128::encrypt_block(zero, key);
    const Block j0 = make_j0(nonce);

    const Block computed = compute_tag(h, j0, key, aad, ciphertext);

    Block expected{};
    std::copy(tag.begin(), tag.end(), expected.begin());

    if (!tags_equal(computed, expected)) {
        throw AuthenticationError("gcm: authentication failed");
    }

    Block j1 = j0;
    increment_counter(j1);
    return gctr(j1, ciphertext, key);
}

void encrypt_file(utils::FileReader& in, utils::FileWriter& out,
                  const aes128::Key& key,
                  const std::vector<std::uint8_t>& aad) {
    const auto nonce_bytes = csprng::generate_random_bytes(NONCE_SIZE);
    Nonce nonce{};
    std::copy(nonce_bytes.begin(), nonce_bytes.end(), nonce.begin());

    const auto plaintext = read_all(in);
    const auto raw = encrypt_with_nonce(plaintext, key, nonce, aad);
    out.write(raw.data(), raw.size());
}

void decrypt_file(utils::FileReader& in, utils::FileWriter& out,
                  const aes128::Key& key,
                  const std::vector<std::uint8_t>& aad) {
    const auto data = read_all(in);

    if (data.size() < NONCE_SIZE + TAG_SIZE) {
        throw std::runtime_error("gcm: input too short");
    }

    Nonce nonce{};
    std::copy(data.begin(),
              data.begin() + static_cast<std::ptrdiff_t>(NONCE_SIZE),
              nonce.begin());

    const std::size_t ct_len = data.size() - NONCE_SIZE - TAG_SIZE;

    std::vector<std::uint8_t> ciphertext(
        data.begin() + static_cast<std::ptrdiff_t>(NONCE_SIZE),
        data.begin() + static_cast<std::ptrdiff_t>(NONCE_SIZE + ct_len));

    std::vector<std::uint8_t> tag(
        data.end() - static_cast<std::ptrdiff_t>(TAG_SIZE),
        data.end());

    const auto plaintext = decrypt_with_nonce(nonce, ciphertext, tag, key, aad);
    if (!plaintext.empty()) {
        out.write(plaintext.data(), plaintext.size());
    }
}

std::pair<std::vector<std::uint8_t>, std::vector<std::uint8_t>>
encrypt(const std::vector<std::uint8_t>& plaintext,
        const std::vector<std::uint8_t>& aad,
        const aes128::Key& key,
        const std::vector<std::uint8_t>& iv) {

    if (iv.size() != NONCE_SIZE) {
        throw std::invalid_argument("gcm: IV must be 12 bytes");
    }

    Nonce nonce{};
    std::copy(iv.begin(), iv.end(), nonce.begin());

    const Block zero{};
    const Block h = aes128::encrypt_block(zero, key);
    const Block j0 = make_j0(nonce);

    Block j1 = j0;
    increment_counter(j1);
    const auto ciphertext = gctr(j1, plaintext, key);

    const Block tag_block = compute_tag(h, j0, key, aad, ciphertext);

    std::vector<std::uint8_t> tag(tag_block.begin(), tag_block.end());
    return {ciphertext, tag};
}

std::vector<std::uint8_t>
decrypt(const std::vector<std::uint8_t>& ciphertext,
        const std::vector<std::uint8_t>& aad,
        const std::vector<std::uint8_t>& tag,
        const aes128::Key& key,
        const std::vector<std::uint8_t>& iv) {

    if (iv.size() != NONCE_SIZE) {
        throw std::invalid_argument("gcm: IV must be 12 bytes");
    }

    Nonce nonce{};
    std::copy(iv.begin(), iv.end(), nonce.begin());

    return decrypt_with_nonce(nonce, ciphertext, tag, key, aad);
}

} // namespace cryptocore::modes::gcm

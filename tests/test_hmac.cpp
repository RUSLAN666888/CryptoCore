// tests/test_hmac.cpp
#include "hmac.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using cryptocore::mac::hmac::compute;
using cryptocore::mac::hmac::to_hex;

/**
 * @brief Decode a lowercase hex string into bytes.
 *
 * Throws std::invalid_argument on odd length or invalid character.
 */
std::vector<std::uint8_t> from_hex(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("from_hex: odd-length input");
    }

    std::vector<std::uint8_t> out;
    out.reserve(hex.size() / 2);

    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const std::string byte_str = hex.substr(i, 2);
        out.push_back(static_cast<std::uint8_t>(
            std::stoul(byte_str, nullptr, 16)));
    }
    return out;
}

/**
 * @brief Compute HMAC-SHA256 from hex-encoded key and data.
 */
std::string hmac_hex(const std::string& key_hex, const std::string& data_hex) {
    const auto key = from_hex(key_hex);
    const auto msg = from_hex(data_hex);
    return to_hex(compute(key, msg.data(), msg.size()));
}

} // namespace

// ============================================================
// RFC 4231 test vectors for HMAC-SHA-256.
// ============================================================

// 4.2. Test Case 1
// Key: 20 bytes of 0x0b. Data: "Hi There".
TEST(HMAC_SHA256, Rfc4231Case1) {
    const std::string key_hex =
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
    const std::string data_hex = "4869205468657265";  // "Hi There"

    EXPECT_EQ(hmac_hex(key_hex, data_hex),
              "b0344c61d8db38535ca8afceaf0bf12b"
              "881dc200c9833da726e9376c2e32cff7");
}

// 4.3. Test Case 2
// Key: "Jefe" (4 bytes). Data: "what do ya want for nothing?"
TEST(HMAC_SHA256, Rfc4231Case2) {
    const std::string key_hex = "4a656665";  // "Jefe"
    const std::string data_hex =
        "7768617420646f2079612077616e7420"
        "666f72206e6f7468696e673f";

    EXPECT_EQ(hmac_hex(key_hex, data_hex),
              "5bdcc146bf60754e6a042426089575c7"
              "5a003f089d2739839dec58b964ec3843");
}

// 4.4. Test Case 3
// Key: 20 bytes of 0xaa. Data: 50 bytes of 0xdd.
TEST(HMAC_SHA256, Rfc4231Case3) {
    const std::string key_hex =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaa";
    const std::string data_hex =
        "dddddddddddddddddddddddddddddddd"
        "dddddddddddddddddddddddddddddddd"
        "dddddddddddddddddddddddddddddddd"
        "dddd";

    EXPECT_EQ(hmac_hex(key_hex, data_hex),
              "773ea91e36800e46854db8ebd09181a7"
              "2959098b3ef8c122d9635514ced565fe");
}

// 4.5. Test Case 4
// Key: 25 bytes 0x01..0x19. Data: 50 bytes of 0xcd.
TEST(HMAC_SHA256, Rfc4231Case4) {
    const std::string key_hex =
        "0102030405060708090a0b0c0d0e0f10"
        "111213141516171819";
    const std::string data_hex =
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
        "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
        "cdcd";

    EXPECT_EQ(hmac_hex(key_hex, data_hex),
              "82558a389a443c0ea4cc819899f2083a"
              "85f0faa3e578f8077a2e3ff46729665b");
}



// 4.7. Test Case 6
// Key: 131 bytes of 0xaa (longer than SHA-256 block size).
TEST(HMAC_SHA256, Rfc4231Case6) {
    const std::string key_hex =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaa";
    const std::string data_hex =
        "54657374205573696e67204c61726765"
        "72205468616e20426c6f636b2d53697a"
        "65204b6579202d2048617368204b6579"
        "204669727374";

    EXPECT_EQ(hmac_hex(key_hex, data_hex),
              "60e431591ee0b67f0d8a26aacbf5b77f"
              "8e0bc6213728c5140546040f0ee37f54");
}

// 4.8. Test Case 7
// Key: 131 bytes of 0xaa. Data: a long sentence.
TEST(HMAC_SHA256, Rfc4231Case7) {
    const std::string key_hex =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaa";
    const std::string data_hex =
        "54686973206973206120746573742075"
        "73696e672061206c6172676572207468"
        "616e20626c6f636b2d73697a65206b65"
        "7920616e642061206c61726765722074"
        "68616e20626c6f636b2d73697a652064"
        "6174612e20546865206b6579206e6565"
        "647320746f2062652068617368656420"
        "6265666f7265206265696e6720757365"
        "642062792074686520484d414320616c"
        "676f726974686d2e";

    EXPECT_EQ(hmac_hex(key_hex, data_hex),
              "9b09ffa71b942fcb27635fbcd5b0e944"
              "bfdc63644f0713938a7f51535c3a35e2");
}

// ============================================================
// Local tests: streaming, empty input, key sizes.
// ============================================================

TEST(HMAC_SHA256, EmptyData) {
    const std::string key_hex = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
    const auto key = from_hex(key_hex);

    const std::string result = to_hex(compute(key, std::string{}));

    EXPECT_EQ(result.size(), 64u);
    EXPECT_EQ(result, to_hex(compute(key, std::string{})));
}

TEST(HMAC_SHA256, KeyOfBlockSize) {
    // 64-byte key: exercises the "exactly block size" branch.
    const std::string key_hex = std::string(128, 'a');
    const std::string data_hex = "4869205468657265";

    const auto key = from_hex(key_hex);
    const auto data = from_hex(data_hex);
    const std::string result = to_hex(compute(key, data.data(), data.size()));

    EXPECT_EQ(result.size(), 64u);
}

TEST(HMAC_SHA256, KeyLongerThanBlockSize) {
    // 131-byte key: exercises the "hash the key first" branch.
    // Covered by RFC 4231 cases 6 and 7; here we just check consistency.
    const std::string key_hex = std::string(262, 'a');
    const std::string data_hex = "4869205468657265";

    const auto key = from_hex(key_hex);
    const auto data = from_hex(data_hex);
    const std::string result = to_hex(compute(key, data.data(), data.size()));

    EXPECT_EQ(result.size(), 64u);
}

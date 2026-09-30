#include "sha3_256.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>

namespace {

using cryptocore::hash::sha3_256::hash;
using cryptocore::hash::sha3_256::to_hex;

std::string hex_of(const std::string& s) {
    const auto d = hash(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
    return to_hex(d);
}

} // namespace

// FIPS 202 test vectors.
TEST(SHA3_256, EmptyInput) {
    EXPECT_EQ(hex_of(""),
              "a7ffc6f8bf1ed76651c14756a061d662"
              "f580ff4de43b49fa82d80a4b80f8434a");
}

TEST(SHA3_256, Abc) {
    EXPECT_EQ(hex_of("abc"),
              "3a985da74fe225b2045c172d6bd390bd"
              "855f086e3e9d525b46bfe24511431532");
}

TEST(SHA3_256, LongMessage) {
    EXPECT_EQ(hex_of("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
              "41c0dba2a9d6240849100376a8235e2c"
              "82e1b9998a999e21db32dd97496d3376");
}

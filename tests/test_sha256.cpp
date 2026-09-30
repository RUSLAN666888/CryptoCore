#include "sha256.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>
#include <vector>

namespace {

using cryptocore::hash::sha256::hash;
using cryptocore::hash::sha256::SHA256;
using cryptocore::hash::sha256::to_hex;

std::string hex_of(const std::string& s) {
    const auto d = hash(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
    return to_hex(d);
}

} // namespace

TEST(SHA256, EmptyInput) {
    EXPECT_EQ(hex_of(""),
              "e3b0c44298fc1c149afbf4c8996fb924"
              "27ae41e4649b934ca495991b7852b855");
}

TEST(SHA256, Abc) {
    EXPECT_EQ(hex_of("abc"),
              "ba7816bf8f01cfea414140de5dae2223"
              "b00361a396177a9cb410ff61f20015ad");
}

TEST(SHA256, TwoBlockMessage) {
    EXPECT_EQ(hex_of("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
              "248d6a61d20638b8e5c026930c3e6039"
              "a33ce45964ff2167f6ecedd419db06c1");
}

TEST(SHA256, IncrementalUpdate) {
    SHA256 h;
    h.update("ab");
    h.update("c");
    EXPECT_EQ(to_hex(h.digest()),
              "ba7816bf8f01cfea414140de5dae2223"
              "b00361a396177a9cb410ff61f20015ad");
}

TEST(SHA256, OneMillionA) {
    SHA256 h;
    std::vector<std::uint8_t> chunk(1000, 'a');
    for (int i = 0; i < 1000; ++i) {
        h.update(chunk.data(), chunk.size());
    }
    EXPECT_EQ(to_hex(h.digest()),
              "cdc76e5c9914fb9281a1c7e284d73e67"
              "f1809a48a497200e046d39ccc7112cd0");
}

TEST(SHA256, AvalancheEffect) {
    const std::string a = "Hello, world!";
    const std::string b = "Hello, world?";

    const auto ha = hash(reinterpret_cast<const std::uint8_t*>(a.data()), a.size());
    const auto hb = hash(reinterpret_cast<const std::uint8_t*>(b.data()), b.size());

    int diff_bits = 0;
    for (std::size_t i = 0; i < ha.size(); ++i) {
        std::uint8_t x = ha[i] ^ hb[i];
        while (x) {
            diff_bits += x & 1;
            x >>= 1;
        }
    }

    EXPECT_GT(diff_bits, 80);
    EXPECT_LT(diff_bits, 176);
}

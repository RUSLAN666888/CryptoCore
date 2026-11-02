#include "pbkdf2.h"
#include "hierarchy.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace {

using cryptocore::kdf::pbkdf2_hmac_sha256;
using cryptocore::kdf::hierarchy::derive_key;

std::vector<std::uint8_t> bytes(const std::string& s) {
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

std::string hex(const std::vector<std::uint8_t>& v) {
    static constexpr char h[] = "0123456789abcdef";
    std::string out;
    for (auto b : v) {
        out.push_back(h[b >> 4]);
        out.push_back(h[b & 0x0F]);
    }
    return out;
}

// PBKDF2-HMAC-SHA256 test vectors (RFC 6070 inputs, SHA-256 PRF).

TEST(Pbkdf2, TestCase1) {
    auto dk = pbkdf2_hmac_sha256(bytes("password"), bytes("salt"), 1, 32);
    EXPECT_EQ(hex(dk),
              "120fb6cffcf8b32c43e7225256c4f837"
              "a86548c92ccc35480805987cb70be17b");
}

TEST(Pbkdf2, TestCase2) {
    auto dk = pbkdf2_hmac_sha256(bytes("password"), bytes("salt"), 2, 32);
    EXPECT_EQ(hex(dk),
              "ae4d0c95af6b46d32d0adff928f06dd0"
              "2a303f8ef3c251dfd6e2d85a95474c43");
}

TEST(Pbkdf2, TestCase3) {
    auto dk = pbkdf2_hmac_sha256(bytes("password"), bytes("salt"), 4096, 32);
    EXPECT_EQ(hex(dk),
              "c5e478d59288c841aa530db6845c4c8d"
              "962893a001ce4e11a4963873aa98134a");
}

TEST(Pbkdf2, TestCase5_LongPassword) {
    auto dk = pbkdf2_hmac_sha256(
        bytes("passwordPASSWORDpassword"),
        bytes("saltSALTsaltSALTsaltSALTsaltSALTsalt"),
        4096, 40);
    EXPECT_EQ(hex(dk),
              "348c89dbcbd32b2f32d814b8116e84cf2b17"
              "347ebc1800181c4e2a1fb8dd53e1c63551"
              "8c7dac47e9");
}

TEST(Pbkdf2, TestCase6_EmbeddedNul) {
    std::vector<std::uint8_t> p = {'p','a','s','s',0,'w','o','r','d'};
    std::vector<std::uint8_t> s = {'s','a',0,'l','t'};
    auto dk = pbkdf2_hmac_sha256(p, s, 4096, 16);
    EXPECT_EQ(hex(dk), "89b69d0516f829893c696226650a8687");
}

TEST(Pbkdf2, RejectZeroIterations) {
    EXPECT_THROW(
        pbkdf2_hmac_sha256(bytes("p"), bytes("s"), 0, 16),
        cryptocore::kdf::KdfError);
}

// ============================================================
// derive_key
// ============================================================

TEST(DeriveKey, Deterministic) {
    auto master = bytes("master-key-32-bytes-long!!!!!!!");
    auto a = derive_key(master, "encryption", 16);
    auto b = derive_key(master, "encryption", 16);
    EXPECT_EQ(a, b);
}

TEST(DeriveKey, DifferentContexts) {
    auto master = bytes("master-key-32-bytes-long!!!!!!!");
    auto enc = derive_key(master, "encryption", 16);
    auto mac = derive_key(master, "authentication", 16);
    EXPECT_NE(enc, mac);
}

TEST(DeriveKey, Lengths) {
    auto master = bytes("master");
    EXPECT_EQ(derive_key(master, "x", 1).size(), 1u);
    EXPECT_EQ(derive_key(master, "x", 16).size(), 16u);
    EXPECT_EQ(derive_key(master, "x", 32).size(), 32u);
    EXPECT_EQ(derive_key(master, "x", 100).size(), 100u);
}

TEST(DeriveKey, MultiBlockPrefix) {
    auto master = bytes("master");
    auto a = derive_key(master, "x", 32);
    auto b = derive_key(master, "x", 64);
    EXPECT_TRUE(std::equal(a.begin(), a.end(), b.begin()));
}

}

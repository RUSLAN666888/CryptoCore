#include <gtest/gtest.h>
#include "gcm.h"
#include "hex.h"
#include <algorithm>
#include <vector>
#include "csprng.h"
#include <set>
#include <string>

using namespace cryptocore;
using namespace cryptocore::aead::gcm;

static aes128::Key key_from_hex(const std::string& hex) {
    auto bytes = utils::hex_to_bytes(hex);
    aes128::Key key{};
    std::copy(bytes.begin(), bytes.end(), key.begin());
    return key;
}

static std::vector<std::uint8_t> vec_from_hex(const std::string& hex) {
    return utils::hex_to_bytes(hex);
}

// ---------------------------------------------------------------------------
// NIST SP 800-38D, Test Case 2
// ---------------------------------------------------------------------------
TEST(GcmTest, NistTestCase2_Encrypt) {
    auto key = key_from_hex("00000000000000000000000000000000");
    auto iv = vec_from_hex("000000000000000000000000");
    auto pt = vec_from_hex("00000000000000000000000000000000");
    std::vector<std::uint8_t> aad;

    auto [ct, tag] = encrypt(pt, aad, key, iv);

    EXPECT_EQ(utils::bytes_to_hex(ct), "0388dace60b6a392f328c2b971b2fe78");
    EXPECT_EQ(utils::bytes_to_hex(tag), "ab6e47d42cec13bdf53a67b21257bddf");
}

TEST(GcmTest, NistTestCase2_Decrypt) {
    auto key = key_from_hex("00000000000000000000000000000000");
    auto iv = vec_from_hex("000000000000000000000000");
    auto ct = vec_from_hex("0388dace60b6a392f328c2b971b2fe78");
    auto tag = vec_from_hex("ab6e47d42cec13bdf53a67b21257bddf");
    std::vector<std::uint8_t> aad;

    auto pt = decrypt(ct, aad, tag, key, iv);

    EXPECT_EQ(utils::bytes_to_hex(pt), "00000000000000000000000000000000");
}

// ---------------------------------------------------------------------------
// NIST SP 800-38D, Test Case 3 (без AAD)
// ---------------------------------------------------------------------------
TEST(GcmTest, NistTestCase3_Encrypt) {
    auto key = key_from_hex("feffe9928665731c6d6a8f9467308308");
    auto iv = vec_from_hex("cafebabefacedbaddecaf888");
    auto pt = vec_from_hex(
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b391aafd255");
    std::vector<std::uint8_t> aad;

    auto [ct, tag] = encrypt(pt, aad, key, iv);

    EXPECT_EQ(utils::bytes_to_hex(ct),
              "42831ec2217774244b7221b784d0d49c"
              "e3aa212f2c02a4e035c17e2329aca12e"
              "21d514b25466931c7d8f6a5aac84aa05"
              "1ba30b396a0aac973d58e091473f5985");
    EXPECT_EQ(utils::bytes_to_hex(tag), "4d5c2af327cd64a62cf35abd2ba6fab4");
}

TEST(GcmTest, NistTestCase3_Decrypt) {
    auto key = key_from_hex("feffe9928665731c6d6a8f9467308308");
    auto iv = vec_from_hex("cafebabefacedbaddecaf888");
    auto ct = vec_from_hex(
        "42831ec2217774244b7221b784d0d49c"
        "e3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa05"
        "1ba30b396a0aac973d58e091473f5985");
    auto tag = vec_from_hex("4d5c2af327cd64a62cf35abd2ba6fab4");
    std::vector<std::uint8_t> aad;

    auto pt = decrypt(ct, aad, tag, key, iv);

    EXPECT_EQ(utils::bytes_to_hex(pt),
              "d9313225f88406e5a55909c5aff5269a"
              "86a7a9531534f7da2e4c303d8a318a72"
              "1c3c0c95956809532fcf0e2449a6b525"
              "b16aedf5aa0de657ba637b391aafd255");
}

// ---------------------------------------------------------------------------
// NIST SP 800-38D, Test Case 4 (с AAD)
// ---------------------------------------------------------------------------
TEST(GcmTest, NistTestCase4_Encrypt) {
    auto key = key_from_hex("feffe9928665731c6d6a8f9467308308");
    auto iv = vec_from_hex("cafebabefacedbaddecaf888");
    auto aad = vec_from_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    auto pt = vec_from_hex(
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b39");

    auto [ct, tag] = encrypt(pt, aad, key, iv);

    EXPECT_EQ(utils::bytes_to_hex(ct),
              "42831ec2217774244b7221b784d0d49c"
              "e3aa212f2c02a4e035c17e2329aca12e"
              "21d514b25466931c7d8f6a5aac84aa05"
              "1ba30b396a0aac973d58e091");
    EXPECT_EQ(utils::bytes_to_hex(tag), "5bc94fbc3221a5db94fae95ae7121a47");
}

TEST(GcmTest, NistTestCase4_Decrypt) {
    auto key = key_from_hex("feffe9928665731c6d6a8f9467308308");
    auto iv = vec_from_hex("cafebabefacedbaddecaf888");
    auto aad = vec_from_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    auto ct = vec_from_hex(
        "42831ec2217774244b7221b784d0d49c"
        "e3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa05"
        "1ba30b396a0aac973d58e091");
    auto tag = vec_from_hex("5bc94fbc3221a5db94fae95ae7121a47");

    auto pt = decrypt(ct, aad, tag, key, iv);

    EXPECT_EQ(utils::bytes_to_hex(pt),
              "d9313225f88406e5a55909c5aff5269a"
              "86a7a9531534f7da2e4c303d8a318a72"
              "1c3c0c95956809532fcf0e2449a6b525"
              "b16aedf5aa0de657ba637b39");
}

// ---------------------------------------------------------------------------
// Подделанный тег должен быть отвергнут
// ---------------------------------------------------------------------------
TEST(GcmTest, RejectTamperedTag) {
    auto key = key_from_hex("feffe9928665731c6d6a8f9467308308");
    auto iv = vec_from_hex("cafebabefacedbaddecaf888");
    auto ct = vec_from_hex("0388dace60b6a392f328c2b971b2fe78");
    auto bad_tag = vec_from_hex("00000000000000000000000000000000");
    std::vector<std::uint8_t> aad;

    EXPECT_THROW(decrypt(ct, aad, bad_tag, key, iv), GcmError);
}

// ---------------------------------------------------------------------------
// Пустой plaintext: C пуст, тег всё равно должен совпасть с NIST-вектором
// (Test Case 1: Key=0^128, IV=0^96, P=empty, A=empty)
// Expected T: 58e2fccefa7e3061367f1d57a4e7455a
// ---------------------------------------------------------------------------
TEST(GcmTest, NistTestCase1_EmptyPlaintext) {
    auto key = key_from_hex("00000000000000000000000000000000");
    auto iv = vec_from_hex("000000000000000000000000");
    std::vector<std::uint8_t> pt;
    std::vector<std::uint8_t> aad;

    auto [ct, tag] = encrypt(pt, aad, key, iv);

    EXPECT_TRUE(ct.empty());
    EXPECT_EQ(utils::bytes_to_hex(tag), "58e2fccefa7e3061367f1d57a4e7455a");
}

TEST(GcmTest, RejectTamperedAad) {
    auto key = key_from_hex("00112233445566778899aabbccddeeff");
    auto iv = vec_from_hex("000102030405060708090a0b");
    auto aad_ok = vec_from_hex("aabbccdd");
    auto aad_bad = vec_from_hex("11223344");
    auto pt = vec_from_hex("00112233445566778899aabbccddeeff");

    auto [ct, tag] = encrypt(pt, aad_ok, key, iv);
    EXPECT_THROW(decrypt(ct, aad_bad, tag, key, iv), GcmError);
}

TEST(GcmTest, RejectTamperedCiphertext) {
    auto key = key_from_hex("00112233445566778899aabbccddeeff");
    auto iv = vec_from_hex("000102030405060708090a0b");
    auto pt = vec_from_hex("00112233445566778899aabbccddeeff");
    std::vector<std::uint8_t> aad;

    auto [ct, tag] = encrypt(pt, aad, key, iv);
    ct[0] ^= 0x01;
    EXPECT_THROW(decrypt(ct, aad, tag, key, iv), GcmError);
}

TEST(GcmTest, NonceUniqueness) {
    std::set<std::string> seen;
    for (int i = 0; i < 1000; ++i) {
        auto bytes = csprng::generate_random_bytes(12);
        seen.insert(utils::bytes_to_hex(bytes));
    }
    EXPECT_EQ(seen.size(), 1000u);
}

TEST(GcmTest, LargeAad) {
    auto key = key_from_hex("00112233445566778899aabbccddeeff");
    auto iv = vec_from_hex("000102030405060708090a0b");
    std::vector<std::uint8_t> aad(1024 * 1024, 0xAA);  // 1 MB
    auto pt = vec_from_hex("00112233445566778899aabbccddeeff");

    auto [ct, tag] = encrypt(pt, aad, key, iv);
    auto dec = decrypt(ct, aad, tag, key, iv);
    EXPECT_EQ(dec, pt);
}

#include "encrypt_then_mac.h"
#include "file_io.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <vector>

namespace {

namespace fs = std::filesystem;

using cryptocore::aead::AuthenticationError;
using cryptocore::aead::decrypt_file;
using cryptocore::aead::encrypt_file;
using cryptocore::aead::IV_SIZE;
using cryptocore::aead::TAG_SIZE;
using cryptocore::utils::FileReader;
using cryptocore::utils::FileWriter;
using cryptocore::utils::read_file;
using cryptocore::utils::write_file;

const fs::path kDir = fs::temp_directory_path() / "cryptocore_etm_test";
const fs::path kIn  = kDir / "in.bin";
const fs::path kEnc = kDir / "enc.bin";
const fs::path kDec = kDir / "dec.bin";

const std::vector<std::uint8_t> kMaster(32, 0x42);

class EtmTest : public ::testing::Test {
protected:
    void SetUp() override { fs::create_directories(kDir); }
    void TearDown() override {
        std::error_code ec;
        fs::remove_all(kDir, ec);
    }
};

std::vector<std::uint8_t> bytes(const std::string& s) {
    return std::vector<std::uint8_t>(s.begin(), s.end());
}

std::vector<std::uint8_t> round_trip(
    const std::vector<std::uint8_t>& pt,
    const std::vector<std::uint8_t>& aad) {

    write_file(kIn.string(), pt);

    {
        FileReader in(kIn.string());
        FileWriter out(kEnc.string());
        encrypt_file(in, out, kMaster, aad);
    }
    {
        FileReader in(kEnc.string());
        FileWriter out(kDec.string());
        decrypt_file(in, out, kMaster, aad);
    }

    return read_file(kDec.string());
}

} // namespace

TEST_F(EtmTest, RoundTripEmpty) {
    EXPECT_TRUE(round_trip({}, {}).empty());
}

TEST_F(EtmTest, RoundTripShort) {
    const auto pt = bytes("Hello, EtM!");
    EXPECT_EQ(round_trip(pt, {}), pt);
}

TEST_F(EtmTest, RoundTripWithAad) {
    const auto pt = bytes("Some data");
    EXPECT_EQ(round_trip(pt, bytes("header")), pt);
}

TEST_F(EtmTest, RoundTripLong) {
    std::vector<std::uint8_t> pt(1000);
    for (std::size_t i = 0; i < pt.size(); ++i) {
        pt[i] = static_cast<std::uint8_t>(i);
    }
    EXPECT_EQ(round_trip(pt, bytes("aad")), pt);
}

TEST_F(EtmTest, CiphertextSize) {
    const auto pt = bytes("12345");
    write_file(kIn.string(), pt);
    {
        FileReader in(kIn.string());
        FileWriter out(kEnc.string());
        encrypt_file(in, out, kMaster, {});
    }
    EXPECT_EQ(read_file(kEnc.string()).size(),
              IV_SIZE + pt.size() + TAG_SIZE);
}

TEST_F(EtmTest, WrongAadFails) {
    const auto pt = bytes("data");
    write_file(kIn.string(), pt);
    {
        FileReader in(kIn.string());
        FileWriter out(kEnc.string());
        encrypt_file(in, out, kMaster, bytes("correct"));
    }

    FileReader in(kEnc.string());
    FileWriter out(kDec.string());
    EXPECT_THROW(decrypt_file(in, out, kMaster, bytes("wrong")),
                 AuthenticationError);
}

TEST_F(EtmTest, TamperedCiphertextFails) {
    const auto pt = bytes("data");
    write_file(kIn.string(), pt);
    {
        FileReader in(kIn.string());
        FileWriter out(kEnc.string());
        encrypt_file(in, out, kMaster, {});
    }

    auto ct = read_file(kEnc.string());
    ct[IV_SIZE] ^= 0x01;
    write_file(kEnc.string(), ct);

    FileReader in(kEnc.string());
    FileWriter out(kDec.string());
    EXPECT_THROW(decrypt_file(in, out, kMaster, {}), AuthenticationError);
}

TEST_F(EtmTest, TamperedTagFails) {
    const auto pt = bytes("data");
    write_file(kIn.string(), pt);
    {
        FileReader in(kIn.string());
        FileWriter out(kEnc.string());
        encrypt_file(in, out, kMaster, {});
    }

    auto ct = read_file(kEnc.string());
    ct.back() ^= 0x01;
    write_file(kEnc.string(), ct);

    FileReader in(kEnc.string());
    FileWriter out(kDec.string());
    EXPECT_THROW(decrypt_file(in, out, kMaster, {}), AuthenticationError);
}

TEST_F(EtmTest, WrongMasterKeyFails) {
    const auto pt = bytes("data");
    write_file(kIn.string(), pt);
    {
        FileReader in(kIn.string());
        FileWriter out(kEnc.string());
        encrypt_file(in, out, kMaster, {});
    }

    const std::vector<std::uint8_t> other(32, 0x43);

    FileReader in(kEnc.string());
    FileWriter out(kDec.string());
    EXPECT_THROW(decrypt_file(in, out, other, {}), AuthenticationError);
}

TEST_F(EtmTest, RejectShortMasterKey) {
    write_file(kIn.string(), bytes("x"));

    FileReader in(kIn.string());
    FileWriter out(kEnc.string());

    const std::vector<std::uint8_t> short_key(8, 0);
    EXPECT_THROW(encrypt_file(in, out, short_key, {}),
                 std::invalid_argument);
}

TEST_F(EtmTest, RejectShortInput) {
    write_file(kEnc.string(), std::vector<std::uint8_t>(10, 0));

    FileReader in(kEnc.string());
    FileWriter out(kDec.string());
    EXPECT_THROW(decrypt_file(in, out, kMaster, {}),
                 std::invalid_argument);
}

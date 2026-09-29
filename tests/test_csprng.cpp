#include <gtest/gtest.h>
#include "csprng.h"
#include "hex.h"

#include <set>
#include <string>

using cryptocore::csprng::generate_random_bytes;
using cryptocore::utils::bytes_to_hex;

TEST(Csprng, GeneratesRequestedSize) {
    EXPECT_EQ(generate_random_bytes(0).size(), 0u);
    EXPECT_EQ(generate_random_bytes(16).size(), 16u);
    EXPECT_EQ(generate_random_bytes(100).size(), 100u);
}

TEST(Csprng, FillsBuffer) {
    std::uint8_t buf[32] = {};
    generate_random_bytes(buf, 32);

    bool all_zero = true;
    for (auto b : buf) {
        if (b != 0) { all_zero = false; break; }
    }
    EXPECT_FALSE(all_zero);
}

TEST(Csprng, ProducesUniqueValues) {
    std::set<std::string> seen;
    for (int i = 0; i < 100; ++i) {
        seen.insert(bytes_to_hex(generate_random_bytes(16)));
    }
    EXPECT_EQ(seen.size(), 100u);
}

/**
 * @brief Generate 1000 keys of 16 bytes and verify all are unique.
 *
 * A real CSPRNG will never produce a duplicate in this sample
 * (probability ~2^-128 per pair). Any duplicate indicates a critical
 * defect, such as a fixed value or a non-cryptographic generator.
 */
TEST(CsprngUniqueness, ThousandKeysAreUnique) {
    constexpr int kCount = 1000;
    std::set<std::string> seen;

    for (int i = 0; i < kCount; ++i) {
        const auto bytes = generate_random_bytes(16);
        const std::string hex = bytes_to_hex(bytes);
        EXPECT_TRUE(seen.insert(hex).second)
            << "duplicate key on iteration " << i << ": " << hex;
    }

    EXPECT_EQ(seen.size(), static_cast<std::size_t>(kCount));
}
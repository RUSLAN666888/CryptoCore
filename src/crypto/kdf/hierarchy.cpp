#include "hierarchy.h"
#include "hmac.h"

#include <stdexcept>

namespace cryptocore::kdf::hierarchy {

namespace {
constexpr std::size_t HASH_LEN = 32;

void store_be32(std::uint8_t* out, std::uint32_t v) {
    out[0] = static_cast<std::uint8_t>(v >> 24);
    out[1] = static_cast<std::uint8_t>(v >> 16);
    out[2] = static_cast<std::uint8_t>(v >> 8);
    out[3] = static_cast<std::uint8_t>(v);
}
} // namespace

std::vector<std::uint8_t> derive_key(
    const std::vector<std::uint8_t>& master_key,
    const std::string& context,
    std::size_t length) {

    if (length == 0) {
        throw std::invalid_argument("derive_key: length must be > 0");
    }

    std::vector<std::uint8_t> result;
    result.reserve(length + HASH_LEN);

    std::uint32_t counter = 1;

    while (result.size() < length) {
        std::vector<std::uint8_t> input(context.begin(), context.end());
        input.resize(input.size() + 4);
        store_be32(input.data() + input.size() - 4, counter);

        const auto block = mac::hmac::compute(
            master_key, input.data(), input.size());

        result.insert(result.end(), block.begin(), block.end());
        ++counter;
    }

    result.resize(length);
    return result;
}

}

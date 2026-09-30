#include "hash_stream.h"

#include <array>

namespace cryptocore::hash {

sha256::Digest sha256_file(utils::FileReader& in) {
    sha256::SHA256 h;

    constexpr std::size_t CHUNK = 8192;
    std::array<std::uint8_t, CHUNK> buf;

    while (true) {
        const std::size_t got = in.read(buf.data(), buf.size());
        if (got == 0) {
            break;
        }
        h.update(buf.data(), got);
    }

    return h.digest();
}

} // namespace cryptocore::hash

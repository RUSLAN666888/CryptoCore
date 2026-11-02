#ifndef CRYPTOCORE_KDF_HIERARCHY_H
#define CRYPTOCORE_KDF_HIERARCHY_H

#include <cstdint>
#include <string>
#include <vector>

namespace cryptocore::kdf::hierarchy {

/**
 * @brief Иерархия ключей: derive_key(master, context, length).
 *
 * Генерирует блоки HMAC-SHA256(master, context || INT_32_BE(counter))
 * и склеивает, обрезая до length.
 *
 * @throws std::invalid_argument Если length == 0.
 */
std::vector<std::uint8_t> derive_key(
    const std::vector<std::uint8_t>& master_key,
    const std::string& context,
    std::size_t length);

}
#endif

// src/utils/hex.h
#ifndef CRYPTOCORE_UTILS_HEX_H
#define CRYPTOCORE_UTILS_HEX_H

#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace cryptocore::utils {

/**
 * @brief Возбрасывается, когда hex-строку не удаётся декодировать.
 */
class HexError : public std::invalid_argument {
public:
    using std::invalid_argument::invalid_argument;
};

/**
 * @brief Декодирует шестнадцатеричную строку в сырые байты.
 *
 * Принимает как строчные, так и прописные hex-цифры. Вход должен
 * иметь чётную длину, поскольку каждый байт кодируется ровно двумя
 * hex-символами.
 *
 * @param hex Hex-строка, например "00112233aabbccdd".
 * @return Декодированные байты.
 *
 * @throws HexError Если строка имеет нечётную длину или содержит
 *         символ вне диапазона [0-9a-fA-F].
 *
 * @note Пустая входная строка даёт пустой выходной вектор. Это
 *       вполне определено и не является ошибкой.
 */
std::vector<std::uint8_t> hex_to_bytes(const std::string& hex);

/**
 * @brief Кодирует сырые байты в шестнадцатеричную строку в нижнем регистре.
 *
 * Каждый байт представляется ровно двумя hex-символами, сначала
 * старший полубайт.
 *
 * @param bytes Сырые байты для кодирования.
 * @return Hex-строка в нижнем регистре длиной `2 * bytes.size()`.
 *
 * @note Эта функция не выбрасывает исключений.
 */
std::string bytes_to_hex(const std::vector<std::uint8_t>& bytes);

}

#endif // CRYPTOCORE_UTILS_HEX_HPP

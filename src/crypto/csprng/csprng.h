#ifndef CRYPTOCORE_CSPRNG_CSPRNG_H
#define CRYPTOCORE_CSPRNG_CSPRNG_H

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace cryptocore::csprng {

/**
 * @brief Возбрасывается, когда генератор случайных чисел даёт сбой.
 */
class RandomError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/**
 * @brief Заполняет `buffer` `size` криптографически стойкими случайными байтами.
 *
 * Основано на OpenSSL RAND_bytes(), который черпает энтропию из
 * операционной системы. Подходит для ключей и IV.
 *
 * @param buffer Целевой буфер. Должен быть длиной не менее `size` байт.
 * @param size   Количество байт для генерации. Ноль допускается.
 *
 * @throws RandomError Если генератор даёт сбой.
 */
void generate_random_bytes(std::uint8_t* buffer, std::size_t size);

/**
 * @brief Генерирует `size` криптографически стойких случайных байтов.
 *
 * @throws RandomError Если генератор даёт сбой.
 */
std::vector<std::uint8_t> generate_random_bytes(std::size_t size);

}

#endif // CRYPTOCORE_CSPRNG_CSPRNG_H

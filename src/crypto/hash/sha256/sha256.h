#ifndef CRYPTOCORE_HASH_SHA256_H
#define CRYPTOCORE_HASH_SHA256_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cryptocore::hash::sha256 {

/**
 * @brief Размер дайджеста SHA-256 в байтах.
 */
inline constexpr std::size_t DIGEST_SIZE = 32;

/**
 * @brief Размер внутреннего блока сообщения в байтах.
 */
inline constexpr std::size_t BLOCK_SIZE = 64;

/**
 * @brief 256-битный дайджест SHA-256.
 */
using Digest = std::array<std::uint8_t, DIGEST_SIZE>;

/**
 * @brief Инкрементальный хешер SHA-256.
 *
 * Реализует FIPS 180-4 с нуля. Подавайте данные через update(), затем
 * вызывайте digest() для получения итогового хеша. update() можно
 * вызывать многократно; digest() финализирует объект, и после него
 * нельзя снова вызывать update().
 *
 * Пример:
 * @code
 * SHA256 h;
 * h.update("abc", 3);
 * auto d = h.digest();
 * @endcode
 */
class SHA256 {
public:
    SHA256();

    /**
     * @brief Подаёт данные в хеш.
     *
     * @param data Указатель на входные байты.
     * @param size Количество обрабатываемых байт.
     */
    void update(const std::uint8_t* data, std::size_t size);

    /**
     * @brief Удобная перегрузка для строк.
     */
    void update(const std::string& data);

    /**
     * @brief Финализирует и возвращает 32-байтовый дайджест.
     *
     * Применяет дополнение по FIPS 180-4 к внутреннему буферу,
     * обрабатывает оставшийся блок(и) и возвращает значение хеша.
     * После этого вызова объект не следует использовать для дальнейших
     * обновлений.
     */
    Digest digest();

private:
    void process_block(const std::uint8_t* block);
    void finalize();

    std::array<std::uint32_t, 8> state_;
    std::array<std::uint8_t, BLOCK_SIZE> buffer_;
    std::size_t buffer_size_;
    std::uint64_t total_bytes_;
    bool finalized_;
};

/**
 * @brief Одноразовый хеш непрерывного буфера.
 */
Digest hash(const std::uint8_t* data, std::size_t size);

/**
 * @brief Возвращает дайджест в виде hex-строки в нижнем регистре.
 */
std::string to_hex(const Digest& digest);

}

#endif // CRYPTOCORE_HASH_SHA256_H

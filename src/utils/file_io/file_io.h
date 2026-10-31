#ifndef CRYPTOCORE_UTILS_FILE_IO_H
#define CRYPTOCORE_UTILS_FILE_IO_H

#include <cstdint>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace cryptocore::utils {

/**
 * @brief Возбрасывается, когда файл не удаётся открыть, прочитать или записать.
 */
class FileError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/**
 * @brief Потоковый читатель бинарных файлов.
 *
 * Оборачивает std::ifstream. Чтение буферизуется базовым потоком,
 * поэтому небольшие чтения (например, по 16 байт) обходятся дёшево.
 */
class FileReader {
public:
    /**
     * @brief Открывает файл для чтения в бинарном режиме.
     * @throws FileError Если файл не удаётся открыть.
     */
    explicit FileReader(const std::string& path);

    /**
     * @brief Читает до `max_bytes` байт в `buffer`.
     *
     * @param buffer Целевой буфер. Должен быть длиной не менее `max_bytes`.
     * @param max_bytes Максимальное количество байт для чтения.
     * @return Количество фактически прочитанных байт. 0 означает конец файла.
     *
     * @throws FileError При ошибке чтения.
     */
    std::size_t read(std::uint8_t* buffer, std::size_t max_bytes);

    /**
     * @brief Перемещает позицию чтения на абсолютное смещение от начала.
     *
     * Сбрасывает состояние end-of-file или fail, оставленное предыдущими
     * чтениями.
     *
     * @param offset Смещение в байтах от начала файла.
     * @throws FileError Если позиционирование даёт сбой.
     */
    void seek(std::size_t offset);

    /**
     * @brief Возвращает текущую позицию чтения в байтах от начала.
     *
     * @throws FileError Если позицию не удаётся определить.
     */
    std::size_t tell();

    /**
     * @brief Возвращает количество байт, оставшихся от текущей позиции.
     *
     * После того как read() продвигает позицию, size() отражает только
     * непрочитанный хвост. В начале только что открытого файла это
     * равно полному размеру файла.
     *
     * @throws FileError Если размер не удаётся определить.
     */
    std::size_t size();

    /**
     * @brief Возвращает true, если последнее чтение достигло конца файла.
     */
    bool eof();

private:
    std::ifstream file_;
};

/**
 * @brief Потоковый писатель бинарных файлов.
 *
 * Оборачивает std::ofstream. Запись буферизуется базовым потоком.
 * Файл создаётся или усекается при конструировании.
 */
class FileWriter {
public:
    /**
     * @brief Открывает файл для записи в бинарном режиме, усекая его.
     * @throws FileError Если файл не удаётся открыть.
     */
    explicit FileWriter(const std::string& path);

    /**
     * @brief Записывает ровно `size` байт из `data`.
     *
     * @throws FileError При ошибке записи.
     */
    void write(const std::uint8_t* data, std::size_t size);

private:
    std::ofstream file_;
};

/**
 * @brief Читает всё содержимое файла в вектор байт.
 *
 * @throws FileError Если файл не удаётся открыть или прочитать.
 *
 * @note Загружает весь файл в память. Для больших файлов используйте
 *       FileReader.
 */
std::vector<std::uint8_t> read_file(const std::string& path);

/**
 * @brief Записывает сырые байты в файл, перезаписывая его, если он существует.
 *
 * @throws FileError Если файл не удаётся открыть или записать.
 */
void write_file(const std::string& path, const std::vector<std::uint8_t>& data);

}

#endif // CRYPTOCORE_UTILS_FILE_IO_H

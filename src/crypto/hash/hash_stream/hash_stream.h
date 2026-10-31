#ifndef CRYPTOCORE_HASH_STREAM_H
#define CRYPTOCORE_HASH_STREAM_H

#include "file_io.h"
#include "sha256.h"

#include <cstdint>
#include <vector>

namespace cryptocore::hash {

/**
 * @brief Вычисляет дайджест SHA-256 файла потоково.
 *
 * Читает файл порциями через FileReader; потребление памяти не зависит
 * от размера файла. Файл должен быть доступен для чтения.
 *
 * @throws utils::FileError Если файл не удаётся открыть или прочитать.
 */
sha256::Digest sha256_file(utils::FileReader& in);

}

#endif // CRYPTOCORE_HASH_STREAM_H

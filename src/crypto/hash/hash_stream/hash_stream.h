#ifndef CRYPTOCORE_HASH_STREAM_H
#define CRYPTOCORE_HASH_STREAM_H

#include "file_io.h"
#include "sha256.h"

#include <cstdint>
#include <vector>

namespace cryptocore::hash {

/**
 * @brief Compute the SHA-256 digest of a file, streaming.
 *
 * Reads the file in chunks via FileReader; memory use is independent of
 * file size. The file must be readable.
 *
 * @throws utils::FileError If the file cannot be opened or read.
 */
sha256::Digest sha256_file(utils::FileReader& in);

}

#endif // CRYPTOCORE_HASH_STREAM_H

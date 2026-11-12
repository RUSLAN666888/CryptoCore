#ifndef CRYPTOCORE_CLI_ARGS_H
#define CRYPTOCORE_CLI_ARGS_H

#include "aes128.h"

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace cryptocore::cli {

class ParseError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

enum class Algorithm {
    AES,
};

enum class Mode {
    ECB,
    CBC,
    CFB,
    OFB,
    CTR,
    GCM,
    ETM,
};

enum class Operation {
    Encrypt,
    Decrypt,
};

struct Args {
    Algorithm algorithm = Algorithm::AES;
    Mode mode = Mode::ECB;
    Operation operation = Operation::Encrypt;

    std::optional<aes128::Key> key;

    // 12 байт для GCM, 16 для CBC/CFB/OFB/CTR. ETM --iv не использует.
    std::optional<std::vector<std::uint8_t>> iv;

    std::vector<std::uint8_t> aad;

    std::string input;
    std::optional<std::string> output;
};

}
#endif

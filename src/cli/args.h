// src/cli/args.h
#ifndef CRYPTOCORE_CLI_ARGS_H
#define CRYPTOCORE_CLI_ARGS_H

#include "aes128.h"

#include <optional>
#include <stdexcept>
#include <string>

namespace cryptocore::cli {

/**
 * @brief Возбрасывается, когда аргументы командной строки некорректны.
 */
class ParseError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/**
 * @brief Алгоритм шифрования, выбранный пользователем.
 */
enum class Algorithm {
    AES,
};

/**
 * @brief Режим блочного шифрования, выбранный пользователем.
 */
enum class Mode {
    ECB,
    CBC,
    CFB,
    OFB,
    CTR,
};

/**
 * @brief Выполняемая операция.
 */
enum class Operation {
    Encrypt,
    Decrypt,
};

/**
 * @brief Разобранные аргументы командной строки для шифрования/расшифрования.
 *
 * Все поля проверяются парсером. Отсутствующие необязательные поля
 * представлены значением std::nullopt.
 */
struct Args {
    Algorithm algorithm = Algorithm::AES;
    Mode mode = Mode::ECB;
    Operation operation = Operation::Encrypt;  // перезаписывается парсером
    std::optional<aes128::Key> key;
    std::optional<aes128::Block> iv;
    std::string input;
    std::optional<std::string> output;
};

}

#endif // CRYPTOCORE_CLI_ARGS_H

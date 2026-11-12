#ifndef CRYPTOCORE_CLI_PARSER_H
#define CRYPTOCORE_CLI_PARSER_H

#include "args.h"

namespace cryptocore::cli {

/**
 * @brief Разбирает аргументы командной строки для шифрования/расшифрования.
 *
 * Ожидаемая форма:
 *   cryptocore --algorithm aes --mode <mode> --encrypt|--decrypt
 *              --key <hex> --input <file> [--output <file>]
 *              [--iv <hex>] [--aad <hex>]
 *
 * --mode: ecb, cbc, cfb, ofb, ctr, gcm, etm.
 * --iv: 32 hex-символа (16 байт) для cbc/cfb/ofb/ctr,
 *       24 hex-символа (12 байт) для gcm.
 *       Разрешён только при расшифровании, кроме ECB/ETM.
 * --aad: hex-строка, только для gcm/etm. Необязателен.
 *
 * @throws ParseError Если аргумент отсутствует, неверного формата,
 *         дублируется или конфликтует.
 */
Args parse(int argc, char* argv[]);

}
#endif

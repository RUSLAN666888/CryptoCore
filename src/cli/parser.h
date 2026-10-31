// src/cli/parser.h
#ifndef CRYPTOCORE_CLI_PARSER_H
#define CRYPTOCORE_CLI_PARSER_H

#include "args.h"

namespace cryptocore::cli {

/**
 * @brief Разбирает аргументы командной строки для шифрования/расшифрования.
 *
 * Ожидаемая форма:
 *   cryptocore --algorithm aes --mode <mode> --encrypt|--decrypt
 *              --key <hex> --input <file> [--output <file>] [--iv <hex>]
 *
 * --mode принимает одно из значений: ecb, cbc, cfb, ofb, ctr.
 * --iv — это 32-символьная hex-строка; допускается только при
 * расшифровании в режиме, использующем IV (cbc, cfb, ofb, ctr).
 * Отклоняется при шифровании или в режиме ECB.
 *
 * @param argc Количество аргументов из main().
 * @param argv Вектор аргументов из main().
 * @return Проверенная структура Args.
 *
 * @throws ParseError Если какой-либо аргумент отсутствует, имеет
 *         неверный формат, дублируется или конфликтует (например,
 *         одновременно заданы --encrypt и --decrypt, либо --iv
 *         указан при шифровании).
 */
Args parse(int argc, char* argv[]);

}

#endif // CRYPTOCORE_CLI_PARSER_H

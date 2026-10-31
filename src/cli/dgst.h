// src/cli/dgst.h
#ifndef CRYPTOCORE_CLI_DGST_H
#define CRYPTOCORE_CLI_DGST_H

namespace cryptocore::cli {

/**
 * @brief Запускает подкоманду `dgst`.
 *
 * Использование:
 *   cryptocore dgst --algorithm sha256|sha3-256
 *                   --input <file>
 *                   [--output <file>]
 *                   [--hmac --key <hex> [--verify <file>]]
 *
 * Без --hmac выводит дайджест. SHA-256 обрабатывается потоково; SHA3-256
 * вычисляется через OpenSSL EVP по всему файлу.
 *
 * С --hmac (только SHA-256) вычисляет HMAC-SHA256 с использованием
 * заданного hex-ключа (любой длины). Если указан --verify, вычисленный
 * HMAC сравнивается с первым токеном файла проверки, отделённым
 * пробельным символом; при совпадении выводится [OK] и возвращается 0,
 * иначе выводится [ERROR] и возвращается 1.
 *
 * Формат вывода в остальных случаях: "<hash>  <input>\n".
 *
 * @param argc Количество аргументов из main().
 * @param argv Вектор аргументов из main().
 * @return Код завершения процесса (0 при успехе).
 */
int run_dgst(int argc, char* argv[]);

}

#endif // CRYPTOCORE_CLI_DGST_H

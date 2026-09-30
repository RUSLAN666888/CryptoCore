#ifndef CRYPTOCORE_CLI_DGST_H
#define CRYPTOCORE_CLI_DGST_H

namespace cryptocore::cli {

/**
 * @brief Run the `dgst` subcommand.
 *
 * Usage:
 *   cryptocore dgst --algorithm sha256|sha3-256
 *                   --input <file>
 *                   [--output <file>]
 *
 * Output format: "<hash>  <input>\n".
 *
 * @param argc Argument count from main().
 * @param argv Argument vector from main().
 * @return Process exit code (0 on success).
 */
int run_dgst(int argc, char* argv[]);

}

#endif // CRYPTOCORE_CLI_DGST_H

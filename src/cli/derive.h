#ifndef CRYPTOCORE_CLI_DERIVE_H
#define CRYPTOCORE_CLI_DERIVE_H

namespace cryptocore::cli {

// Runs: cryptocore derive --password ... [--salt HEX] [--iterations N]
//       [--length N] [--algorithm pbkdf2] [--output FILE]
int run_derive(int argc, char* argv[]);

} // namespace cryptocore::cli

#endif

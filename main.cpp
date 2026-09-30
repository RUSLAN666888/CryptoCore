#include "dgst.h"
#include "parser.h"
#include "run.h"

#include <exception>
#include <iostream>
#include <string>

int main(int argc, char* argv[]) {
    try {
        // Subcommand dispatch.
        if (argc > 1 && argv[1][0] != '-') {
            const std::string sub = argv[1];
            if (sub == "dgst") {
                return cryptocore::cli::run_dgst(argc, argv);
            }
            std::cerr << "cryptocore: unknown subcommand: " << sub << "\n";
            return 1;
        }

        const auto args = cryptocore::cli::parse(argc, argv);
        return cryptocore::cli::run(args);
    } catch (const std::exception& e) {
        std::cerr << "cryptocore: " << e.what() << "\n";
        return 1;
    }
}

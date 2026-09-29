#include "csprng.h"

#include <fstream>
#include <iostream>

int main() {
    constexpr std::size_t kBytes = 10 * 1024 * 1024;  // 10 MB

    std::cout << "Generating " << kBytes << " bytes...\n";
    const auto data = cryptocore::csprng::generate_random_bytes(kBytes);

    std::ofstream out("nist_test_data.bin", std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));

    std::cout << "Written to nist_test_data.bin\n";
    return 0;
}

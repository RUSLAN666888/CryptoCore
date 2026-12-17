# tests/CMakeLists.txt

include(FetchContent)

FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.zip
)

set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)

FetchContent_MakeAvailable(googletest)

add_executable(cryptocore_tests
    test_hex.cpp
    test_aes128.cpp
    test_padding.cpp
    test_ecb.cpp
    test_csprng.cpp
    test_cbc.cpp
    test_cfb.cpp
    test_ofb.cpp
    test_ctr.cpp
    test_sha256.cpp
    test_sha3_256.cpp
    test_hmac.cpp
    test_gcm.cpp
    test_kdf.cpp
    test_encrypt_then_mac.cpp
)

target_link_libraries(cryptocore_tests PRIVATE
    cryptocore_lib
    GTest::gtest_main
)


include(GoogleTest)
gtest_discover_tests(cryptocore_tests)



# ---- Python integration / acceptance tests ----

find_package(Python3 REQUIRED COMPONENTS Interpreter)

foreach(sprint RANGE 1 7)
    add_test(
        NAME acceptance_sprint${sprint}
        COMMAND
            "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/integration/test_sprint${sprint}.py"
            --binary "$<TARGET_FILE:CryptoCore>"
    )
endforeach()


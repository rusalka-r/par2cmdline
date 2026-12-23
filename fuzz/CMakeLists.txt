# libFuzzer targets. They need clang, and they run on Linux (the scan fuzzer
# works in /dev/shm). Configure with the sanitizers, for example:
#   CC=clang CXX=clang++ cmake -B build-fuzz -DPAR2_BUILD_FUZZERS=ON \
#     -DPAR2_BUILD_TOOL=OFF -DPAR2_BUILD_TESTS=OFF \
#     -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all"
# Then run: build-fuzz/scan_fuzzer -max_total_time=600 CORPUS_DIR
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "PAR2_BUILD_FUZZERS needs clang, not ${CMAKE_CXX_COMPILER_ID}")
endif()

# The library gets the coverage feedback too, else the fuzzer is blind to it
target_compile_options(libpar2 PRIVATE -fsanitize=fuzzer-no-link)

add_executable(scan_fuzzer scan_fuzzer.cpp)
par2_add_internal_options(scan_fuzzer)
target_compile_features(scan_fuzzer PRIVATE cxx_std_17)
target_compile_options(scan_fuzzer PRIVATE -fsanitize=fuzzer-no-link)
target_link_libraries(scan_fuzzer PRIVATE libpar2)
target_link_options(scan_fuzzer PRIVATE -fsanitize=fuzzer)

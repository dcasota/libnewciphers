# libnewciphers - nc_hash: SHA-2 (FIPS 180-4), SHA-3 and SHAKE (FIPS 202)

# Hardware SHA-224 / SHA-256 compression: SHA-NI (with SSSE3 and SSE4.1) on x86-64, the ARMv8
# SHA-256 instructions on AArch64, GCC / clang only.  Chosen at RUN time, only on a processor
# that reports the instructions (shared detection module src/common/nc_cpu.h; the environment
# variable NC_CPU_DISABLE=sha_ni,sha2 forces the portable code at run time); the functions carry
# target attributes, so no global -msha flag is used and the binary still runs on processors
# without them.  OFF: portable code only.
option(NC_HASH_HWACCEL "nc_hash: SHA-NI / ARMv8 SHA-256 compression with run-time CPU detection" ON)

add_library(nc_hash STATIC nc_hash.c)
target_link_libraries(nc_hash PUBLIC nc_common)
target_include_directories(nc_hash PUBLIC ${NC_ROOT_DIR}/include)
target_include_directories(nc_hash PRIVATE ${NC_ROOT_DIR}/src/common)   # nc_cpu.h
if(NC_HASH_HWACCEL)
  target_compile_definitions(nc_hash PRIVATE NC_HASH_HWACCEL)
endif()

if(NC_BUILD_TESTS)
  enable_testing()
  # The test program uses the private headers nc_hash_internal.h (which compression is selected)
  # and nc_cpu.h (the test mask), and runs every vector on both SHA-256 compressions.
  add_executable(test_hash ${NC_ROOT_DIR}/tests/test_hash.c)
  target_link_libraries(test_hash PRIVATE nc_hash)
  target_include_directories(test_hash PRIVATE ${NC_ROOT_DIR}/src/hash ${NC_ROOT_DIR}/src/common)
  # the vector files are opened by relative name from this working directory
  # (avoids non-ASCII absolute paths inside the binary)
  add_test(NAME hash COMMAND test_hash
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/hash)
  # The same program and vectors with NC_CPU_DISABLE=sha_ni,sha2 in the environment of the
  # process (the program sets it itself before its first call into the library): the portable
  # compression must then be selected, and every vector must still pass.
  add_test(NAME hash_cpu_env COMMAND test_hash cpu-env
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/hash)
  # Running times of SHA-256 on both compressions, for the record (prints a table; it fails only
  # if a result is wrong, never because of a time).
  add_test(NAME hash_bench COMMAND test_hash bench
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/hash)
endif()

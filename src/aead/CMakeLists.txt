# libnewciphers - nc_aead: AES-GCM (SP 800-38D), ChaCha20-Poly1305 (RFC 8439),
# AES Key Wrap KW / KWP (SP 800-38F, RFC 3394, RFC 5649), nonce helper

# Hardware backends for AES-GCM and AES key wrap: AES-NI + PCLMULQDQ (x86-64) and ARMv8
# Cryptography Extensions (AArch64), GCC / clang only.  They are chosen at RUN time, only on a
# CPU that reports the instructions (shared detection module src/common/nc_cpu.h; the
# environment variable NC_CPU_DISABLE=aes forces the portable code at run time); the functions
# carry target attributes, so no global -maes flag is used and the binary still runs on CPUs
# without them.  OFF: portable code only.
option(NC_AEAD_HWACCEL "nc_aead: AES-NI/PCLMULQDQ and ARMv8 CE backends with run-time CPU detection" ON)
# Portable GHASH without any multiplication instruction (for CPUs whose multiplier is not
# constant-time).  Slower.  The hardware backends, where enabled and present, are not affected.
option(NC_AEAD_GHASH_BITWISE "nc_aead: bit-by-bit portable GHASH instead of integer multiplications" OFF)

add_library(nc_aead STATIC nc_aead.c)
target_link_libraries(nc_aead PUBLIC nc_common)
target_include_directories(nc_aead PUBLIC ${NC_ROOT_DIR}/include)
target_include_directories(nc_aead PRIVATE ${NC_ROOT_DIR}/src/common)   # nc_cpu.h
if(NC_AEAD_HWACCEL)
  target_compile_definitions(nc_aead PRIVATE NC_AEAD_HWACCEL)
endif()
if(NC_AEAD_GHASH_BITWISE)
  target_compile_definitions(nc_aead PRIVATE NC_AEAD_GHASH_BITWISE)
endif()

if(NC_BUILD_TESTS)
  enable_testing()
  # The test program uses the private header nc_aead_internal.h (backend selector, raw AES and
  # GHASH) and cross-checks AES against the independent Rijndael core of src/rijndael256.
  add_executable(test_aead ${NC_ROOT_DIR}/tests/test_aead.c)
  target_link_libraries(test_aead PRIVATE nc_aead)
  target_include_directories(test_aead PRIVATE ${NC_ROOT_DIR}/src/aead ${NC_ROOT_DIR}/src/rijndael256
                                                ${NC_ROOT_DIR}/src/common)
  add_test(NAME aead COMMAND test_aead
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/aead)
  # The same program and vectors with NC_CPU_DISABLE=aes in the environment of the process (the
  # program sets it itself before its first call into the library): the automatic selection
  # must then be the portable code, the hardware backend must be refused, and every vector
  # must still give the same result.
  add_test(NAME aead_cpu_env COMMAND test_aead cpu-env
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/aead)
  # A measurement, not a test (it always passes): the hardware AES-GCM against the hardware code
  # before the eight-block GCTR and the aggregated GHASH, on the machine that runs the suite,
  # about 4 s.  The numbers are in the test log (release runs: artifact test-logs-<platform>).
  add_test(NAME aead_speed COMMAND test_aead speed
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/aead)

  # The other compile-time variant: no hardware backend, bit-by-bit GHASH.  Same test program,
  # same vectors, so both GHASH multiplications and a build without NC_AEAD_HWACCEL stay tested.
  add_library(nc_aead_bitwise STATIC EXCLUDE_FROM_ALL nc_aead.c)
  target_link_libraries(nc_aead_bitwise PUBLIC nc_common)
  target_include_directories(nc_aead_bitwise PUBLIC ${NC_ROOT_DIR}/include)
  target_include_directories(nc_aead_bitwise PRIVATE ${NC_ROOT_DIR}/src/common)
  target_compile_definitions(nc_aead_bitwise PRIVATE NC_AEAD_GHASH_BITWISE)
  add_executable(test_aead_bitwise ${NC_ROOT_DIR}/tests/test_aead.c)
  target_link_libraries(test_aead_bitwise PRIVATE nc_aead_bitwise)
  target_include_directories(test_aead_bitwise PRIVATE ${NC_ROOT_DIR}/src/aead ${NC_ROOT_DIR}/src/rijndael256
                                                        ${NC_ROOT_DIR}/src/common)
  add_test(NAME aead_bitwise COMMAND test_aead_bitwise
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/aead)
endif()

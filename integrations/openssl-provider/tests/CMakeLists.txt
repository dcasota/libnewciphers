# ncprovider tests. They load the module from the build directory into library contexts of
# their own (or through a configuration file written into the build directory); nothing is
# installed and the system configuration is not touched. Parts that need OpenSSL >= 3.5 (the
# other side of an interoperability test) or >= 3.2 (provider signature algorithms in TLS)
# are skipped with a "SKIP:" line when the OpenSSL in use is older.
find_package(Threads REQUIRED)
get_filename_component(NCPROV_OPENSSL_LIBDIR "${OPENSSL_CRYPTO_LIBRARY}" DIRECTORY)

# evp: provider, key management, KEM, signatures, encodings, EVP-level interoperability
add_executable(test_evp test_evp.c)
target_link_libraries(test_evp PRIVATE OpenSSL::Crypto Threads::Threads)
add_dependencies(test_evp ncprovider)
add_test(NAME evp COMMAND test_evp $<TARGET_FILE_DIR:ncprovider>)
set_tests_properties(evp PROPERTIES TIMEOUT 1800)

# tls: TLS 1.3 handshakes in one process (hybrid groups, ML-DSA certificates, tampering)
add_executable(test_tls test_tls.c)
target_link_libraries(test_tls PRIVATE OpenSSL::SSL OpenSSL::Crypto)
add_dependencies(test_tls ncprovider)
add_test(NAME tls COMMAND test_tls $<TARGET_FILE_DIR:ncprovider>)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(test_evp PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
  target_compile_options(test_tls PRIVATE -Wall -Wextra -Wpedantic -Wshadow)
endif()

# cli: the openssl command of the same OpenSSL (s_server / s_client, genpkey, req -x509)
find_program(NCPROV_OPENSSL_BIN openssl
  HINTS "${OPENSSL_ROOT_DIR}/bin" "${OPENSSL_INCLUDE_DIR}/../bin" "${NCPROV_OPENSSL_LIBDIR}/../bin")
find_program(NCPROV_BASH bash)
if(NCPROV_OPENSSL_BIN AND NCPROV_BASH AND NOT WIN32)
  add_test(NAME cli COMMAND ${NCPROV_BASH} ${CMAKE_CURRENT_SOURCE_DIR}/test_cli.sh
           $<TARGET_FILE_DIR:ncprovider> ${NCPROV_OPENSSL_BIN} ${CMAKE_CURRENT_BINARY_DIR}/cli-work)
  set_tests_properties(cli PROPERTIES TIMEOUT 600
    ENVIRONMENT "LD_LIBRARY_PATH=${NCPROV_OPENSSL_LIBDIR}:$ENV{LD_LIBRARY_PATH}")
else()
  message(STATUS "ncprovider: test 'cli' not registered (needs bash and the openssl command; not on Windows)")
endif()

# python: Python's ssl module. The module can only be loaded by the libcrypto it was built
# for; the script skips the provider part when Python's OpenSSL is another version.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND AND NCPROV_OPENSSL_BIN)
  add_test(NAME python COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_python_tls.py
           --module $<TARGET_FILE:ncprovider> --openssl ${NCPROV_OPENSSL_BIN}
           --built-for ${OPENSSL_VERSION} --openssl-libdir ${NCPROV_OPENSSL_LIBDIR})
  set_tests_properties(python PROPERTIES TIMEOUT 300)
else()
  message(STATUS "ncprovider: test 'python' not registered (needs python3 and the openssl command)")
endif()

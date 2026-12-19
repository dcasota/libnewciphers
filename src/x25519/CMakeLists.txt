# libnewciphers - X25519 (RFC 7748): the classical half of the hybrid key exchanges
# nc_x25519.c includes the fiat-crypto field arithmetic (fiat/curve25519_64.c or _32.c,
# all functions static) - those files are not compiled on their own.
add_library(nc_x25519 STATIC nc_x25519.c)
target_link_libraries(nc_x25519 PUBLIC nc_common)
target_include_directories(nc_x25519 PUBLIC ${NC_ROOT_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_x25519 ${NC_ROOT_DIR}/tests/test_x25519.c)
  target_link_libraries(test_x25519 PRIVATE nc_x25519)
  # vector files are opened by relative name from this working directory
  add_test(NAME x25519 COMMAND test_x25519
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/x25519)

  # The same tests on the 32-bit field code (fiat/curve25519_32.c), which a 64-bit compiler
  # with unsigned __int128 would otherwise never build. The source is compiled into the test
  # program itself, so no second library with the same symbols exists.
  add_executable(test_x25519_fe32 ${NC_ROOT_DIR}/tests/test_x25519.c
                 ${CMAKE_CURRENT_SOURCE_DIR}/nc_x25519.c)
  target_compile_definitions(test_x25519_fe32 PRIVATE NC_X25519_FORCE_32)
  target_include_directories(test_x25519_fe32 PRIVATE ${NC_ROOT_DIR}/include)
  target_link_libraries(test_x25519_fe32 PRIVATE nc_common)
  add_test(NAME x25519_fe32 COMMAND test_x25519_fe32
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/x25519)
endif()

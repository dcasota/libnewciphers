# libnewciphers - ECDH on NIST P-256, P-384, P-521: the classical half of the hybrid key
# exchanges SecP256r1MLKEM768 / SecP384r1MLKEM1024.
# Each nc_ecdh_<curve>.c includes its fiat-crypto field arithmetic (fiat/<curve>_64.c or _32.c,
# all functions static) and the curve template ecdh_curve.inc - those files are not compiled
# on their own.
set(NC_ECDH_SOURCES
  ${CMAKE_CURRENT_SOURCE_DIR}/nc_ecdh_p256.c
  ${CMAKE_CURRENT_SOURCE_DIR}/nc_ecdh_p384.c
  ${CMAKE_CURRENT_SOURCE_DIR}/nc_ecdh_p521.c)
add_library(nc_ecdh STATIC ${NC_ECDH_SOURCES})
target_link_libraries(nc_ecdh PUBLIC nc_common)
target_include_directories(nc_ecdh PUBLIC ${NC_ROOT_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_ecdh ${NC_ROOT_DIR}/tests/test_ecdh.c)
  target_link_libraries(test_ecdh PRIVATE nc_ecdh)
  # vector files are opened by relative name from this working directory
  add_test(NAME ecdh COMMAND test_ecdh
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/ecdh)

  # The same tests on the 32-bit field code (fiat/*_32.c), which a 64-bit compiler with
  # unsigned __int128 would otherwise never build. The sources are compiled into the test
  # program itself, so no second library with the same symbols exists.
  add_executable(test_ecdh_fe32 ${NC_ROOT_DIR}/tests/test_ecdh.c ${NC_ECDH_SOURCES})
  target_compile_definitions(test_ecdh_fe32 PRIVATE NC_ECDH_FORCE_32)
  target_include_directories(test_ecdh_fe32 PRIVATE ${NC_ROOT_DIR}/include)
  target_link_libraries(test_ecdh_fe32 PRIVATE nc_common)
  add_test(NAME ecdh_fe32 COMMAND test_ecdh_fe32
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/ecdh)
endif()

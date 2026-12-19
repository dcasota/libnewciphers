# libnewciphers - Ed25519 (RFC 8032): classical signatures on edwards25519
# nc_ed25519.c includes the fiat-crypto field arithmetic that nc_x25519 vendors
# (../x25519/fiat/curve25519_64.c or _32.c, all functions static) - one copy of those files
# serves both libraries; they are not compiled on their own. The licence files of that code
# are repeated in fiat/ here, because libnc_ed25519 contains it too.
foreach(_nc_f curve25519_64.c curve25519_32.c)
  if(NOT EXISTS ${NC_ROOT_DIR}/src/x25519/fiat/${_nc_f})
    message(FATAL_ERROR "nc_ed25519 needs ${NC_ROOT_DIR}/src/x25519/fiat/${_nc_f} (the field arithmetic shared with nc_x25519)")
  endif()
endforeach()
add_library(nc_ed25519 STATIC nc_ed25519.c)
target_link_libraries(nc_ed25519 PUBLIC nc_common)
# SHA-512 comes from nc_hash; with -DNC_ONLY=ed25519 pull it in here
if(NOT TARGET nc_hash)
  add_subdirectory(${NC_ROOT_DIR}/src/hash ${CMAKE_BINARY_DIR}/ed25519-hash)
endif()
target_link_libraries(nc_ed25519 PUBLIC nc_hash)
target_include_directories(nc_ed25519 PUBLIC ${NC_ROOT_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_ed25519 ${NC_ROOT_DIR}/tests/test_ed25519.c)
  target_link_libraries(test_ed25519 PRIVATE nc_ed25519)
  # vector files are opened by relative name from this working directory
  add_test(NAME ed25519 COMMAND test_ed25519
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/ed25519)

  # The same tests on the 32-bit field code (curve25519_32.c), which a 64-bit compiler with
  # unsigned __int128 would otherwise never build. The source is compiled into the test
  # program itself, so no second library with the same symbols exists.
  add_executable(test_ed25519_fe32 ${NC_ROOT_DIR}/tests/test_ed25519.c
                 ${CMAKE_CURRENT_SOURCE_DIR}/nc_ed25519.c)
  target_compile_definitions(test_ed25519_fe32 PRIVATE NC_ED25519_FORCE_32)
  target_include_directories(test_ed25519_fe32 PRIVATE ${NC_ROOT_DIR}/include)
  target_link_libraries(test_ed25519_fe32 PRIVATE nc_hash nc_common)
  add_test(NAME ed25519_fe32 COMMAND test_ed25519_fe32
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/ed25519)
endif()

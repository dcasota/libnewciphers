# libnewciphers - nc_kdf: HMAC (FIPS 198-1 / RFC 2104) and HKDF (RFC 5869) over nc_hash
add_library(nc_kdf STATIC nc_kdf.c)
target_link_libraries(nc_kdf PUBLIC nc_common)
# nc_hash is normally provided by src/hash; with -DNC_ONLY=kdf pull it in here
if(NOT TARGET nc_hash)
  add_subdirectory(${NC_ROOT_DIR}/src/hash ${CMAKE_BINARY_DIR}/kdf-hash)
endif()
target_link_libraries(nc_kdf PUBLIC nc_hash)
target_include_directories(nc_kdf PUBLIC ${NC_ROOT_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_kdf ${NC_ROOT_DIR}/tests/test_kdf.c)
  target_link_libraries(test_kdf PRIVATE nc_kdf)
  # the vector files are opened by relative name from this working directory
  # (avoids non-ASCII absolute paths inside the binary)
  add_test(NAME kdf COMMAND test_kdf
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/kdf)
endif()

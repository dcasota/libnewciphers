# libnewciphers - nc_hash: SHA-2 (FIPS 180-4), SHA-3 and SHAKE (FIPS 202)
add_library(nc_hash STATIC nc_hash.c)
target_link_libraries(nc_hash PUBLIC nc_common)
target_include_directories(nc_hash PUBLIC ${NC_ROOT_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_hash ${NC_ROOT_DIR}/tests/test_hash.c)
  target_link_libraries(test_hash PRIVATE nc_hash)
  # the vector files are opened by relative name from this working directory
  # (avoids non-ASCII absolute paths inside the binary)
  add_test(NAME hash COMMAND test_hash
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/hash)
endif()

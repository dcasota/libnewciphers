# libnewciphers - Rijndael-256 (NIST SP 800-197 proposal: 256-bit block, 256-bit key)
add_library(nc_rijndael256 STATIC nc_rijndael256.c)
target_link_libraries(nc_rijndael256 PUBLIC nc_common)
target_include_directories(nc_rijndael256 PUBLIC ${CMAKE_SOURCE_DIR}/include)
# rijndael_ct_impl.h (header-only, all-static core) is also used by nc_accordion / nc_wgcm
target_include_directories(nc_rijndael256 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_rijndael256 ${CMAKE_SOURCE_DIR}/tests/test_rijndael256.c)
  target_link_libraries(test_rijndael256 PRIVATE nc_rijndael256)
  add_test(NAME rijndael256 COMMAND test_rijndael256
           WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tests/kat/rijndael256)
endif()

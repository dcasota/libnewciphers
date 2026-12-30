# libnewciphers - nc_lms: LMS / HSS signature VERIFICATION only (RFC 8554, NIST SP 800-208),
# over the SHA-256 and SHAKE256 of nc_hash. No key generation, no signing (include/nc_lms.h).
add_library(nc_lms STATIC nc_lms.c)
target_link_libraries(nc_lms PUBLIC nc_common)
# nc_hash is normally provided by its own directory; with -DNC_ONLY=lms pull it in here.
if(NOT TARGET nc_hash)
  add_subdirectory(${NC_ROOT_DIR}/src/hash ${CMAKE_BINARY_DIR}/lms-hash)
endif()
target_link_libraries(nc_lms PUBLIC nc_hash)
target_include_directories(nc_lms PUBLIC ${NC_ROOT_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_lms ${NC_ROOT_DIR}/tests/test_lms.c)
  target_link_libraries(test_lms PRIVATE nc_lms)
  # the vector files are opened by relative name from this working directory
  add_test(NAME lms COMMAND test_lms
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/lms)
endif()

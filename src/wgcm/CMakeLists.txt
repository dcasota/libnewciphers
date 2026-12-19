# libnewciphers - wGCM (PROVISIONAL, not NIST-specified): GCM generalised to Rijndael-256
add_library(nc_wgcm STATIC nc_wgcm.c)
target_link_libraries(nc_wgcm PUBLIC nc_common)
# nc_rijndael256 is normally provided by src/rijndael256; with -DNC_ONLY=wgcm pull it in here
if(NOT TARGET nc_rijndael256)
  add_subdirectory(${NC_ROOT_DIR}/src/rijndael256 ${CMAKE_BINARY_DIR}/wgcm-rijndael256)
endif()
target_link_libraries(nc_wgcm PUBLIC nc_rijndael256)
target_include_directories(nc_wgcm PUBLIC ${NC_ROOT_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_wgcm ${NC_ROOT_DIR}/tests/test_wgcm.c)
  target_link_libraries(test_wgcm PRIVATE nc_wgcm)
  add_test(NAME wgcm COMMAND test_wgcm
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/wgcm)
endif()

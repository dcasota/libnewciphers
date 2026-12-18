# libnewciphers - accordion (NIST SP 800-197A pre-draft): HCTR2 over AES-128/192/256
add_library(nc_accordion STATIC nc_accordion.c)
target_link_libraries(nc_accordion PUBLIC nc_common)
target_include_directories(nc_accordion PUBLIC ${CMAKE_SOURCE_DIR}/include)
# shared header-only constant-time Rijndael core (all functions static, no symbols)
target_include_directories(nc_accordion PRIVATE ${CMAKE_SOURCE_DIR}/src/rijndael256)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_accordion ${CMAKE_SOURCE_DIR}/tests/test_accordion.c)
  target_link_libraries(test_accordion PRIVATE nc_accordion)
  add_test(NAME accordion COMMAND test_accordion
           WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tests/kat/accordion)
endif()

# Boundary test of the per-mode caps: a second copy of the library compiled with lowered caps
# (HCTR2 2^12 bits, CHCTR2 / HCTR2-R256 2^13 bits) so exact limits can be tested with real buffers.
if(NC_BUILD_TESTS)
  set(NC_ACC_LOWCAPS NC_ACCORDION_HCTR2_MAX_BITS_LOG2=12 NC_ACCORDION_CHCTR2_MAX_BITS_LOG2=13
                     NC_ACCORDION_HCTR2_R256_MAX_BITS_LOG2=13)
  add_library(nc_accordion_lowcaps STATIC EXCLUDE_FROM_ALL nc_accordion.c)
  target_link_libraries(nc_accordion_lowcaps PUBLIC nc_common)
  target_include_directories(nc_accordion_lowcaps PRIVATE ${CMAKE_SOURCE_DIR}/src/rijndael256)
  target_compile_definitions(nc_accordion_lowcaps PRIVATE ${NC_ACC_LOWCAPS})
  add_executable(test_accordion_caps ${CMAKE_SOURCE_DIR}/tests/test_accordion.c)
  target_compile_definitions(test_accordion_caps PRIVATE ${NC_ACC_LOWCAPS} NC_ACC_TEST_LOWCAPS)
  target_link_libraries(test_accordion_caps PRIVATE nc_accordion_lowcaps)
  add_test(NAME accordion_caps COMMAND test_accordion_caps)
endif()

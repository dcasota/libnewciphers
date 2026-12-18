# libnewciphers - Ascon (SP 800-232): AEAD128, Hash256, XOF128, CXOF128
set(NC_ASCON_UP ${CMAKE_CURRENT_SOURCE_DIR}/upstream)

add_library(nc_ascon STATIC
  nc_ascon.c
  ${NC_ASCON_UP}/aead128/aead.c
  ${NC_ASCON_UP}/hash256/hash.c
  ${NC_ASCON_UP}/xof128/hash.c
  ${NC_ASCON_UP}/cxof128/hash.c
)
target_link_libraries(nc_ascon PUBLIC nc_common)
target_include_directories(nc_ascon PUBLIC ${CMAKE_SOURCE_DIR}/include)
# upstream headers: shared headers in common/, per-variant api.h is picked up
# from each .c file's own directory (quoted #include "api.h")
target_include_directories(nc_ascon PRIVATE ${NC_ASCON_UP}/common)

set_source_files_properties(${NC_ASCON_UP}/hash256/hash.c PROPERTIES COMPILE_DEFINITIONS NC_ASCON_VARIANT_HASH256)
set_source_files_properties(${NC_ASCON_UP}/xof128/hash.c  PROPERTIES COMPILE_DEFINITIONS NC_ASCON_VARIANT_XOF128)
set_source_files_properties(${NC_ASCON_UP}/cxof128/hash.c PROPERTIES COMPILE_DEFINITIONS NC_ASCON_VARIANT_CXOF128)
target_compile_options(nc_ascon PRIVATE
  -include ${CMAKE_CURRENT_SOURCE_DIR}/nc_ascon_namespace.h)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_ascon ${CMAKE_SOURCE_DIR}/tests/test_ascon.c)
  target_link_libraries(test_ascon PRIVATE nc_ascon)
  # KAT files are opened by relative name from this working directory
  # (avoids non-ASCII absolute paths inside the binary)
  add_test(NAME ascon COMMAND test_ascon
           WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}/tests/kat/ascon)
endif()

# libnewciphers - nc_hybrid: hybrid (post-quantum / traditional) key establishment
#   X-Wing (draft-connolly-cfrg-xwing-kem-11, PROVISIONAL) and the TLS 1.3 groups of RFC 10024
#   (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), over nc_mlkem, nc_x25519, nc_ecdh, nc_hash
add_library(nc_hybrid STATIC nc_hybrid.c)
target_link_libraries(nc_hybrid PUBLIC nc_common)
# The component libraries are normally provided by their own directories; with -DNC_ONLY=hybrid
# pull them in here.
foreach(dep mlkem x25519 ecdh hash)
  if(NOT TARGET nc_${dep})
    add_subdirectory(${NC_ROOT_DIR}/src/${dep} ${CMAKE_BINARY_DIR}/hybrid-${dep})
  endif()
  target_link_libraries(nc_hybrid PUBLIC nc_${dep})
endforeach()
target_include_directories(nc_hybrid PUBLIC ${NC_ROOT_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_hybrid ${NC_ROOT_DIR}/tests/test_hybrid.c)
  target_link_libraries(test_hybrid PRIVATE nc_hybrid)
  if(NOT WIN32)
    find_package(Threads REQUIRED)
    target_link_libraries(test_hybrid PRIVATE Threads::Threads)   # small-stack test
  endif()
  # the vector files are opened by relative name from this working directory
  add_test(NAME hybrid COMMAND test_hybrid
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/hybrid)
endif()

# libnewciphers - nc_hpke: Hybrid Public Key Encryption
#   RFC 9180 (Base, PSK, Auth, AuthPSK; DHKEM over P-256/P-384/P-521/X25519; HKDF-SHA2; AES-GCM,
#   ChaCha20Poly1305, export-only) and, PROVISIONAL, draft-ietf-hpke-pq-05 (ML-KEM and
#   ML-KEM + ECDH hybrid KEMs, SHAKE / TurboSHAKE one-stage KDFs),
#   over nc_hash, nc_kdf, nc_aead, nc_x25519, nc_ecdh, nc_mlkem
add_library(nc_hpke STATIC nc_hpke.c)
target_link_libraries(nc_hpke PUBLIC nc_common)
# The component libraries are normally provided by their own directories; with -DNC_ONLY=hpke
# pull them in here.
foreach(dep hash kdf aead x25519 ecdh mlkem)
  if(NOT TARGET nc_${dep})
    add_subdirectory(${NC_ROOT_DIR}/src/${dep} ${CMAKE_BINARY_DIR}/hpke-${dep})
  endif()
  target_link_libraries(nc_hpke PUBLIC nc_${dep})
endforeach()
target_include_directories(nc_hpke PUBLIC ${NC_ROOT_DIR}/include)

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_hpke ${NC_ROOT_DIR}/tests/test_hpke.c)
  target_link_libraries(test_hpke PRIVATE nc_hpke)
  # test only: the KEM 0x647a (MLKEM768-X25519) is cross-checked against the X-Wing of nc_hybrid
  if(NOT TARGET nc_hybrid)
    add_subdirectory(${NC_ROOT_DIR}/src/hybrid ${CMAKE_BINARY_DIR}/hpke-hybrid)
  endif()
  target_link_libraries(test_hpke PRIVATE nc_hybrid)
  if(NOT WIN32)
    find_package(Threads REQUIRED)
    target_link_libraries(test_hpke PRIVATE Threads::Threads)   # small-stack test
  endif()
  # the vector files are opened by relative name from this working directory
  add_test(NAME hpke COMMAND test_hpke
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/hpke)
endif()

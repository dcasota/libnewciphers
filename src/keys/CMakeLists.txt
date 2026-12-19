# libnewciphers - nc_keys: key encodings (DER, SubjectPublicKeyInfo, PKCS#8, PEM)
#
# nc_keys is the core: keys are byte strings plus an algorithm identifier. It links nc_common
# only (the scheme HEADERS are read for compile-time size checks; no scheme is linked).
add_library(nc_keys STATIC
  nc_keys_alg.c
  nc_keys_der.c
  nc_keys_pem.c
  nc_keys_pkix.c
)
target_link_libraries(nc_keys PUBLIC nc_common)
target_include_directories(nc_keys PUBLIC ${NC_ROOT_DIR}/include)

# Optional import checks that need the scheme itself (seed -> expanded key, public <-> private):
# one small library per scheme, built only when that scheme is part of the build, so that an
# application that links nc_keys does not pull in every scheme.
#   nc_keys_mlkem  -> nc_keys + nc_mlkem     nc_keys_mlkem_import()
#   nc_keys_mldsa  -> nc_keys + nc_mldsa     nc_keys_mldsa_import()
#   nc_keys_slhdsa -> nc_keys + nc_slhdsa    nc_keys_slhdsa_import()
# "keys" is the last entry of NC_SCHEMES, so the scheme targets exist here whenever they are
# built at all (full build, or e.g. -DNC_ONLY="mlkem;mldsa;keys").
set(NC_KEYS_CHECK_LIBS "")
set(NC_KEYS_CHECK_DEFS "")
foreach(s mlkem mldsa slhdsa)
  if(TARGET nc_${s})
    add_library(nc_keys_${s} STATIC nc_keys_check_${s}.c)
    target_link_libraries(nc_keys_${s} PUBLIC nc_keys nc_${s})
    list(APPEND NC_KEYS_CHECK_LIBS nc_keys_${s})
    string(TOUPPER ${s} S_UP)
    list(APPEND NC_KEYS_CHECK_DEFS NC_KEYS_TEST_${S_UP})
  endif()
endforeach()

if(NC_BUILD_TESTS)
  enable_testing()
  add_executable(test_keys ${NC_ROOT_DIR}/tests/test_keys.c)
  target_link_libraries(test_keys PRIVATE nc_keys ${NC_KEYS_CHECK_LIBS})
  target_compile_definitions(test_keys PRIVATE ${NC_KEYS_CHECK_DEFS})
  # vector files are opened by relative name from this working directory
  # (avoids non-ASCII absolute paths inside the binary)
  add_test(NAME keys COMMAND test_keys
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/keys)
endif()

# Key management layer (envelope encryption, wrapped-key container, re-wrap, key hierarchy):
# a separate library, so that the encoding core nc_keys keeps depending on nc_common alone.
#   nc_keys_envelope -> nc_keys + nc_hpke + nc_aead + nc_kdf + nc_hash
# The dependencies are normally provided by their own directories; with -DNC_ONLY=keys they
# are pulled in here (nc_hpke brings nc_x25519, nc_ecdh and nc_mlkem with it).
add_library(nc_keys_envelope STATIC nc_keys_envelope.c nc_keys_hierarchy.c)
target_link_libraries(nc_keys_envelope PUBLIC nc_keys)
foreach(dep hash kdf aead hpke)
  if(NOT TARGET nc_${dep})
    add_subdirectory(${NC_ROOT_DIR}/src/${dep} ${CMAKE_BINARY_DIR}/keys-${dep})
  endif()
  target_link_libraries(nc_keys_envelope PUBLIC nc_${dep})
endforeach()

if(NC_BUILD_TESTS)
  add_executable(test_keys_env ${NC_ROOT_DIR}/tests/test_keys_env.c)
  target_link_libraries(test_keys_env PRIVATE nc_keys_envelope)
  add_test(NAME keys_env COMMAND test_keys_env
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/keys)
endif()

# libnewciphers - nc_hash: SHA-2 (FIPS 180-4), SHA-3 and SHAKE (FIPS 202)

# Hardware SHA-224 / SHA-256 compression: SHA-NI (with SSSE3 and SSE4.1) on x86-64, the ARMv8
# SHA-256 instructions on AArch64, GCC / clang only.  Chosen at RUN time, only on a processor
# that reports the instructions (shared detection module src/common/nc_cpu.h; the environment
# variable NC_CPU_DISABLE=sha_ni,sha2 forces the portable code at run time); the functions carry
# target attributes, so no global -msha flag is used and the binary still runs on processors
# without them.  OFF: portable code only.
option(NC_HASH_HWACCEL "nc_hash: SHA-NI / ARMv8 SHA-256 compression with run-time CPU detection" ON)

add_library(nc_hash STATIC nc_hash.c)
target_link_libraries(nc_hash PUBLIC nc_common)
target_include_directories(nc_hash PUBLIC ${NC_ROOT_DIR}/include)
target_include_directories(nc_hash PRIVATE ${NC_ROOT_DIR}/src/common)   # nc_cpu.h
if(NC_HASH_HWACCEL)
  target_compile_definitions(nc_hash PRIVATE NC_HASH_HWACCEL)
endif()

if(NC_BUILD_TESTS)
  enable_testing()
  # The test program uses the private headers nc_hash_internal.h (which compression is selected)
  # and nc_cpu.h (the test mask), and runs every vector on both SHA-256 compressions.
  add_executable(test_hash ${NC_ROOT_DIR}/tests/test_hash.c)
  target_link_libraries(test_hash PRIVATE nc_hash)
  target_include_directories(test_hash PRIVATE ${NC_ROOT_DIR}/src/hash ${NC_ROOT_DIR}/src/common)
  # the vector files are opened by relative name from this working directory
  # (avoids non-ASCII absolute paths inside the binary)
  add_test(NAME hash COMMAND test_hash
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/hash)
  # The same program and vectors with NC_CPU_DISABLE=sha_ni,sha2 in the environment of the
  # process (the program sets it itself before its first call into the library): the portable
  # compression must then be selected, and every vector must still pass.
  add_test(NAME hash_cpu_env COMMAND test_hash cpu-env
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/hash)
  # Running times of SHA-256 on both compressions, for the record (prints a table; it fails only
  # if a result is wrong, never because of a time).
  add_test(NAME hash_bench COMMAND test_hash bench
           WORKING_DIRECTORY ${NC_ROOT_DIR}/tests/kat/hash)
  # Machine-code audit of the hardware compression in the built library: no conditional branch
  # and no memory address may depend on loaded data (tools/ct/disasm_audit.py; it runs its own
  # negative controls first). Registered wherever the hardware compression is compiled (GCC or
  # clang on x86-64 / AArch64) and a disassembler exists; NC_HASH_REQUIRE_DISASM_AUDIT=ON makes a
  # missing disassembler or Python a configuration error instead (CI and release builds).
  option(NC_HASH_REQUIRE_DISASM_AUDIT "nc_hash: fail the configuration if hash_hw_disasm cannot be registered" OFF)
  if(NC_HASH_HWACCEL AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang"
     AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64|aarch64|arm64|ARM64)$")
    find_package(Python3 COMPONENTS Interpreter)
    # llvm-objdump first: it reads every object format and architecture, while a GNU objdump on
    # PATH may be one for another target (the MinGW x86-64 binutils on a Windows arm64 machine).
    # The plain "objdump" of macOS is llvm-objdump. The script fails if the tool cannot decode
    # the function, so a wrong choice cannot pass unnoticed.
    set(_nc_objdump_names llvm-objdump)
    foreach(_v RANGE 30 14 -1)
      list(APPEND _nc_objdump_names llvm-objdump-${_v})
    endforeach()
    find_program(NC_HASH_OBJDUMP NAMES ${_nc_objdump_names} objdump)
    # A sanitizer adds its own checks to the function (AddressSanitizer: a shadow-memory load
    # and a branch for every access, both depending on the pointer), so the audited code would
    # not be the code of a normal build. Such builds leave the test out.
    if(CMAKE_C_FLAGS MATCHES "-fsanitize=")
      if(NC_HASH_REQUIRE_DISASM_AUDIT)
        message(FATAL_ERROR "nc_hash: NC_HASH_REQUIRE_DISASM_AUDIT=ON cannot be met with -fsanitize= in CMAKE_C_FLAGS")
      endif()
      message(STATUS "nc_hash: test hash_hw_disasm not registered (sanitizer instrumentation in CMAKE_C_FLAGS)")
    elseif(Python3_Interpreter_FOUND AND NC_HASH_OBJDUMP)
      add_test(NAME hash_hw_disasm
               COMMAND ${Python3_EXECUTABLE} -I ${NC_ROOT_DIR}/tools/ct/disasm_audit.py
                       ${NC_HASH_OBJDUMP} $<TARGET_FILE:nc_hash>)
      # for src/slhdsa (ctest slhdsa_hw_disasm): registered exactly where this test is
      set_property(GLOBAL PROPERTY NC_HASH_DISASM_AUDIT_CMD
                   ${Python3_EXECUTABLE} -I ${NC_ROOT_DIR}/tools/ct/disasm_audit.py)
      message(STATUS "nc_hash: test hash_hw_disasm uses ${NC_HASH_OBJDUMP}")
    elseif(NC_HASH_REQUIRE_DISASM_AUDIT)
      message(FATAL_ERROR "nc_hash: hash_hw_disasm needs Python 3 and objdump or llvm-objdump")
    else()
      message(STATUS "nc_hash: test hash_hw_disasm not registered (needs Python 3 and objdump or llvm-objdump)")
    endif()
  endif()
endif()

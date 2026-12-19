# Included by CMake after its own platform files (CMAKE_USER_MAKE_RULES_OVERRIDE, set in
# zig-toolchain.cmake): corrections of CMake's built-in rules for zig as the linker driver.
if(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  # CMake passes the dylib versions as driver options ("-current_version 0.1.0"). zig accepts
  # that form and ignores it (the library then says 1.0.0); it honours the -Wl, form.
  set(CMAKE_C_OSX_CURRENT_VERSION_FLAG "-Wl,-current_version,")
  set(CMAKE_C_OSX_COMPATIBILITY_VERSION_FLAG "-Wl,-compatibility_version,")
  # CMake enables run paths (@rpath) only when the BUILD machine reports macOS 10.5 or newer
  # (Platform/Darwin.cmake asks sw_vers); on a Linux or Windows build machine it reports
  # nothing and CMake refuses "@rpath". The target is macOS 11.
  if(NOT CMAKE_SHARED_LIBRARY_RUNTIME_C_FLAG)
    set(CMAKE_SHARED_LIBRARY_RUNTIME_C_FLAG "-Wl,-rpath,")
  endif()
endif()

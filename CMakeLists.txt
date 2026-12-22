cmake_minimum_required(VERSION 3.16)
project(ShellStream LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Optional directory containing a builder-generated config_generated.h.
set(SS_GENERATED_CONFIG_DIR "" CACHE PATH "Directory with generated config header")

add_executable(loader WIN32
  loader/src/config.cpp
  loader/src/crypto.cpp
  loader/src/execute.cpp
  loader/src/http.cpp
  loader/src/main.cpp
  loader/src/util.cpp
)

target_include_directories(loader PRIVATE loader/include)
if(SS_GENERATED_CONFIG_DIR)
  target_include_directories(loader PRIVATE "${SS_GENERATED_CONFIG_DIR}")
endif()

target_compile_definitions(loader PRIVATE UNICODE _UNICODE)
target_link_libraries(loader PRIVATE winhttp bcrypt)

if(MSVC)
  target_compile_options(loader PRIVATE /W4 /O2 /MT /EHsc)
  set_property(TARGET loader PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded")
else()
  target_compile_options(loader PRIVATE -O2 -Wall -Wextra)
  target_link_options(loader PRIVATE -static -s)
endif()

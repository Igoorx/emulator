include("${PROJECT_SOURCE_DIR}/cmake/v64.cmake")

sogen_add_v64_cpu("${ARTIFACT_DIRECTORY}")

add_library(v64-bridge STATIC v64_bridge.cpp v64_bridge.hpp)
add_dependencies(v64-bridge v64-cpu-assets)
target_include_directories(v64-bridge PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(v64-bridge PUBLIC emulator)
set(v64_preload "${CMAKE_CURRENT_SOURCE_DIR}/v64_pre.js")
target_link_options(v64-bridge INTERFACE
  "SHELL:--pre-js '${v64_preload}'"
  "-sDEFAULT_LIBRARY_FUNCS_TO_INCLUDE=$addRunDependency,$removeRunDependency"
)
set_property(TARGET v64-bridge APPEND PROPERTY INTERFACE_LINK_DEPENDS "${v64_preload}")

add_library(v64-emulator STATIC v64_x86_64_emulator.cpp v64_x86_64_emulator.hpp)
target_include_directories(v64-emulator PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(v64-emulator PUBLIC emulator PRIVATE v64-bridge)

if(SOGEN_EMSCRIPTEN_SUPPORT_NODEJS)
  add_executable(v64-bridge-test v64_bridge_test.cpp)
  target_link_libraries(v64-bridge-test PRIVATE v64-bridge)
  add_test(NAME v64-bridge-test COMMAND "${SOGEN_V64_NODE}" "$<TARGET_FILE:v64-bridge-test>")
  set_tests_properties(v64-bridge-test PROPERTIES TIMEOUT 30)
endif()

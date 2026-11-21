include_guard(GLOBAL)

function(sogen_add_v64_cpu output_directory)
  find_program(SOGEN_V64_MAKE NAMES gmake make REQUIRED)
  find_program(SOGEN_V64_CARGO cargo REQUIRED)
  find_program(SOGEN_V64_RUSTC rustc REQUIRED)
  find_program(SOGEN_V64_CLANG clang REQUIRED)
  find_program(SOGEN_V64_NODE node REQUIRED)
  find_program(SOGEN_V64_PYTHON python3 REQUIRED)
  find_program(SOGEN_V64_RUSTUP rustup REQUIRED)

  execute_process(
    COMMAND "${SOGEN_V64_NODE}" -e "process.exit(typeof Map.groupBy === 'function' ? 0 : 1)"
    RESULT_VARIABLE node_result
  )
  if(NOT node_result STREQUAL "0")
    message(FATAL_ERROR "The v64 CPU generators require Node.js with Map.groupBy")
  endif()
  execute_process(
    COMMAND "${SOGEN_V64_RUSTC}" --print target-libdir --target wasm32-unknown-unknown
    OUTPUT_VARIABLE rust_target_libdir
    OUTPUT_STRIP_TRAILING_WHITESPACE
    COMMAND_ERROR_IS_FATAL ANY
  )
  file(GLOB rust_target_std "${rust_target_libdir}/libstd-*.rlib")
  if(NOT rust_target_std)
    message(FATAL_ERROR "Install the Rust wasm32-unknown-unknown target before enabling v64")
  endif()

  set(SOGEN_V64_CPU_SOURCE_DIR "${PROJECT_SOURCE_DIR}/deps/v64-cpu" CACHE PATH "Local v64 CPU Git repository")
  if(NOT EXISTS "${SOGEN_V64_CPU_SOURCE_DIR}/tools/v64-cpu.exports")
    message(FATAL_ERROR "Set SOGEN_V64_CPU_SOURCE_DIR to a v64-cpu source checkout")
  endif()
  file(GLOB_RECURSE cpu_inputs RELATIVE "${SOGEN_V64_CPU_SOURCE_DIR}" CONFIGURE_DEPENDS
    "${SOGEN_V64_CPU_SOURCE_DIR}/gen/*.js"
    "${SOGEN_V64_CPU_SOURCE_DIR}/gen/*.json"
    "${SOGEN_V64_CPU_SOURCE_DIR}/lib/softfloat/*.c"
    "${SOGEN_V64_CPU_SOURCE_DIR}/src/rust/*.rs"
  )
  list(FILTER cpu_inputs EXCLUDE REGEX "^src/rust/gen/interpreter(0f|0f38|0f3a)?[.]rs$")
  list(APPEND cpu_inputs .cargo/config.toml Cargo.toml Makefile LICENSE package.json src/const.js
    tools/rust-lld-wrapper tools/v64-cpu.exports tools/v64-cpu.mjs)
  set(cpu_dependencies)
  foreach(input IN LISTS cpu_inputs)
    list(APPEND cpu_dependencies "${SOGEN_V64_CPU_SOURCE_DIR}/${input}")
  endforeach()

  string(SHA256 source_layout "${cpu_inputs}")
  string(SUBSTRING "${source_layout}" 0 16 source_layout)
  set(cpu_source "${CMAKE_CURRENT_BINARY_DIR}/cpu-${source_layout}")
  set(source_list "${CMAKE_CURRENT_BINARY_DIR}/cpu-sources.txt")
  string(REPLACE ";" "\n" source_list_content "${cpu_inputs}")
  file(GENERATE OUTPUT "${source_list}" CONTENT "${source_list_content}\n")
  set(asset_directory "${output_directory}/v64-cpu")
  set(cpu_wasm "${asset_directory}/v64-cpu.wasm")
  set(cpu_loader "${asset_directory}/tools/v64-cpu.mjs")
  set(cpu_constants "${asset_directory}/src/const.js")
  set(cpu_package "${asset_directory}/package.json")
  set(source_stamp "${cpu_source}/.extracted")
  add_custom_command(
    OUTPUT "${source_stamp}"
    COMMAND "${SOGEN_V64_PYTHON}" "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/v64-copy-sources.py"
      "${SOGEN_V64_CPU_SOURCE_DIR}" "${cpu_source}" "${source_list}"
    COMMAND "${CMAKE_COMMAND}" -E touch "${source_stamp}"
    DEPENDS ${cpu_dependencies} "${source_list}" "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/v64-copy-sources.py"
    VERBATIM
  )

  add_custom_command(
    OUTPUT "${cpu_wasm}" "${cpu_loader}" "${cpu_constants}" "${cpu_package}"
    COMMAND "${SOGEN_V64_MAKE}" -C "${cpu_source}" build/v64-cpu.wasm
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${asset_directory}/tools" "${asset_directory}/src"
    COMMAND "${CMAKE_COMMAND}" -E copy "${cpu_source}/build/v64-cpu.wasm" "${cpu_wasm}"
    COMMAND "${CMAKE_COMMAND}" -E copy "${cpu_source}/tools/v64-cpu.mjs" "${cpu_loader}"
    COMMAND "${CMAKE_COMMAND}" -E copy "${cpu_source}/src/const.js" "${cpu_constants}"
    COMMAND "${CMAKE_COMMAND}" -E copy "${cpu_source}/package.json" "${cpu_package}"
    DEPENDS "${source_stamp}"
    COMMENT "Building the v64 Wasm CPU and packaging its loader"
    VERBATIM
  )
  add_custom_target(v64-cpu-assets DEPENDS "${cpu_wasm}" "${cpu_loader}" "${cpu_constants}" "${cpu_package}")
endfunction()

# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Not part of the library: only added when MUSE_GADGET_BUILD_TESTS is ON.
find_package(Python3 COMPONENTS Interpreter)

add_executable(gadget_test gadget_test.cpp)
target_link_libraries(gadget_test PRIVATE muse_gadget_win32)
target_include_directories(gadget_test PRIVATE "${PROJECT_SOURCE_DIR}/src")
add_test(NAME gadget_test COMMAND gadget_test)

# The Noise layer. NOISE_BUILDING_TESTS turns on the core's key and nonce injection hooks; nothing but test code sets it.
add_executable(noise_test noise_test.cpp)
target_link_libraries(noise_test PRIVATE muse_gadget_noise)
target_include_directories(noise_test PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_compile_definitions(noise_test PRIVATE NOISE_BUILDING_TESTS)
if(MSVC)
  target_compile_options(noise_test PRIVATE /W4 /utf-8)
endif()
add_test(NAME noise_test COMMAND noise_test)

# Interop: noise_interop_test is the gadget, and the Linux SDK's own Noise code (tests/noise_peer.py) is the VM. The
# peer runs under uv with the Linux package built from this checkout; the first run may fetch `cryptography`. Without
# uv the test is skipped (exit 77), not failed.
add_executable(noise_interop_test noise_interop.cpp)
target_link_libraries(noise_interop_test PRIVATE muse_gadget_noise)
target_include_directories(noise_interop_test PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_compile_definitions(noise_interop_test PRIVATE NOISE_BUILDING_TESTS)
if(MSVC)
  target_compile_options(noise_interop_test PRIVATE /W4 /utf-8)
endif()
find_program(MUSE_UV uv)
if(MUSE_UV)
  add_test(NAME noise_interop COMMAND noise_interop_test "${MUSE_UV}" run --no-project --isolated
           --with "${MUSE_REPO_ROOT}/linux" python -I "${CMAKE_CURRENT_SOURCE_DIR}/noise_peer.py")
else()
  message(STATUS "uv not found: noise_interop will be skipped")
  add_test(NAME noise_interop COMMAND noise_interop_test)
endif()
set_tests_properties(noise_interop PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 300)

# The control channel's messages and the small JSON reader behind them (internal headers, so these link the pieces).
add_executable(control_test control_test.cpp ${PROJECT_SOURCE_DIR}/src/control.cpp ${PROJECT_SOURCE_DIR}/src/json.cpp)
target_include_directories(control_test PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_compile_features(control_test PRIVATE cxx_std_20)
if(MSVC)
  target_compile_options(control_test PRIVATE /W4 /utf-8)
endif()
add_test(NAME control_test COMMAND control_test)

# The link end to end, offline: the real Session over a real WinHTTP WebSocket on 127.0.0.1 (the test seam in
# src/session_internal.h) against tests/fake_vm.py, the Linux SDK's FakeVm behind a loopback server. "full" is
# register, invoke, result, user message, drop, reconnect, unpair; "auth" is a refused bearer. Without uv both are
# skipped (exit 77); the config checks in session_test run either way.
add_executable(session_test session_test.cpp)
target_link_libraries(session_test PRIVATE muse_gadget_win32 muse_gadget_noise winhttp)
target_include_directories(session_test PRIVATE "${PROJECT_SOURCE_DIR}/src")
if(MSVC)
  target_compile_options(session_test PRIVATE /W4 /utf-8)
endif()
foreach(mode full auth)
  if(MUSE_UV)
    add_test(NAME session_${mode} COMMAND session_test ${mode} "${MUSE_UV}" run --no-project --isolated
             --with "${MUSE_REPO_ROOT}/linux" --with pytest python -I "${CMAKE_CURRENT_SOURCE_DIR}/fake_vm.py"
             "${MUSE_REPO_ROOT}/linux/tests" ${mode})
  else()
    add_test(NAME session_${mode} COMMAND session_test ${mode})
  endif()
  set_tests_properties(session_${mode} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 300)
endforeach()

# Pairing without Bluetooth: framing, base64url, the DPAPI store (in a temporary directory), the VM list.
add_executable(pairing_test pairing_test.cpp)
target_link_libraries(pairing_test PRIVATE muse_gadget_win32)
target_include_directories(pairing_test PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_compile_definitions(pairing_test PRIVATE NOMINMAX)
if(MSVC)
  target_compile_options(pairing_test PRIVATE /W4 /utf-8)
endif()
add_test(NAME pairing_test COMMAND pairing_test)

# Device token rotation against a fake Muse API (a temporary DPAPI state directory), and the link's reload on a
# refused upgrade through the session's test seam. No network.
add_executable(token_test token_test.cpp)
target_link_libraries(token_test PRIVATE muse_gadget_win32)
target_include_directories(token_test PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_compile_definitions(token_test PRIVATE NOMINMAX)
if(MSVC)
  target_compile_options(token_test PRIVATE /W4 /utf-8)
endif()
add_test(NAME token_test COMMAND token_test)

# The setup exchange end to end, offline: xplat/mg_link_setup/tests/phone.py (needs `cryptography`, fetched by uv)
# against setup_sim, the Windows setup logic and DPAPI store behind an in-memory transport. Skipped without uv.
add_executable(setup_sim setup_sim.cpp)
target_link_libraries(setup_sim PRIVATE muse_gadget_win32)
target_include_directories(setup_sim PRIVATE "${PROJECT_SOURCE_DIR}/src")
target_compile_definitions(setup_sim PRIVATE NOMINMAX)
if(MSVC)
  target_compile_options(setup_sim PRIVATE /W4 /utf-8)
endif()
if(MUSE_UV)
  add_test(NAME setup_e2e COMMAND "${MUSE_UV}" run --no-project --isolated --with cryptography python -I
           "${CMAKE_CURRENT_SOURCE_DIR}/setup_e2e.py" $<TARGET_FILE:setup_sim> "${MGLS_DIR}/tests"
           "${CMAKE_CURRENT_BINARY_DIR}/setup_e2e")
  set_tests_properties(setup_e2e PROPERTIES TIMEOUT 300)
else()
  add_test(NAME setup_e2e COMMAND "${CMAKE_COMMAND}" -E echo "uv not found: setup_e2e skipped")
  set_tests_properties(setup_e2e PROPERTIES SKIP_REGULAR_EXPRESSION "skipped")
endif()

if(Python3_FOUND)
  # xplat/mg_link_setup's own unit tests, unchanged, against the Windows build. The vectors header is
  # generated the way xplat/mg_link_setup/tests/run.sh does it.
  set(VEC_H "${CMAKE_CURRENT_BINARY_DIR}/vectors_gen.h")
  add_custom_command(OUTPUT "${VEC_H}"
    COMMAND Python3::Interpreter "${MGLS_DIR}/tests/gen_vectors.py"
            "${MUSE_REPO_ROOT}/esp32/tests/vectors/link_pairing_v5.json"
            "${MUSE_REPO_ROOT}/protocols/test-vectors/mg-token-proof-v1.json" "${VEC_H}"
    DEPENDS "${MGLS_DIR}/tests/gen_vectors.py"
            "${MUSE_REPO_ROOT}/esp32/tests/vectors/link_pairing_v5.json"
            "${MUSE_REPO_ROOT}/protocols/test-vectors/mg-token-proof-v1.json")
  add_executable(mgls_unit_test "${MGLS_DIR}/tests/test_unit.c" "${VEC_H}")
  target_include_directories(mgls_unit_test PRIVATE "${CMAKE_CURRENT_BINARY_DIR}"
    "${MGLS_DIR}/src" "${MGLS_DIR}/src/crypto" "${PROJECT_SOURCE_DIR}/src" "${CMAKE_CURRENT_SOURCE_DIR}")
  target_link_libraries(mgls_unit_test PRIVATE muse_gadget_mgls muse_gadget_win32)
  set_target_properties(mgls_unit_test PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
  if(MSVC)
    target_compile_options(mgls_unit_test PRIVATE /FItest_compat.h /utf-8 /wd4244 /wd4267)
  endif()
  add_test(NAME mgls_unit_test COMMAND mgls_unit_test)

  # The shared reference implementations self-check their JSON vectors when run with no argument.
  foreach(ref mg_session_ref mg_session_seal_ref mg_framed_ref mg_token_proof_ref)
    add_test(NAME vectors_${ref} COMMAND Python3::Interpreter -I "${MUSE_REPO_ROOT}/protocols/test-vectors/${ref}.py")
  endforeach()
else()
  message(WARNING "Python 3 not found: mg_link_setup unit tests and protocol vector checks are skipped")
endif()

# The export: a separate project that links muse::gadget_win32, configured and built by CTest.
add_test(NAME consumer_build COMMAND "${CMAKE_COMMAND}"
  -DSRC=${CMAKE_CURRENT_SOURCE_DIR}/consumer -DBIN=${CMAKE_CURRENT_BINARY_DIR}/consumer
  -DSDK=${PROJECT_SOURCE_DIR} -DGEN=${CMAKE_GENERATOR} -DCXX=${CMAKE_CXX_COMPILER} -DMAKE=${CMAKE_MAKE_PROGRAM}
  -P "${CMAKE_CURRENT_SOURCE_DIR}/consumer_build.cmake")

# The pixel renderers. Golden cases are SHA-256s of the premultiplied 64x64 frame, so no image blobs are checked in.
# Set MUSE_PIXEL_DUMP_DIR (an existing directory) when running them to get 4x .ppm files to look at.
add_executable(pixel_test pixel_test.cpp)
target_link_libraries(pixel_test PRIVATE muse_gadget_win32 bcrypt)
if(MSVC)
  target_compile_options(pixel_test PRIVATE /W4 /utf-8)
  target_compile_definitions(pixel_test PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
add_test(NAME pixel_test COMMAND pixel_test)

# The built-in character is Meta's, not Apache-2.0: its test exists only when the option is ON.
if(MUSE_GADGET_ENABLE_BUILTIN_PIXEL)
  add_executable(builtin_pixel_test builtin_pixel_test.cpp)
  target_link_libraries(builtin_pixel_test PRIVATE muse_gadget_builtin_pixel bcrypt)
  if(MSVC)
    target_compile_options(builtin_pixel_test PRIVATE /W4 /utf-8)
    target_compile_definitions(builtin_pixel_test PRIVATE _CRT_SECURE_NO_WARNINGS)
  endif()
  add_test(NAME builtin_pixel_all COMMAND builtin_pixel_test)
  foreach(state boot idle listening thinking speaking happy error off)
    add_test(NAME builtin_pixel_${state} COMMAND builtin_pixel_test ${state})
  endforeach()
endif()

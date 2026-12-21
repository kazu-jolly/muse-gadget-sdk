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

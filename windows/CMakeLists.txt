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

cmake_minimum_required(VERSION 3.24)
project(muse_gadget_win32 VERSION 0.1.0 LANGUAGES C CXX)

if(NOT WIN32)
  message(FATAL_ERROR "windows/ builds for Windows only")
endif()

option(MUSE_GADGET_BUILD_TESTS "Build the tests" ${PROJECT_IS_TOP_LEVEL})
option(MUSE_GADGET_ENABLE_BLE "Reserved: BLE transport (no code yet)" OFF)
option(MUSE_GADGET_ENABLE_CLIP "Reserved: avatar clip playback (no code yet)" OFF)

set(MUSE_REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/..")
set(MGLS_DIR "${MUSE_REPO_ROOT}/xplat/mg_link_setup")

# xplat/mg_link_setup, built in place: the core plus its self-contained crypto.
add_library(muse_gadget_mgls STATIC
  "${MGLS_DIR}/src/mg_link_setup.c"
  "${MGLS_DIR}/src/mgls_util.c"
  "${MGLS_DIR}/src/mgls_store.c"
  "${MGLS_DIR}/src/mg_token_proof.c"
  "${MGLS_DIR}/src/crypto/mgls_crypto_builtin.c"
  "${MGLS_DIR}/src/crypto/mgls_uecc.c")
target_include_directories(muse_gadget_mgls PUBLIC
  "${MGLS_DIR}/include" "${MUSE_REPO_ROOT}/protocols"
  PRIVATE "${MGLS_DIR}/src" "${MGLS_DIR}/src/crypto")
set_target_properties(muse_gadget_mgls PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON POSITION_INDEPENDENT_CODE ON)

# The Noise XX session core (esp32/components/noise_core: plain C++ over a CryptoBackend interface), built in place
# with a Windows CNG backend. Internal: the public API does not expose it yet.
set(NOISE_CORE_DIR "${MUSE_REPO_ROOT}/esp32/components/noise_core")
add_library(muse_gadget_noise STATIC
  "${NOISE_CORE_DIR}/src/ClientSession.cpp"
  "${NOISE_CORE_DIR}/src/InitiatorHandshake.cpp"
  "${NOISE_CORE_DIR}/src/ServiceCodec.cpp"
  "${NOISE_CORE_DIR}/src/Status.cpp"
  "${NOISE_CORE_DIR}/src/Transport.cpp"
  "${NOISE_CORE_DIR}/src/TransportFrameCodec.cpp"
  src/noise/BcryptCryptoBackend.cpp)
target_include_directories(muse_gadget_noise PUBLIC "${NOISE_CORE_DIR}/include" PRIVATE src)
target_compile_features(muse_gadget_noise PUBLIC cxx_std_20)
target_link_libraries(muse_gadget_noise PRIVATE bcrypt)

add_library(muse_gadget_win32 STATIC src/gadget.cpp src/platform_win32.c src/json.cpp src/control.cpp src/winhttp_ws.cpp
  src/session.cpp)
add_library(muse::gadget_win32 ALIAS muse_gadget_win32)
target_compile_features(muse_gadget_win32 PUBLIC cxx_std_20)
target_include_directories(muse_gadget_win32 PUBLIC
  "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
  PRIVATE src)
target_compile_definitions(muse_gadget_win32 PRIVATE MUSE_GADGET_WIN32_VERSION="${PROJECT_VERSION}")
target_link_libraries(muse_gadget_win32 PRIVATE muse_gadget_mgls muse_gadget_noise bcrypt winhttp)

if(MSVC)
  foreach(t muse_gadget_win32 muse_gadget_noise muse_gadget_mgls)
    target_compile_options(${t} PRIVATE /W4 /utf-8)
  endforeach()
  # Vendored xplat code keeps its own style: its narrowing and const-cast warnings are not ours to fix here.
  target_compile_options(muse_gadget_mgls PRIVATE /wd4244 /wd4267 /wd4127 /wd4146 /wd4310 /wd4090)
endif()

if(MUSE_GADGET_BUILD_TESTS)
  include(CTest)
  add_subdirectory(tests)
endif()

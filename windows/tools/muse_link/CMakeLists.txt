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

add_executable(muse_link main.cpp)
target_link_libraries(muse_link PRIVATE muse_gadget_win32)
if(MSVC)
  target_compile_options(muse_link PRIVATE /W4 /utf-8)
endif()
# The SDK's small JSON reader (src/json.h, internal) decodes the command's arguments.
target_include_directories(muse_link PRIVATE "${PROJECT_SOURCE_DIR}/src")

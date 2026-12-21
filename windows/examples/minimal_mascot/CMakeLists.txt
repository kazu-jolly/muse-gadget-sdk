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
#

add_executable(minimal_mascot WIN32 main.cpp)
target_link_libraries(minimal_mascot PRIVATE muse_gadget_win32 user32 gdi32)
if(MSVC)
  target_compile_options(minimal_mascot PRIVATE /W4 /utf-8)
  target_compile_definitions(minimal_mascot PRIVATE UNICODE _UNICODE)
endif()

# With the opt-in built-in character (Meta's, not Apache-2.0: local use only) the mascot draws it; otherwise a placeholder.
if(MUSE_GADGET_ENABLE_BUILTIN_PIXEL)
  target_link_libraries(minimal_mascot PRIVATE muse_gadget_builtin_pixel)
endif()

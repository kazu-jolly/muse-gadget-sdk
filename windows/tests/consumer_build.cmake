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

# Run by CTest: configure, build and run windows/tests/consumer against this SDK checkout.
file(REMOVE_RECURSE "${BIN}")
execute_process(
  COMMAND "${CMAKE_COMMAND}" -S "${SRC}" -B "${BIN}" -G "${GEN}" "-DCMAKE_MAKE_PROGRAM=${MAKE}"
          "-DCMAKE_CXX_COMPILER=${CXX}" -DCMAKE_BUILD_TYPE=Debug "-DMUSE_GADGET_SDK_DIR=${SDK}"
  RESULT_VARIABLE r)
if(r)
  message(FATAL_ERROR "consumer configure failed")
endif()
execute_process(COMMAND "${CMAKE_COMMAND}" --build "${BIN}" RESULT_VARIABLE r)
if(r)
  message(FATAL_ERROR "consumer build failed")
endif()
execute_process(COMMAND "${BIN}/consumer.exe" RESULT_VARIABLE r)
if(r)
  message(FATAL_ERROR "consumer run failed")
endif()

<!--
Copyright (c) Meta Platforms, Inc. and affiliates.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->

# AGENTS.md

How to work on the Windows SDK. See `README.md` for usage.

## What this is

`muse::gadget_win32`, a C++20 static library for Windows (MSVC). Milestone 1 is
the skeleton; the Noise XX session and control channel are ported from
`../linux/src/musegadget/noise/` and `link_client.py` next.

| Path | Role |
|---|---|
| `CMakeLists.txt` | Targets `muse_gadget_win32` (alias `muse::gadget_win32`) and `muse_gadget_mgls` (xplat's pairing core, built in place) |
| `include/muse_gadget/gadget.h` | The public API, namespace `muse::gadget` |
| `src/` | Implementation; `platform.h` / `platform_win32.c` are the OS callbacks (RNG via `BCryptGenRandom`) |
| `tests/` | CTest: own tests, `xplat/mg_link_setup`'s `test_unit.c` (with `test_compat.h` for `arc4random_buf`), protocol vector self-checks, `consumer/` export check |

## Build and test

See `README.md`. Build into `build/windows` (git-ignored).

## Rules

- Never copy `xplat/` or `protocols/` sources or constants (`mgcommands.h`). Reference them as `${CMAKE_CURRENT_SOURCE_DIR}/../...`.
- Use `CMAKE_CURRENT_SOURCE_DIR` / `PROJECT_SOURCE_DIR`, never `CMAKE_SOURCE_DIR`: the SDK is consumed through FetchContent. Gate tests on `MUSE_GADGET_BUILD_TESTS`.
- Fix MSVC portability inside `windows/`. Warnings in vendored xplat code are silenced per target only.
- Say Muse, never Hatch. New files carry the Apache-2.0 header.
- The public header holds only what is real. Add API with the code behind it.
- SDK tokens (`mgst_...`) are secrets: never commit or print one.

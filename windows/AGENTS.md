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
the skeleton. Milestone 2a is the offline Noise layer: the ESP32's portable
`noise_core` (initiator handshake, transport, framing, service envelopes) built
in place over a Windows CNG backend; it is internal, nothing is public yet. The
network side (`/v1/noise` upgrade, `/api/gadget/control`, see
`../linux/src/musegadget/link_client.py`) is next.

| Path | Role |
|---|---|
| `CMakeLists.txt` | Targets `muse_gadget_win32` (alias `muse::gadget_win32`) and `muse_gadget_mgls` (xplat's pairing core, built in place) |
| `include/muse_gadget/gadget.h` | The public API, namespace `muse::gadget` |
| `src/noise/` | `BcryptCryptoBackend`: X25519, SHA-256, HMAC/HKDF, AES-256-GCM on BCrypt, behind `noise_core`'s `CryptoBackend`. `noise_core` itself (`../esp32/components/noise_core`) is compiled in place as `muse_gadget_noise`; never copy it |
| `src/` | Implementation; `platform.h` / `platform_win32.c` are the OS callbacks (RNG via `BCryptGenRandom`) |
| `tests/` | CTest: own tests, `noise_test` (vectors and negatives), `noise_interop` (see below), `xplat/mg_link_setup`'s `test_unit.c` (with `test_compat.h` for `arc4random_buf`), protocol vector self-checks, `consumer/` export check |

## Build and test

See `README.md`. Build into `build/windows` (git-ignored).

## Rules

- Never copy `xplat/` or `protocols/` sources or constants (`mgcommands.h`). Reference them as `${CMAKE_CURRENT_SOURCE_DIR}/../...`.
- Use `CMAKE_CURRENT_SOURCE_DIR` / `PROJECT_SOURCE_DIR`, never `CMAKE_SOURCE_DIR`: the SDK is consumed through FetchContent. Gate tests on `MUSE_GADGET_BUILD_TESTS`.
- Fix MSVC portability inside `windows/`. Warnings in vendored xplat code are silenced per target only.
- Say Muse, never Hatch. New files carry the Apache-2.0 header.
- The public header holds only what is real. Add API with the code behind it.
- SDK tokens (`mgst_...`) are secrets: never commit or print one.

## Noise layer notes

- The core's test hooks (fixed keys, nonce setters) exist only when `NOISE_BUILDING_TESTS` is defined, which only the test targets do.
- CNG refuses X25519 public keys that are not on the curve (RFC 7748 5.2's two single vectors use such points), so only on-curve vectors are in `noise_test`. Low-order points fail too.
- The core wipes the handshake hash once the session is established, so the interop test pins the handshake through message 3 instead (below).
- `noise_interop` runs `tests/noise_peer.py` (the Linux SDK's `musegadget.noise` as the VM) under `uv run --no-project --isolated --with ../linux`. The first run fetches `cryptography`. CTest reports a skip, not a pass, when `uv` is not on PATH at configure time. The peer and `noise_interop.cpp` must agree on the fixed keys.

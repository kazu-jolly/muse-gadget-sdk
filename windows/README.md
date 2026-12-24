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

# Windows SDK

A C++20 static library, exported to CMake as `muse::gadget_win32`, for Windows
apps that act as a Muse gadget. This is the skeleton: it builds the shared
`xplat/mg_link_setup` pairing core, the Windows RNG callback and a small public
header (version, `AvatarState`). It also builds the Noise XX client session
(the ESP32's `noise_core` over Windows CNG) and the always-on link to the Muse VM
(`muse_gadget/session.h`): `Session::Create`, `RegisterCommand`, `Start`, `SendUserMessage`,
`Stop`, with callbacks delivered through an executor you supply (for example a PostMessage to
your UI thread), and Bluetooth pairing with the Muse app (`muse_gadget/pairing.h`, `muse_pair.exe`). A BLE
gadget transport and avatar clip playback come in later milestones (`MUSE_GADGET_ENABLE_BLE` and
`MUSE_GADGET_ENABLE_CLIP` are reserved and do nothing yet).

## Pairing with the Muse app

```bat
set MUSEGADGET_SDK_TOKEN=mgst_...   :: or leave it unset and type it when asked (not echoed)
build\windows\tools\muse_pair\muse_pair.exe          :: then add a device in the Muse app and pick this PC
muse_pair.exe --status               :: whether a pairing is stored, and its access token's age (never the tokens)
muse_pair.exe --refresh              :: rotate the device token now (it happens by itself every 3 hours)
muse_pair.exe --forget               :: delete it
muse_pair.exe --import \\wsl.localhost\Ubuntu\root\mgstate   :: take over a Linux SDK pairing (see below)
muse_link.exe -v --seconds 60        :: live check: connect, register mascot.say, print states and invokes
```

It is the Linux client's pairing (`musegadget pair`): the PC needs Bluetooth LE with the peripheral role and must be
online; setup stays open 10 minutes and is confirmed in the app. The pairing is kept in `%LOCALAPPDATA%\MuseGadget\`,
sealed with DPAPI for the current Windows user. An app then calls `LoadSessionConfig(config)`, which fetches the VM
list with the stored device token and fills `vm_id`, `vm_auth_token`, `node_id` and `noise_host`, before
`Session::Create`; it first rotates the device token when it is 3 hours old (or refused), storing the new pair before
using it, as the Linux service does. Set `callbacks.reload = [](Config &c) { return ReloadSessionConfig(c); }` so the
link fetches a fresh VM bearer (and refreshes the device token when due) before each reconnect. A refused refresh
token means pairing again. Windows advertises the setup service under the PC's own Bluetooth name; the apps find it by the
service, not the name.

Windows' public Bluetooth API can't put the manufacturer data and name the Muse app looks for into a connectable
advertisement, so pairing from Windows itself may not be found. Pair with the Linux SDK instead (`musegadget pair`,
for example in WSL with a USB Bluetooth adapter) and run `muse_pair --import <its state directory>`: it reads
`identity.json` and `pairing.json` in place and stores them as a Windows pairing (`--force` replaces one). Don't run
the Linux client on that pairing afterwards; only one device may use it.

When the link's upgrade gets 502, 503 or 504 the VM is likely suspended: `Callbacks::on_unreachable` fires and
`WakeVm()` asks the Muse API to start it (`muse_link` does this, at most every 30 s). If the API refuses (401),
open the Muse app, which wakes it.

## Pixel avatar and the example mascot

`muse_gadget/pixel_renderer.h` is a renderer interface: `PixelRenderer::Render(state, t_seconds, speak_level, argb)`
fills 64x64 premultiplied `0xAARRGGBB` pixels (the layout of a 32-bit DIB, so it goes straight into
`UpdateLayeredWindow`). `CreatePackRenderer` renders the user's pixel-avatar pack (`protocols/PIXEL_AVATAR.md`, v1/v2),
using the ESP32's own parser and playback code, with the pack's real alpha. That is the default, Apache-2.0 path.

`examples/minimal_mascot` (built by default at the top level; `-DMUSE_GADGET_BUILD_EXAMPLES=OFF` to skip) is a
borderless always-on-top desktop mascot with no networking: drag it, right-click for the state menu and Quit.
Run `minimal_mascot.exe --pack my.mspix` to show a pack; with no pack it draws a placeholder disc.

`-DMUSE_GADGET_ENABLE_BUILTIN_PIXEL=ON` (default OFF) also builds the ESP32 firmware's procedural character
(`esp32/avatar/muse_pixel.c`), in place, as `muse::gadget_win32_builtin_pixel` with `CreateBuiltinRenderer()` from
`muse_gadget/builtin_pixel.h`; the mascot then uses it when no pack is given. **That character is Meta's and is not
covered by Apache-2.0: use it locally, do not ship or redistribute it.**

## Use it from another project

```cmake
include(FetchContent)
FetchContent_Declare(muse_gadget_sdk
  GIT_REPOSITORY <this repository's URL>
  GIT_TAG <commit sha>
  SOURCE_SUBDIR windows)
FetchContent_MakeAvailable(muse_gadget_sdk)
target_link_libraries(app PRIVATE muse::gadget_win32)
```

The library reads `../xplat` and `../protocols` in place, so fetch the whole
repository (as above), not just `windows/`. Tests are off when the SDK is not
the top-level project.

## Build and test

Needs MSVC (Visual Studio 2022 or newer, C++20), CMake 3.24+, Ninja or the
Visual Studio generator, and Python 3 for the vector checks.

```bat
:: from an "x64 Native Tools" prompt, in the repository root
cmake -S windows -B build\windows -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build\windows
ctest --test-dir build\windows --output-on-failure
```

CTest runs the SDK's own checks, the Noise layer's vectors and negative tests, an
interop test that runs the Linux SDK's Noise code as the VM (needs `uv` on PATH,
else it is skipped; the first run downloads `cryptography`), `xplat/mg_link_setup`'s unit tests against
this build, the shared `protocols/test-vectors` reference checks, and
`tests/consumer`, a separate project that links `muse::gadget_win32`. `pairing_test` and `setup_e2e` cover
pairing without Bluetooth (`setup_e2e` runs the mg_link_setup suite's phone simulator under uv).

The link needs the VM's id and its per-VM bearer from a pairing (the Muse API's VM list), plus
the device's `node_id`: `LoadSessionConfig` gives them. The SDK token (`mgst_...`) is for pairing and token refresh, not the link. CTest also
runs the link against a fake VM on loopback (needs `uv`; skipped without it).

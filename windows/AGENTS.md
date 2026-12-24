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
in place over a Windows CNG backend. Milestone 2b is the link (`include/muse_gadget/session.h`): WinHTTP
WebSocket to `/v1/noise`, the handshake, then the `/api/gadget/control` stream, mirroring
`../linux/src/musegadget/link_client.py` and `service.py`'s backoff. Pairing (`include/muse_gadget/pairing.h`,
`src/pairing/`, `tools/muse_pair/`) is the Linux client's BLE setup on WinRT.

| Path | Role |
|---|---|
| `CMakeLists.txt` | Targets `muse_gadget_win32` (alias `muse::gadget_win32`) and `muse_gadget_mgls` (xplat's pairing core, built in place) |
| `include/muse_gadget/gadget.h` | The public API, namespace `muse::gadget` |
| `src/noise/` | `BcryptCryptoBackend`: X25519, SHA-256, HMAC/HKDF, AES-256-GCM on BCrypt, behind `noise_core`'s `CryptoBackend`. `noise_core` itself (`../esp32/components/noise_core`) is compiled in place as `muse_gadget_noise`; never copy it |
| `include/muse_gadget/session.h` | `Session`: Create, RegisterCommand (before Start), Start, SendUserMessage, Stop; `Config`, `Callbacks` (executor, state, log), `Command` |
| `src/session.cpp` | The link thread (connect, handshake, register, read loop, backoff) and `Connection` (one WebSocket plus its `ClientSession`, serialized by one mutex) |
| `src/control.*`, `src/json.*` | The control messages (register, invoke, result, chat body, length-prefixed framing) and the small JSON reader/quoter they use (members keep their raw text; no tree) |
| `src/ws.h`, `src/winhttp_ws.cpp` | `WebSocket` interface, and the WinHTTP implementation (never follows a redirect: the bearer stays on its origin) |
| `src/session_internal.h` | The test seam (`detail::Hooks::Create`: socket factory and timing). Not installed, not reachable from `Config` |
| `src/` | Implementation; `platform.h` / `platform_win32.c` are the OS callbacks (RNG via `BCryptGenRandom`) |
| `include/muse_gadget/pixel_renderer.h`, `src/pixel/pack_renderer.cpp` | `PixelRenderer` and the pack renderer: `esp32/components/muse/muse_pixel_art.c` (Apache, built in place as `muse_gadget_pixelart`) parses, picks the action and frame, and places the sprite; only the alpha-keeping blit is ours |
| `include/muse_gadget/builtin_pixel.h`, `src/pixel/builtin_pixel.cpp` | Only with `MUSE_GADGET_ENABLE_BUILTIN_PIXEL` (default OFF): `esp32/avatar/muse_pixel.c` in place (Meta copyright only, no Apache header: never in the default library, never copied). Black background cells are transparent; global C state, so one instance at a time |
| `examples/minimal_mascot/` | Layered-window desktop mascot (no networking). Never launch it from tests |
| `include/muse_gadget/pairing.h` | `Pairing` (Start, Wait, Stop), `GetStoredPairing`, `ForgetPairing`, `LoadSessionConfig` (refreshes the device token when due, fetches the VM list into a `Config`), `ReloadSessionConfig` (for `Callbacks::reload`), `RefreshDeviceToken`, `WakeVm`, `ImportLinuxPairing` |
| `src/pairing/` | `framing` (`ble_framing.py`), `pairing_session` (`pairing.py`, crypto from `mgls_crypto.h`), `setup_controller` (`ble_setup.py`, behind the `Transport` / `Network` interfaces), `store` (DPAPI files), `muse_api` (`fetch_vms`, `select_vm`, `wake_vm`, `refresh_device_token`), `token_keeper` (`service.py` `rotate_tokens()` / `_maybe_refresh()`), `ble_winrt` (the only WinRT code: GATT server, advertising, network state), `pairing.cpp` (the public API), `linux_import` (the Linux SDK's `identity.json` / `pairing.json` into the store) |
| `tools/muse_pair/` | `muse_pair.exe`: pair, `--import DIR`, `--status` (token age), `--refresh` (rotate now), `--forget`. Never run it from tests: it advertises |
| `tools/muse_link/` | `muse_link.exe`: a live link check with the stored pairing (`mascot.say`, states, `-v`, `--seconds`, `--send`). Never run it from tests: it dials the real VM, and `--send` posts a real chat message |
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

## Pixel notes

- Golden tests hash the premultiplied frame (SHA-256), no image blobs. `MUSE_PIXEL_DUMP_DIR=<dir>` makes `pixel_test` / `builtin_pixel_test` write 4x `.ppm` files to look at. After an intended change, copy the `got` hashes from the failing output.
- The built-in C code keeps globals, so `builtin_pixel_<state>` tests each run in a fresh process.
- The built-in target force-includes `src/pixel/msvc_attribute_shim.h` because `muse_state.h` uses GCC attributes. Not supported: the working pose, `reply_has_audio`, the tap action.

## Pairing notes

- The wire is `linux/src/musegadget/pairing.py` and `ble_setup.py`, message for message: community v5, `confirm_app`
  (no press), `model: "hatch_link"`, `wifi_connecting` / `wifi_connected` / `auth_ok` after the device token lists a
  VM (`auth_failed` if not), manufacturer data `FFFF 00`. `xplat/mg_link_setup` is not driven: it implements Gadget
  setup v2 (`confirm_press`, `wifi: "none"`, flags `0x02`/`0x03`, a token proof key), which `protocols/README.md`
  says the Linux reference is not, and the apps send a Wi-Fi network to a `hatch_link` device. Only its crypto is used.
- Windows can't set the GAP name or a scan response for a GATT server: the connectable advertisement is Windows'
  own (service UUID, the PC's Bluetooth name). The manufacturer data and `MuseGadgetXXXXXX` go in a second,
  non-connectable publisher advertisement; if Windows refuses the name there, it goes without it (logged).
- Windows can't drop a central from a GATT server: `Disconnect` releases our `GattSession` after the delay.
- Stored under `%LOCALAPPDATA%\MuseGadget\` (`identity.dat`, `pairing.dat`; Token refresh notes list the rest), each
  JSON sealed with DPAPI for the current user. No Wi-Fi fields are stored. An SDK token given at pairing is kept in
  `sdk_token.dat` (across forgetting, as the Linux installer's `sdk_token`) for token refreshes; `MUSEGADGET_SDK_TOKEN`
  wins over it.
- Windows' public BLE API can't put the manufacturer data or name in a connectable advertisement, which the Muse
  app needs, so real pairings may come from the Linux SDK (e.g. `musegadget pair` in WSL with a USB adapter) through
  `muse_pair --import <dir>`: `identity.json`'s `mac` becomes `identity.dat`; `pairing.json`'s `access_token`,
  `refresh_token`, `username`, `api_url` / `api_url_v2` (https only), `noise_host`, `preferred_vm_id`, `node_id`,
  `access_token_saved_at` become `pairing.dat` (`token_type`, `sdk_token_hint`, `pairing_id` are dropped). It
  refuses a node id that doesn't end in the identity's suffix. Read in place, never copied; the Linux client must
  not run on that pairing afterwards.
- `setup_e2e` runs `xplat/mg_link_setup/tests/phone.py` against `tests/setup_sim.cpp` (the real controller, session
  and store behind an in-memory transport, sim.c's line protocol), switching phone.py to `confirm_app`. It fails if a
  test secret shows up in any output line.

## Link notes

- Only app-registered commands are advertised; any other invoke (`system.run`, `file.read`...) gets `unknown command`. Names under `system.` `file.` `device.` `link.` are refused (as `commands.py` does); `device.guide` is answered by the SDK when `Config::guide` is set.
- `Config::noise_host` must be the default, as `server_hosts.py` requires without its dev override. Tests dial `127.0.0.1` over plain `ws://` only through `detail::Hooks`.
- `session_full` / `session_auth` run `tests/fake_vm.py` under uv: the Linux SDK's own `FakeVm` (`linux/tests/test_link_client.py`) behind a loopback `websockets` server. The Linux package imports `fcntl` at load, so the script stubs `fcntl`, `pwd` and `grp` first; it needs `--with pytest` because it imports the test module.
- Secrets: logs hold the bearer only as length and SHA-256 prefix. Handler params and results are never logged.
- Left out on purpose (the Linux client has them): voice and video calls, chat subscribe/TTS streams, send_voice/send_image, `GET /api/gadget/me`, a 60 s timeout on a chat request, uploads over 64 KiB, and redirect following within the origin. `Callbacks::reload` (`ReloadSessionConfig`) refetches the VM bearer before
  every reconnect, as the Linux loop does; an upgrade refused with 401 reloads at once and redials once before
  `AuthRejected`. The wake is the app's: `Callbacks::on_unreachable` (upgrade answered 502/503/504) and `WakeVm`
  (`POST /vm/wake` with the device token); `muse_link` throttles it as `service.py` does. A device token's wake can
  get 401, which the Linux service also only logs ("opening the Muse app wakes it").

## Token refresh notes

- Mirrors `linux/src/musegadget/service.py` `rotate_tokens()` / `_maybe_refresh()` and `muse_api.py`
  `refresh_device_token()`: `POST <api root>/device_token/refresh`, `Authorization: Bearer hatch_refresh:<refresh token
  after its last colon>`, body `{"device_id": <stored node id>, "sdk_token": ...only when set}`, no `X-API-Version`,
  15 s, one attempt, no redirects; `{"access_token","refresh_token"}` flat or under `payload`. The access token is never
  presented.
- When: before a VM list fetch once the access token is 3 h old (`TOKEN_REFRESH_AGE_S`), and forced when `fetch_vms`
  answers 401 (then one more fetch). A failed one waits 5 min (`TOKEN_RETRY_S`); one that may have reached the API
  unanswered (`MayHaveRotated`: no answer, a 2xx it can't read, a 5xx but 503) holds even a forced one for 5 min in
  this process. Linux doesn't refresh during a live session, nor does this.
- Crash safety: under `owner.lock` (`LockFileEx`, held for the whole rotation), `rotation.dat` journals the refresh
  token's hash before the request; the rotated pair is written (`ProtectToFile`: flush, `MOVEFILE_WRITE_THROUGH`)
  before anything uses it, then the journal goes. The server takes the token one behind, so a lost answer is
  recovered by the next start. A 401 for a journalled token unpairs with `held.dat` (node id only); any other 401 is a
  revocation. A new pairing, an import or a forget drops both files.
- State per process: `tokens::ProcessKeeper(state_dir)`; tests build a `tokens::Keeper` with a fake `tokens::Api`
  (`tests/token_test.cpp`).

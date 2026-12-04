# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

This checkout is a personal fork, and no pull requests go back upstream. Ignore upstream contribution rules (`CONTRIBUTING.md`, the CLA, maintainer review of guides, the README license table), including any such steps in the AGENTS.md files.

## Read the SDK's AGENTS.md first

Each SDK has a detailed `AGENTS.md` that governs work in its directory. It covers prerequisites, board builds, flashing, protocol details and a "Before you hand back work" checklist. Read the relevant one (or the sections you need, since they are long) before you change code there:

- `esp32/AGENTS.md`: ESP-IDF firmware. Also `esp32/devices/AGENTS.md` (adding a board/device) and `esp32/components/muse_apps/AGENTS.md` (WebAssembly apps).
- `linux/AGENTS.md`: the Python `musegadget` package (module table, pairing, service).
- `zephyr/AGENTS.md`: the nRF54L15 push-to-talk BLE gadget (file table, threading rules, build overlays).

## Repository layout and how the pieces connect

- **`protocols/`** holds the wire contracts shared by firmware and the Muse apps: `mgcommands.h` for the musegadgets BLE protocol, plus `DEVICE.md`, `UI.md`, `VIDEO.md` and the others. Firmware includes `mgcommands.h` in place. **Never copy its constants into other files.** `protocols/test-vectors/*_ref.py` are standard-library Python reference implementations. Running one with no argument checks its JSON vectors. The ESP32, Zephyr, Linux, portable and phone-app tests all check against these vectors.
- **`esp32/`** is the main firmware (`muse-gadget`): BLE pairing with the phone, Wi-Fi, and an encrypted Noise session to the user's Muse VM. `main/main.c` is the entry point and `main/app.c` holds most of the logic. `components/muse` adds the avatar/voice/settings UI on display boards. Board support lives in `components/muse/boards/` and `main/boards/`, with per-board sdkconfig overlays. `simulator/` is an SDL/LVGL host build of the UI.
- **`zephyr/`** is a separate BLE-only gadget. It builds against `../protocols` and compiles `../esp32/main/pairing_transcript.c`, so it needs a full checkout.
- **`linux/`** is the Python counterpart of the ESP32 firmware. It speaks the same pairing (community pairing v5) and Noise/control protocols, so the same app pairs either one.
- **`portable/`** has C libraries shared across firmwares (`mg_link_setup`, `mg_device_session`, `mg_rng`). They use plain C with an exported-symbol prefix check.
- **`xplat/`** has vendored codecs and decoders (libsbc, liblc3, lc3fx fixed-point, tinyh264, libvpx_vp8). There is one copy, and the ESP32 builds it through thin wrappers in `esp32/components/*` while Zephyr uses it too. Vendored code keeps its upstream license and header.
- **`android/`, `ios/`** hold the Muse Gadgets Test phone apps (video streaming to a gadget) and `android/lc3-kotlin` (a Kotlin port of liblc3).
- **`web-flasher/`** is the GitHub Pages Web Serial flasher. ESP32 CI packages the boards in `boards.json`.
- **`avatar_pixel/`** is a Python compiler for pixel avatar packs (`protocols/PIXEL_AVATAR.md`).
- **`skills/`** holds community device skills. Each is Markdown only, at `gadget-<device-name>/SKILL.md` with a matching YAML `name` and a `description`, and is listed in `skills/CATALOG.md`.

## Tests

Each command runs from the repo root unless a directory is noted. The CI workflows in `.github/workflows/` are the source of truth.

```sh
# ESP32 host tests (compile firmware C against fakes; no board or IDF needed). Run from esp32/
python3 -m unittest discover -s tests -p 'test_*.py'
python3 -m unittest discover -s tests -p 'test_noise_core.py'   # a single module
python3 tools/stuck_watch.py -- python3 -m unittest discover -s tests -p 'test_*.py'  # as CI does
tools/verify_commit.sh <commit>   # full pre-push check on a clean worktree; also covers zephyr/, portable/, protocols/

# ESP32 UI simulator
cmake -S esp32/simulator -B build/simulator -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build/simulator --parallel && ctest --test-dir build/simulator --output-on-failure

# Linux SDK, from linux/
uv run --no-project --isolated --with pytest --with . python -m pytest -q
uv run --no-project --isolated --with pytest --with . python -m pytest -q tests/test_link_client.py

# Zephyr host tests (needs mbedTLS via pkg-config mbedcrypto); native_sim/BabbleSim: zephyr/tests/run_all.sh on x86-64 Linux
python3 zephyr/tests/host/run.py

# Portable C libraries, xplat codecs, protocol vectors
bash portable/<mg_link_setup|mg_device_session|mg_rng>/tests/run.sh
python3 xplat/tests/run_tests.py
python3 protocols/test-vectors/mg_session_ref.py

# Others
node --test web-flasher/tests/*.test.mjs
python -m unittest discover -s avatar_pixel/tests -v      # lint: black --check + flake8 --config=avatar_pixel/.flake8
(cd android/lc3-kotlin && ./gradlew test)
android/musegadgetstest/tests/run.sh; ios/musegadgetstest/tests/run.sh
shellcheck linux/install.sh
```

Some ESP32 tests skip when an optional dependency is missing. These include cJSON (from `managed_components/` after any `idf.py build`/`reconfigure`, or `CJSON_SOURCE_DIR`), `IDF_PATH`, `pkg-config mbedcrypto`, a wasm32 compiler and others. Check the summary for `skipped=`.

## Building firmware

- **ESP32:** this needs ESP-IDF **v6.0.3** exactly. `idf.py build` builds the DevKitC-1 default. For other boards, use `esp32/tools/board.sh BOARD [build|flash|monitor|flash-monitor] [PORT]`, which gives each board its own `build-<board>/` directory.
- **Zephyr:** build with `west build --sysbuild` plus conf overlays (`overlay-bench.conf`, `overlay-release.conf`, `sysbuild-dev.conf`). See `zephyr/AGENTS.md` § Build.

## Rules that apply across the repo

- **SDK tokens (`mgst_…`) are secrets.** Builds need one (ESP32: `CONFIG_GADGET_SDK_TOKEN` in the build dir's `sdkconfig`; Zephyr: an `EXTRA_CONF_FILE` outside the repo). Ask the user for it. Never commit it or print it in full. Log only its length and a SHA-256 prefix, the way `token_fp_text()` and `esp32/tools/redact.py` do.
- **Say Muse, never Hatch.** Anything a user reads, and any new file name or identifier, says Muse. Keep the existing `hatch` strings the server or app depends on, such as `hatch.metaaivm.com`, `hatch_refresh:`, pairing labels, setup commands like `hatch.token` and the `"hatch"` status key. Leave legacy `muse_hatch_*` identifiers as they are. The full list is in `esp32/AGENTS.md` § "Say Muse, never Hatch".
- New files carry the Apache-2.0 license header, as existing files do. Vendored code keeps its own license.
- In `.github/workflows/esp32.yml`, add new boards to the **end** of the CI board list so the existing build groups keep their caches.
- Flashing and monitoring need the serial port and real hardware. Don't flash, or run power measurement (PPK2, `esp32/docs/power/`), unless the user has authorized it.

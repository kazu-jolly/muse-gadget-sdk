/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/* Pairing this PC with the Muse phone app over Bluetooth LE, as the Linux SDK does (linux/src/musegadget/pair.py):
 * community pairing v5, confirmed in the app, then the device token checked with the Muse API and kept under
 * %LOCALAPPDATA%\MuseGadget\, sealed with DPAPI for the current user. LoadSessionConfig() then gives a Session what it
 * needs. */
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include "muse_gadget/session.h"

namespace muse::gadget {

enum class PairingOutcome {
	Paired,       /* the Muse app paired this PC and the pairing is stored */
	WindowClosed, /* the setup window ended without a pairing */
	Stopped,      /* Stop() was called */
};

struct PairingOptions {
	std::string sdk_token;         /* mgst_..., from gadgets.muse.ai; handed to the app at pairing. Empty: none */
	std::string version = "0.1.0"; /* get_device_info's version and the transcript's firmware_version */
	int window_seconds = 600;      /* how long setup stays open, as on Linux */
	bool force = false;            /* pair again over a stored pairing */
	std::string state_dir;         /* UTF-8; empty: %LOCALAPPDATA%\MuseGadget */
};

/* Called on the pairing's own thread. Nothing passed holds a secret. */
struct PairingCallbacks {
	/* Setup is open: the PC shows up in the Muse app's device list (its scan is by service, not by name). */
	std::function<void(std::string_view ble_name, int window_seconds)> on_open;
	/* One line per step: a phone started pairing, the app confirmed, checking with Muse, ... */
	std::function<void(std::string_view)> on_progress;
	/* Diagnostics, one line each (credentials as length and a SHA-256 prefix at most). */
	std::function<void(std::string_view)> on_log;
};

class Pairing {
public:
	/* Opens Bluetooth setup. Null, and the reason in *error, for an SDK token gadgets.muse.ai could not have issued,
	 * a stored pairing without options.force, or Bluetooth that can't serve setup (off, no LE peripheral role). */
	static std::unique_ptr<Pairing> Start(PairingOptions options, PairingCallbacks callbacks,
					      std::string *error = nullptr);

	/* Blocks until pairing ends. */
	PairingOutcome Wait();

	/* Closes setup and waits for it; Wait() then returns Stopped unless it had paired. Also what the destructor
	 * does. */
	void Stop();

	~Pairing();
	Pairing(const Pairing &) = delete;
	Pairing &operator=(const Pairing &) = delete;

private:
	struct Impl;
	explicit Pairing(std::unique_ptr<Impl> impl);
	std::unique_ptr<Impl> impl_;
};

/* What is stored, never the secrets themselves. */
struct StoredPairing {
	bool paired = false;
	std::string node_id;   /* the id the device tokens were issued for */
	int64_t saved_at = 0;  /* Unix seconds */
	std::string problem;   /* why a pairing file is there but can't be used, else empty */
};

StoredPairing GetStoredPairing(const std::string &state_dir = {});

/* Deletes the stored pairing (the identity stays, as on Linux). False, with the reason, if it is still there. */
bool ForgetPairing(std::string *error = nullptr, const std::string &state_dir = {});

/* The stored pairing as a Session config: node_id, noise_host, and the VM's id and bearer from the Muse API's VM list
 * (fetched now, over the network, with the stored device token; the VM setup named, else the account's default, else
 * the first). False, with the reason in *error, when not paired or the fetch fails (a refused token needs a new
 * pairing: refreshing it is not implemented). */
bool LoadSessionConfig(Config &config, std::string *error = nullptr, const std::string &state_dir = {});

/* An SDK token gadgets.muse.ai could have issued (config.py _SDK_TOKEN). */
bool IsValidSdkToken(std::string_view token);

} // namespace muse::gadget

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
	int64_t saved_at = 0;  /* Unix seconds: when the access token was issued (pairing or the last refresh) */
	int64_t refresh_due_at = 0;   /* saved_at + 3 h: the next connection after this refreshes it */
	int64_t expires_about = 0;    /* saved_at + 4 h: about when the Muse stops taking it */
	bool rotation_unfinished = false; /* a token refresh was cut short or unanswered; the next one settles it */
	std::string problem;   /* why a pairing file is there but can't be used, or why it went, else empty */
};

StoredPairing GetStoredPairing(const std::string &state_dir = {});

/* Deletes the stored pairing (the identity stays, as on Linux). False, with the reason, if it is still there. */
bool ForgetPairing(std::string *error = nullptr, const std::string &state_dir = {});

/* The stored pairing as a Session config: node_id, noise_host, and the VM's id and bearer from the Muse API's VM list
 * (fetched now, over the network, with the stored device token; the VM setup named, else the account's default, else
 * the first). The device token is refreshed first when it is 3 hours old, and once more when the API refuses it, as
 * the Linux service does; the rotated pair is stored before it is used. False, with the reason in *error, when not
 * paired, the pairing was revoked (pair again), or the fetch fails. */
bool LoadSessionConfig(Config &config, std::string *error = nullptr, const std::string &state_dir = {});

/* LoadSessionConfig as Callbacks::reload wants it: callbacks.reload = [](Config &c) { return ReloadSessionConfig(c); }
 * Kept when the network or the API failed (the link dials with what it has); Unpaired when the pairing is gone. */
Reload ReloadSessionConfig(Config &config, std::string *error = nullptr, const std::string &state_dir = {});

/* Rotates the device token now, whatever its age (the Linux service does it every 3 hours; LoadSessionConfig does it
 * when due). True with a line saying so in *message (fingerprints only); false with the reason. A refused refresh
 * token unpairs. The SDK token sent with it is MUSEGADGET_SDK_TOKEN, else the one pairing kept. */
bool RefreshDeviceToken(std::string *message = nullptr, const std::string &state_dir = {});

/* Asks the Muse API to start a suspended VM, as the Muse app and the Linux service do (muse_api.py wake_vm()), with
 * the stored device token: for Callbacks::on_unreachable. vm_id is Config::vm_id. Returns the HTTP status (200 also
 * for a VM that is already up; 0: no answer, the reason in *error). Never more than once every 30 s, and not for 10
 * minutes after a 401, 403 or 404 (service.py WAKE_INTERVAL_S, WAKE_REFUSED_INTERVAL_S); a 429 says to wait longer. */
int WakeVm(std::string_view vm_id, std::string *error = nullptr, const std::string &state_dir = {});

/* Taking over a pairing the Linux SDK made (`musegadget pair`, for example inside WSL, whose Bluetooth can pair where
 * Windows' can't advertise what the app needs). Its identity.json and pairing.json are read in place, never copied,
 * and stored as a pairing made here would have been. The Linux client must not run on that pairing afterwards: two
 * devices on one pairing would take each other's link and token refreshes. */
struct ImportOptions {
	std::string linux_state_dir; /* UTF-8: the Linux state directory, e.g. \\wsl.localhost\Ubuntu\root\mgstate */
	bool force = false;          /* replace a stored pairing */
	std::string state_dir;       /* UTF-8; empty: %LOCALAPPDATA%\MuseGadget */
	/* What was imported, one line each (credentials as length and a SHA-256 prefix at most). */
	std::function<void(std::string_view)> on_log;
};

/* False, with the reason in *error (never a secret), for a missing or invalid file, a pairing whose node id is not
 * the identity's, or a stored pairing without force. Nothing is checked over the network: LoadSessionConfig does. */
bool ImportLinuxPairing(const ImportOptions &options, std::string *error = nullptr);

/* An SDK token gadgets.muse.ai could have issued (config.py _SDK_TOKEN). */
bool IsValidSdkToken(std::string_view token);

} // namespace muse::gadget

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

/* The setup commands behind the GATT characteristics, ported from linux/src/musegadget/ble_setup.py
 * (SetupController). Independent of Bluetooth: a Transport takes framed notifications, so tests drive it in memory.
 * Writes come in one at a time (OnWrite, from one thread); provisioning runs on its own thread, and every send
 * happens under one lock so the record counters reach the phone in order. Internal. */
#pragma once

#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "pairing/framing.h"
#include "pairing/pairing_session.h"

namespace muse::gadget::setup {

/* The BLE side: the setup service's TX notifications and the link. */
class Transport {
public:
	virtual ~Transport() = default;
	/* Notifies each packet in order; returns once all are queued. */
	virtual void SendPackets(const std::vector<Bytes> &packets) = 0;
	/* The phone's ATT MTU. */
	virtual int Mtu() = 0;
	/* Ends the phone's link after delay_s, where the platform can. */
	virtual void Disconnect(double delay_s) = 0;
};

/* Whether the PC is online (ble_setup.py Network). */
class Network {
public:
	virtual ~Network() = default;
	virtual bool IsOnline() = 0;     /* may take a while: provisioning only */
	virtual bool CachedOnline() = 0; /* at once: get_device_info and wifi_scan */
	/* The one wifi_scan entry offered while online, a JSON object (network.py current_connection_entry()). */
	virtual std::string CurrentConnectionEntry() = 0;
};

/* What provision_v2 hands over. Secrets: never logged. */
struct Credentials {
	std::string access_token, refresh_token, username, api_url, api_url_v2, noise_host, preferred_vm_id;
	~Credentials();
};

class SetupController {
public:
	/* Persists through commit(save), which runs save under the pairing session's lock and is false when the session
	 * moved on or save failed. Returns "" on success, else the status the app is told (auth_failed, error_storage). */
	using Commit = std::function<bool(const std::function<bool()> &save)>;
	using Provision = std::function<std::string(const Credentials &, const Commit &)>;

	struct Options {
		PairingSession *pairing = nullptr;
		std::string node_id;  /* get_device_info's, the id a new pairing offers */
		std::string version;
		Transport *transport = nullptr;
		Network *network = nullptr;
		Provision provision;
		std::function<void()> on_complete;
		std::function<void(std::string_view)> log;
		std::function<void(std::string_view)> progress; /* a line per step, for the user */
		bool provision_inline = false; /* tests: provisioning on the calling thread */
	};

	explicit SetupController(Options options);
	~SetupController();

	void OnWrite(const Bytes &packet);
	void OnDisconnect();
	/* Waits for a provisioning in flight. */
	void Stop();

private:
	void HandleMessage(std::string_view raw, bool decrypted);
	std::string DeviceInfo();
	void HandleHello(const std::vector<json::Member> &command);
	void HandleRecord(const std::vector<json::Member> &envelope);
	void HandleClientFinished(const std::vector<json::Member> &command);
	void HandleProvision(const std::vector<json::Member> &command);
	void RunProvision(const Credentials &credentials, uint64_t generation);
	void SendStatus(std::string_view status, uint64_t generation = 0);
	void SendJson(const std::string &json, std::string_view type);
	void SendEncryptedJson(const std::string &json, std::string_view type);
	void SendLocked(const std::string &text);
	void Log(const std::string &line);
	void Progress(std::string_view line);

	Options o_;
	ChunkAssembler assembler_;
	std::mutex tx_mu_, state_mu_;
	bool plaintext_blocked_ = false;
	bool provisioning_ = false;
	std::thread provision_thread_;
};

/* provision_v2's preferred_vm_id when it is a VM id (1 to 64 printable ASCII, no space), else "". */
std::string PreferredVm(const std::vector<json::Member> &command);

} // namespace muse::gadget::setup

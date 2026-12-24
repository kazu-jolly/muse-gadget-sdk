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

#include "pairing/setup_controller.h"

#include <algorithm>
#include <array>
#include <memory>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "muse_server_hosts.h"

namespace muse::gadget::setup {

namespace {

constexpr std::array<std::string_view, 8> kSensitiveActions = {"provision", "provision_v2", "wifi_scan", "ota",
							       "device.ota", "unpair", "set_wifi", "set_auth"};
constexpr std::array<std::string_view, 4> kPlaintextStatuses = {
	"error_encryption_required", "error_pairing_invalid_hello", "error_pairing_unavailable", "error_pairing_decrypt"};
constexpr double kDisconnectAfterErrorS = 0.3;
constexpr size_t kVmIdMax = 64; /* the ESP32's DEVICE_KEY_VM_ID_MAX (ble_setup.py VM_ID_MAX) */

template <size_t N>
bool In(const std::array<std::string_view, N> &set, std::string_view v)
{
	return std::find(set.begin(), set.end(), v) != set.end();
}

std::string Text(const std::vector<json::Member> &m, std::string_view key)
{
	const json::Member *f = json::Find(m, key);
	std::string s;
	return f && json::DecodeString(f->raw, s) ? s : std::string();
}

bool IsString(const std::vector<json::Member> &m, std::string_view key)
{
	const json::Member *f = json::Find(m, key);
	std::string s;
	return f && json::DecodeString(f->raw, s);
}

void Wipe(std::string &s)
{
	SecureZeroMemory(s.data(), s.size());
	s.clear();
}

} // namespace

Credentials::~Credentials()
{
	Wipe(access_token);
	Wipe(refresh_token);
}

std::string PreferredVm(const std::vector<json::Member> &command)
{
	const json::Member *f = json::Find(command, "preferred_vm_id");
	if (!f || f->raw == "null" || f->raw == "\"\"")
		return {};
	std::string v;
	if (json::DecodeString(f->raw, v) && !v.empty() && v.size() <= kVmIdMax &&
	    std::all_of(v.begin(), v.end(), [](char c) { return c >= '!' && c <= '~'; }))
		return v;
	return {};
}

SetupController::SetupController(Options options) : o_(std::move(options)) {}

SetupController::~SetupController()
{
	Stop();
}

void SetupController::Stop()
{
	if (provision_thread_.joinable())
		provision_thread_.join();
}

void SetupController::Log(const std::string &line)
{
	if (o_.log)
		o_.log(line);
}

void SetupController::Progress(std::string_view line)
{
	if (o_.progress)
		o_.progress(line);
}

void SetupController::OnWrite(const Bytes &packet)
{
	if (auto message = assembler_.Feed(packet))
		HandleMessage(std::string_view(reinterpret_cast<const char *>(message->data()), message->size()), false);
}

void SetupController::OnDisconnect()
{
	Log("BLE client disconnected; clearing pairing session");
	Progress("the phone disconnected");
	assembler_.Reset();
	{
		std::lock_guard<std::mutex> lock(state_mu_);
		plaintext_blocked_ = false;
	}
	o_.pairing->Reset();
}

void SetupController::HandleMessage(std::string_view raw, bool decrypted)
{
	std::vector<json::Member> command;
	if (!json::ParseObject(raw, &command)) {
		if (!json::IsValid(raw))
			Log("invalid command JSON (" + std::to_string(raw.size()) + " bytes)");
		SendStatus("error_invalid_command");
		return;
	}
	const std::string action = Text(command, "action");
	Log("RX action: " + (action.empty() ? std::string("?") : action) + (decrypted ? " (encrypted)" : ""));
	bool blocked;
	{
		std::lock_guard<std::mutex> lock(state_mu_);
		blocked = plaintext_blocked_;
	}
	const bool sensitive = In(kSensitiveActions, action);

	if (!decrypted && action == "pairing_client_hello") {
		HandleHello(command);
	} else if (!decrypted && action == "pairing_encrypted") {
		HandleRecord(command);
	} else if (action == "get_device_info") {
		/* Public metadata, safe in plaintext at any point: apps re-read it when they restart a handshake. */
		SendJson(DeviceInfo(), "device_info");
	} else if (!decrypted && blocked) {
		Log("plaintext command ignored after pairing started: " + action);
	} else if (!decrypted && sensitive) {
		SendStatus("error_encryption_required");
	} else if (decrypted && action == "pairing_client_finished") {
		HandleClientFinished(command);
	} else if (decrypted && sensitive && !o_.pairing->Confirmed()) {
		SendStatus("error_pairing_confirm_required");
	} else if (decrypted && action == "wifi_scan") {
		const std::string networks = o_.network->CachedOnline() ? o_.network->CurrentConnectionEntry() : "";
		SendEncryptedJson("{\"type\":\"wifi_scan_result\",\"networks\":[" + networks + "]}", "wifi_scan_result");
	} else if (decrypted && action == "provision_v2") {
		HandleProvision(command);
	} else {
		SendStatus("error_unknown_action");
	}
}

std::string SetupController::DeviceInfo()
{
	return "{\"type\":\"device_info\",\"node_id\":" + json::Quote(o_.node_id) + ",\"version\":" +
	       json::Quote(o_.version) + "," + o_.pairing->DeviceInfoMembers() + ",\"build_sha\":\"\",\"network_ready\":" +
	       (o_.network->CachedOnline() ? "true" : "false") + "}";
}

void SetupController::HandleHello(const std::vector<json::Member> &command)
{
	std::string error;
	const auto ready = o_.pairing->HandleHello(command, &error);
	if (!ready) {
		SendStatus(error);
		return;
	}
	{
		std::lock_guard<std::mutex> lock(state_mu_);
		plaintext_blocked_ = true;
	}
	SendJson(*ready, "pairing_ready");
	Progress("a phone started pairing");
}

void SetupController::HandleRecord(const std::vector<json::Member> &envelope)
{
	auto plaintext = o_.pairing->Decrypt(envelope);
	if (!plaintext) {
		SendStatus(kErrorDecrypt);
		o_.transport->Disconnect(kDisconnectAfterErrorS);
		return;
	}
	HandleMessage(*plaintext, true);
	SecureZeroMemory(plaintext->data(), plaintext->size());
}

void SetupController::HandleClientFinished(const std::vector<json::Member> &command)
{
	const uint64_t generation = o_.pairing->HandleClientFinished(command);
	if (!generation) {
		SendStatus(kErrorDecrypt);
		o_.transport->Disconnect(kDisconnectAfterErrorS);
		return;
	}
	Log("pairing confirmed (app consent)");
	Progress("the Muse app confirmed pairing");
	SendStatus("pairing_confirmed", generation);
}

void SetupController::HandleProvision(const std::vector<json::Member> &command)
{
	if (!IsString(command, "ssid") || !IsString(command, "password") || Text(command, "access_token").empty() ||
	    Text(command, "refresh_token").empty() || Text(command, "token_type") != "device") {
		SendStatus("error_missing_credentials");
		return;
	}
	/* Setup may name the servers the device sends its credentials to; one not on the list refuses the whole
	 * command before any of it is applied. */
	if (!muse_server_api_allowed(Text(command, "api_url").c_str()) ||
	    !muse_server_api_allowed(Text(command, "api_url_v2").c_str()) ||
	    !muse_server_noise_allowed(Text(command, "noise_host").c_str())) {
		Log("setup named a server this client doesn't allow");
		SendStatus("error_invalid_host");
		return;
	}
	uint64_t generation = 0;
	const char *refusal = nullptr;
	{
		std::lock_guard<std::mutex> lock(state_mu_);
		if (provisioning_) {
			refusal = "error_operation_in_progress";
		} else {
			generation = o_.pairing->MarkProvisioning();
			refusal = generation ? nullptr : "error_pairing_confirm_required";
			provisioning_ = generation != 0;
		}
	}
	if (refusal) {
		SendStatus(refusal);
		return;
	}
	/* The Wi-Fi fields are dropped on purpose: this device only sets up when it is already online. */
	auto credentials = std::make_shared<Credentials>();
	credentials->access_token = Text(command, "access_token");
	credentials->refresh_token = Text(command, "refresh_token");
	credentials->username = Text(command, "username");
	credentials->api_url = Text(command, "api_url");
	credentials->api_url_v2 = Text(command, "api_url_v2");
	credentials->noise_host = Text(command, "noise_host");
	credentials->preferred_vm_id = PreferredVm(command);
	if (o_.provision_inline) {
		RunProvision(*credentials, generation);
		return;
	}
	Stop(); /* the previous provisioning has finished: provisioning_ was false */
	provision_thread_ = std::thread([this, credentials, generation] { RunProvision(*credentials, generation); });
}

void SetupController::RunProvision(const Credentials &credentials, uint64_t generation)
{
	SendStatus("wifi_connecting", generation);
	if (!o_.network->IsOnline()) {
		/* Stay in provisioning so the app can retry, as the firmware does. */
		o_.pairing->ExtendProvisioning(generation);
		SendStatus("wifi_failed", generation);
		Progress("this PC is offline; the app may try again");
	} else {
		SendStatus("wifi_connected", generation);
		const Commit commit = [this, generation](const std::function<bool()> &save) {
			return o_.pairing->CommitProvisioning(generation, save);
		};
		const std::string failed = o_.provision(credentials, commit);
		if (!failed.empty()) {
			Log("provisioning failed: " + failed);
			SendStatus(failed, generation);
			o_.transport->Disconnect(0.5);
		} else {
			SendStatus("auth_ok", generation);
			Log("setup complete");
			if (o_.on_complete)
				o_.on_complete();
		}
	}
	std::lock_guard<std::mutex> lock(state_mu_);
	provisioning_ = false;
}

void SetupController::SendStatus(std::string_view status, uint64_t generation)
{
	std::lock_guard<std::mutex> lock(tx_mu_);
	uint64_t counter = 0;
	if (auto envelope = o_.pairing->EncryptStatus(status, generation, &counter)) {
		SendLocked(*envelope);
		Log("TX status (encrypted #" + std::to_string(counter) + "): " + std::string(status));
		return;
	}
	bool blocked;
	{
		std::lock_guard<std::mutex> state(state_mu_);
		blocked = plaintext_blocked_;
	}
	if (generation || blocked || !In(kPlaintextStatuses, status)) {
		Log("TX status suppressed: " + std::string(status));
		return;
	}
	o_.transport->SendPackets({Bytes(status.begin(), status.end())});
	Log("TX status: " + std::string(status));
}

void SetupController::SendJson(const std::string &json, std::string_view type)
{
	std::lock_guard<std::mutex> lock(tx_mu_);
	SendLocked(json);
	Log("TX " + std::string(type));
}

void SetupController::SendEncryptedJson(const std::string &json, std::string_view type)
{
	std::lock_guard<std::mutex> lock(tx_mu_);
	uint64_t counter = 0;
	const auto envelope = o_.pairing->EncryptJson(json, 0, &counter);
	if (!envelope) {
		Log("TX " + std::string(type) + " suppressed: no session");
		return;
	}
	SendLocked(*envelope);
	Log("TX " + std::string(type) + " (encrypted #" + std::to_string(counter) + ")");
}

void SetupController::SendLocked(const std::string &text)
{
	const auto packets = EncodeChunks(Bytes(text.begin(), text.end()), o_.transport->Mtu());
	if (packets.empty()) {
		Log("TX dropped: " + std::to_string(text.size()) + " bytes need more than 255 chunks");
		return;
	}
	o_.transport->SendPackets(packets);
}

} // namespace muse::gadget::setup

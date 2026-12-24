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

#include "muse_gadget/pairing.h"

#include <chrono>
#include <condition_variable>
#include <ctime>
#include <deque>
#include <future>
#include <mutex>
#include <optional>
#include <thread>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>

#include "muse_server_hosts.h"
#include "pairing/ble_winrt.h"
#include "pairing/muse_api.h"
#include "pairing/setup_controller.h"
#include "pairing/store.h"
#include "pairing/token_keeper.h"

namespace muse::gadget {

namespace {

using Clock = std::chrono::steady_clock;
constexpr auto kShutdownDelay = std::chrono::milliseconds(1500); /* pair.py: time for the phone to read the last status */

bool StartsWith(std::string_view s, std::string_view prefix)
{
	return s.substr(0, prefix.size()) == prefix;
}

} // namespace

bool IsValidSdkToken(std::string_view t)
{
	constexpr std::string_view kLast = "AEIMQUYcgkosw048";
	if (t.size() != 48 || !StartsWith(t, "mgst_") || kLast.find(t.back()) == std::string_view::npos)
		return false;
	for (size_t i = 5; i < 47; i++) {
		const char c = t[i];
		if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'))
			return false;
	}
	return true;
}

struct Pairing::Impl {
	PairingOptions opt;
	PairingCallbacks cb;
	std::wstring dir;
	store::Identity ident;

	std::mutex mu;
	std::condition_variable cv;
	std::deque<std::optional<setup::Bytes>> inbox; /* a write, or nullopt for the phone leaving */
	bool stop = false, paired = false, done = false;
	Clock::time_point paired_at;
	PairingOutcome outcome = PairingOutcome::WindowClosed;
	std::thread worker;
	std::mutex join_mu; /* Stop() may come from a console handler and the destructor at once */

	void Log(std::string_view line)
	{
		if (cb.on_log)
			cb.on_log(line);
	}

	void Progress(std::string_view line)
	{
		if (cb.on_progress)
			cb.on_progress(line);
	}

	void Push(std::optional<setup::Bytes> item)
	{
		std::lock_guard<std::mutex> lock(mu);
		inbox.push_back(std::move(item));
		cv.notify_all();
	}

	/* pair.py _verify_and_save(): the device token must list a VM before the pairing is kept. */
	std::string Provision(const setup::Credentials &c, const setup::SetupController::Commit &commit)
	{
		Progress("checking the device token with Muse");
		store::PairingRecord rec;
		rec.api_url = StartsWith(c.api_url, "https://") ? c.api_url : "";
		rec.api_url_v2 = StartsWith(c.api_url_v2, "https://") ? c.api_url_v2 : "";
		const api::FetchResult r = api::FetchVms(c.access_token, api::ApiRoot(rec.api_url_v2));
		if (r.vms.empty()) {
			Log("device token check failed (HTTP " + std::to_string(r.status) + ", 0 VMs): " + r.problem);
			return "auth_failed";
		}
		rec.access_token = c.access_token;
		rec.refresh_token = c.refresh_token;
		rec.username = c.username;
		rec.noise_host = c.noise_host;
		rec.preferred_vm_id = c.preferred_vm_id;
		rec.node_id = ident.SetupNodeId(); /* the id get_device_info offered, which the tokens are for */
		rec.saved_at = static_cast<int64_t>(std::time(nullptr));
		if (!commit([&] {
			    store::OwnerLock lock(dir);
			    if (!lock.ok() || !store::SavePairing(dir, rec))
				    return false;
			    store::DropRotationRecords(dir); /* the last owner's (config.py save_pairing()) */
			    return true;
		    }))
			return "error_storage";
		/* Kept for token refreshes, across unpairing, as the Linux installer keeps it (config.py SDK_TOKEN_FILE). */
		if (!opt.sdk_token.empty() && !store::SaveSdkToken(dir, opt.sdk_token))
			Log("the SDK token couldn't be kept for token refreshes");
		Log("pairing saved: " + std::to_string(r.vms.size()) + " VMs, access token " + store::Fingerprint(c.access_token));
		return {};
	}

	void Run(std::promise<std::string> opened)
	{
		const HRESULT com = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
		auto network = setup::CreateWindowsNetwork();
		setup::PairingSession session(
			{ident.SetupNodeId(), ident.DeviceId(), ident.mac, opt.version, opt.sdk_token});
		setup::BleServer::Sink sink;
		sink.on_write = [this](const setup::Bytes &b) { Push(b); };
		sink.on_disconnect = [this] { Push(std::nullopt); };
		sink.log = [this](std::string_view l) { Log(l); };
		std::string error;
		auto server = setup::BleServer::Open(ident.BleName(), std::move(sink), &error);
		if (!server) {
			opened.set_value(error);
			if (SUCCEEDED(com))
				CoUninitialize();
			return;
		}
		setup::SetupController::Options o;
		o.pairing = &session;
		o.node_id = ident.SetupNodeId();
		o.version = opt.version;
		o.transport = server.get();
		o.network = network.get();
		o.provision = [this](const setup::Credentials &c, const setup::SetupController::Commit &commit) {
			return Provision(c, commit);
		};
		o.on_complete = [this] {
			std::lock_guard<std::mutex> lock(mu);
			paired = true;
			paired_at = Clock::now();
			cv.notify_all();
		};
		o.log = [this](std::string_view l) { Log(l); };
		o.progress = [this](std::string_view l) { Progress(l); };
		setup::SetupController controller(std::move(o));
		Log("SDK token: " + store::Fingerprint(opt.sdk_token));
		opened.set_value({});
		if (cb.on_open)
			cb.on_open(ident.BleName(), opt.window_seconds);

		const auto window_end = Clock::now() + std::chrono::seconds(opt.window_seconds);
		std::unique_lock<std::mutex> lock(mu);
		while (!stop) {
			const auto until = paired ? paired_at + kShutdownDelay : window_end;
			if (Clock::now() >= until)
				break;
			if (inbox.empty()) {
				cv.wait_until(lock, until);
				continue;
			}
			auto item = std::move(inbox.front());
			inbox.pop_front();
			lock.unlock();
			if (item)
				controller.OnWrite(*item);
			else
				controller.OnDisconnect();
			lock.lock();
		}
		lock.unlock();
		controller.Stop();
		server->Close();
		lock.lock();
		outcome = paired ? PairingOutcome::Paired : stop ? PairingOutcome::Stopped : PairingOutcome::WindowClosed;
		done = true;
		cv.notify_all();
		lock.unlock();
		server.reset();
		if (SUCCEEDED(com))
			CoUninitialize();
	}
};

std::unique_ptr<Pairing> Pairing::Start(PairingOptions options, PairingCallbacks callbacks, std::string *error)
{
	std::string sink;
	std::string &err = error ? *error : sink;
	if (!options.sdk_token.empty() && !IsValidSdkToken(options.sdk_token)) {
		err = "the SDK token is not valid; copy it again from gadgets.muse.ai";
		return nullptr;
	}
	if (options.window_seconds <= 0) {
		err = "window_seconds must be positive";
		return nullptr;
	}
	auto impl = std::make_unique<Impl>();
	impl->dir = store::StateDir(options.state_dir);
	if (impl->dir.empty()) {
		err = "can't create the state directory";
		return nullptr;
	}
	if (!options.force && store::LoadPairing(impl->dir)) {
		err = "already paired: forget the pairing first, or pair with force";
		return nullptr;
	}
	auto ident = store::LoadOrCreateIdentity(impl->dir);
	if (!ident) {
		err = "can't read or create this PC's identity in the state directory";
		return nullptr;
	}
	impl->ident = *ident;
	impl->opt = std::move(options);
	impl->cb = std::move(callbacks);
	std::promise<std::string> opened;
	auto result = opened.get_future();
	Impl *raw = impl.get();
	impl->worker = std::thread([raw, p = std::move(opened)]() mutable { raw->Run(std::move(p)); });
	err = result.get();
	if (!err.empty()) {
		impl->worker.join();
		return nullptr;
	}
	return std::unique_ptr<Pairing>(new Pairing(std::move(impl)));
}

Pairing::Pairing(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

Pairing::~Pairing()
{
	Stop();
}

PairingOutcome Pairing::Wait()
{
	std::unique_lock<std::mutex> lock(impl_->mu);
	impl_->cv.wait(lock, [this] { return impl_->done; });
	return impl_->outcome;
}

void Pairing::Stop()
{
	{
		std::lock_guard<std::mutex> lock(impl_->mu);
		impl_->stop = true;
		impl_->cv.notify_all();
	}
	std::lock_guard<std::mutex> lock(impl_->join_mu);
	if (impl_->worker.joinable())
		impl_->worker.join();
}

StoredPairing GetStoredPairing(const std::string &state_dir)
{
	StoredPairing s;
	const std::wstring dir = store::StateDir(state_dir);
	bool missing = false;
	const auto rec = dir.empty() ? std::nullopt : store::LoadPairing(dir, &missing);
	if (rec) {
		s.paired = true;
		s.node_id = rec->node_id;
		s.saved_at = rec->saved_at;
		s.refresh_due_at = rec->saved_at + tokens::kRefreshAgeS;
		s.expires_about = rec->saved_at + tokens::kTokenLifetimeS;
		s.rotation_unfinished = store::RotationPending(dir);
	} else if (dir.empty()) {
		s.problem = "can't open the state directory";
	} else if (!missing) {
		s.problem = "the stored pairing can't be read (another Windows user's, or damaged): pair again";
	} else if (store::PairingHeld(dir)) {
		s.problem = "Muse refused the device token after a token refresh was cut short: pair again";
	}
	return s;
}

bool ForgetPairing(std::string *error, const std::string &state_dir)
{
	const std::wstring dir = store::StateDir(state_dir);
	if (!dir.empty()) {
		store::OwnerLock lock(dir);
		if (lock.ok() && store::ErasePairing(dir)) {
			store::DropRotationRecords(dir);
			return true;
		}
	}
	if (error)
		*error = "can't delete the stored pairing";
	return false;
}

Reload ReloadSessionConfig(Config &config, std::string *error, const std::string &state_dir)
{
	std::string sink;
	std::string &err = error ? *error : sink;
	tokens::Keeper *keeper = tokens::ProcessKeeper(state_dir);
	if (!keeper) {
		err = "can't open the state directory";
		return Reload::Kept;
	}
	return keeper->LoadConfig(config, &err);
}

bool LoadSessionConfig(Config &config, std::string *error, const std::string &state_dir)
{
	return ReloadSessionConfig(config, error, state_dir) == Reload::Updated;
}

bool RefreshDeviceToken(std::string *message, const std::string &state_dir)
{
	std::string sink;
	std::string &msg = message ? *message : sink;
	tokens::Keeper *keeper = tokens::ProcessKeeper(state_dir);
	if (!keeper) {
		msg = "can't open the state directory";
		return false;
	}
	return keeper->RefreshNow(&msg);
}

int WakeVm(std::string_view vm_id, std::string *error, const std::string &state_dir)
{
	std::string sink;
	std::string &err = error ? *error : sink;
	const std::wstring dir = store::StateDir(state_dir);
	const auto rec = dir.empty() ? std::nullopt : store::LoadPairing(dir);
	if (!rec) {
		err = "not paired: run muse_pair first";
		return 0;
	}
	if (vm_id.empty()) {
		err = "no VM id";
		return 0;
	}
	const api::WakeResult r = api::WakeVm(rec->access_token, vm_id, api::ApiRoot(rec->api_url_v2));
	err = r.problem;
	return r.status;
}

} // namespace muse::gadget

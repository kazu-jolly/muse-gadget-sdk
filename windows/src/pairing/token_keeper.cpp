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

#include "pairing/token_keeper.h"

#include <chrono>
#include <cstdlib>
#include <ctime>
#include <map>
#include <memory>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "muse_server_hosts.h"

namespace muse::gadget::tokens {

namespace {

constexpr int64_t kLongAgo = INT64_MIN / 4;

void Say(const Log &log, std::string_view line)
{
	if (log)
		log(line);
}

/* service.py compares the whole saved pairing; the fields a rotation or a new pairing changes are enough here. */
bool Same(const store::PairingRecord &a, const store::PairingRecord &b)
{
	return a.access_token == b.access_token && a.refresh_token == b.refresh_token && a.node_id == b.node_id &&
	       a.saved_at == b.saved_at;
}

} // namespace

Api RealApi()
{
	Api a;
	a.fetch_vms = [](std::string_view token, std::string_view root) { return api::FetchVms(token, root); };
	a.refresh = [](std::string_view refresh, std::string_view device_id, std::string_view root,
		       std::string_view sdk_token) { return api::RefreshDeviceToken(refresh, device_id, root, sdk_token); };
	a.now = [] { return static_cast<int64_t>(std::time(nullptr)); };
	a.monotonic_ms = [] {
		return static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
						std::chrono::steady_clock::now().time_since_epoch())
						.count());
	};
	return a;
}

Rotation RotateTokens(const std::wstring &dir, const store::PairingRecord &pairing, const Api &api,
		      std::string_view sdk_token, store::PairingRecord *rotated, const Log &log)
{
	store::OwnerLock lock(dir);
	if (!lock.ok()) {
		Say(log, "token rotation not started: the state directory can't be locked");
		return Rotation::NotUsed;
	}
	const auto saved = store::LoadPairing(dir);
	if (!saved || !Same(*saved, pairing))
		return Rotation::Replaced;
	const bool cut_before = store::RotationJournaled(dir, pairing.refresh_token);
	if (!cut_before && !store::BeginRotation(dir, pairing.refresh_token)) {
		Say(log, "token rotation not started: its journal can't be saved");
		return Rotation::NotUsed;
	}
	Say(log, "rotating the device token: refresh token " + store::Fingerprint(pairing.refresh_token) +
			 (sdk_token.empty() ? ", no SDK token" : ", with the SDK token") +
			 (cut_before ? " (an earlier rotation of it was cut short)" : ""));
	const api::RefreshResult r =
	    api.refresh(pairing.refresh_token, pairing.node_id, api::ApiRoot(pairing.api_url_v2), sdk_token);
	if (r.status == 200) {
		store::PairingRecord next = pairing;
		next.access_token = r.access_token;
		next.refresh_token = r.refresh_token;
		next.saved_at = api.now();
		if (!store::SavePairing(dir, next)) {
			/* The journal stays: the token this pairing still has may now be one behind. */
			Say(log, "rotated device token not saved; the saved pair is the one before");
			return Rotation::Unanswered;
		}
		store::EndRotation(dir);
		Say(log, "device token rotated: access token " + store::Fingerprint(next.access_token));
		if (rotated)
			*rotated = next;
		return Rotation::Saved;
	}
	const std::string status = r.status == api::kNotSent ? "not sent" : r.status == api::kNoAnswer ? "no answer"
												     : "HTTP " + std::to_string(r.status);
	if (r.status == 401) {
		if (cut_before) {
			store::HoldPairing(dir, pairing.node_id, api.now());
			Say(log, "the Muse refused the device token after a token rotation was cut short; the pairing is set "
				 "aside: pair again");
			return Rotation::RefusedAfterCut;
		}
		store::ErasePairing(dir);
		store::DropRotationRecords(dir);
		Say(log, "token refresh rejected: pairing revoked, pair again");
		return Rotation::Refused;
	}
	if (api::MayHaveRotated(r.status)) {
		Say(log, "token rotation had no answer the device could keep (" + status + "); its token goes again later");
		return Rotation::Unanswered;
	}
	if (!cut_before)
		store::EndRotation(dir); /* only this attempt journalled it, and it provably didn't use the token */
	Say(log, "token refresh failed (" + status + (r.problem.empty() ? "" : ", " + r.problem) + ")");
	return Rotation::NotUsed;
}

Keeper::Keeper(std::wstring dir, Api api, std::string sdk_token)
    : dir_(std::move(dir)), api_(std::move(api)), sdk_token_(std::move(sdk_token)), last_attempt_ms_(kLongAgo),
      unanswered_at_ms_(kLongAgo)
{
}

std::optional<store::PairingRecord> Keeper::MaybeRefresh(const store::PairingRecord &pairing, bool force,
							 bool *unpaired, std::string *why, const Log &log)
{
	*unpaired = false;
	if (!force && pairing.saved_at > api_.now() - kRefreshAgeS)
		return pairing;
	std::lock_guard<std::mutex> lock(mu_);
	const int64_t now = api_.monotonic_ms();
	if (!force && now - last_attempt_ms_ < kRetryS * 1000)
		return pairing;
	if (!unanswered_.empty() && unanswered_ == store::TokenHash(pairing.refresh_token) &&
	    now - unanswered_at_ms_ < kRetryS * 1000) {
		/* Sent again now, a rotation the API took but whose answer was lost would take the last one it allows. */
		*why = "a token refresh had no answer; it goes again 5 minutes later";
		if (force)
			return std::nullopt;
		return pairing;
	}
	last_attempt_ms_ = now;
	store::PairingRecord rotated;
	switch (RotateTokens(dir_, pairing, api_, sdk_token_, &rotated, log)) {
	case Rotation::Saved:
		unanswered_.clear();
		return rotated;
	case Rotation::Unanswered:
		unanswered_ = store::TokenHash(pairing.refresh_token);
		unanswered_at_ms_ = now;
		*why = "the token refresh had no answer; it goes again 5 minutes later";
		if (force)
			return std::nullopt;
		return pairing;
	case Rotation::RefusedAfterCut:
		*unpaired = true;
		*why = "Muse refused the device token after a token rotation was cut short: pair again";
		return std::nullopt;
	case Rotation::Refused:
		*unpaired = true;
		*why = "Muse refused the refresh token (pairing revoked): pair again";
		return std::nullopt;
	case Rotation::Replaced:
		/* Another process rotated or replaced it meanwhile (service.py reads the one there is now). */
		if (auto current = store::LoadPairing(dir_))
			return current;
		*unpaired = true;
		*why = "the pairing was removed meanwhile";
		return std::nullopt;
	case Rotation::NotUsed:
		break;
	}
	*why = "the token refresh failed; it goes again later";
	if (force)
		return std::nullopt; /* not used: keep using the current token while it still works */
	return pairing;
}

Reload Keeper::LoadConfig(Config &config, std::string *error, const Log &log)
{
	bool missing = false;
	const auto stored = store::LoadPairing(dir_, &missing);
	if (!stored) {
		*error = store::PairingHeld(dir_)
			     ? "Muse refused the device token after a token rotation was cut short: pair again"
			     : missing ? "not paired: run muse_pair first"
				       : "the stored pairing can't be read: pair again";
		return Reload::Unpaired;
	}
	bool unpaired = false;
	auto pairing = MaybeRefresh(*stored, false, &unpaired, error, log);
	if (!pairing)
		return unpaired ? Reload::Unpaired : Reload::Kept;
	const std::string root = api::ApiRoot(pairing->api_url_v2);
	api::FetchResult r = api_.fetch_vms(pairing->access_token, root);
	if (r.status == 401) {
		Say(log, "device token rejected by the API; refreshing");
		pairing = MaybeRefresh(*pairing, true, &unpaired, error, log);
		if (!pairing)
			return unpaired ? Reload::Unpaired : Reload::Kept;
		r = api_.fetch_vms(pairing->access_token, root); /* one more, with the first refreshed token */
		if (r.status == 401) {
			*error = "Muse refused the refreshed device token too; trying again later";
			return Reload::Kept;
		}
	}
	const api::Vm *vm = api::SelectVm(r.vms, pairing->preferred_vm_id);
	if (!vm) {
		*error = "couldn't fetch the VM list (" + r.problem + ")";
		return Reload::Kept;
	}
	const std::string vm_id = api::VmSessionId(*vm);
	if (vm_id.empty()) {
		*error = "the VM list names no VM id";
		return Reload::Kept;
	}
	config.vm_id = vm_id;
	config.vm_auth_token = vm->vm_auth_token;
	config.node_id = pairing->node_id;
	if (!pairing->noise_host.empty() && muse_server_noise_allowed(pairing->noise_host.c_str()))
		config.noise_host = pairing->noise_host;
	return Reload::Updated;
}

bool Keeper::RefreshNow(std::string *message, const Log &log)
{
	bool missing = false;
	const auto stored = store::LoadPairing(dir_, &missing);
	if (!stored) {
		*message = missing ? "not paired" : "the stored pairing can't be read";
		return false;
	}
	bool unpaired = false;
	const auto rotated = MaybeRefresh(*stored, true, &unpaired, message, log);
	if (!rotated)
		return false;
	*message = "device token rotated: access token " + store::Fingerprint(rotated->access_token) +
		   ", refresh token " + store::Fingerprint(rotated->refresh_token);
	return true;
}

std::string SdkTokenFor(const std::wstring &dir)
{
	std::string token;
	char *env = nullptr;
	size_t len = 0;
	if (_dupenv_s(&env, &len, "MUSEGADGET_SDK_TOKEN") == 0 && env) {
		token = env;
		SecureZeroMemory(env, len);
		free(env);
	}
	const char *ws = " \t\r\n";
	const size_t a = token.find_first_not_of(ws), b = token.find_last_not_of(ws);
	token = a == std::string::npos ? std::string() : token.substr(a, b - a + 1);
	if (token.empty())
		token = store::LoadSdkToken(dir);
	if (!token.empty() && !IsValidSdkToken(token)) {
		SecureZeroMemory(token.data(), token.size());
		token.clear(); /* cli.py: "running without an SDK token" */
	}
	return token;
}

Keeper *ProcessKeeper(const std::string &state_dir)
{
	static std::mutex mu;
	static std::map<std::wstring, std::unique_ptr<Keeper>> keepers;
	const std::wstring dir = store::StateDir(state_dir);
	if (dir.empty())
		return nullptr;
	std::lock_guard<std::mutex> lock(mu);
	auto &k = keepers[dir];
	if (!k)
		k = std::make_unique<Keeper>(dir, RealApi(), SdkTokenFor(dir));
	return k.get();
}

} // namespace muse::gadget::tokens

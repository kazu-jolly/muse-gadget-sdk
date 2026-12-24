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

/* Device token rotation, as linux/src/musegadget/service.py rotate_tokens() and Service._maybe_refresh(): the access
 * token is rotated with the refresh token once it is 3 hours old, or at once when the API refuses it. The server takes
 * each refresh token once, plus the one just before it, so a rotation whose answer is lost costs that one slack:
 * - the rotation is journalled (store::BeginRotation) before its request goes, and a rotation that can't journal
 *   doesn't start;
 * - the rotated pair is saved (DPAPI, flushed, moved into place write-through) before anything uses it, and only then
 *   the journal goes; a pair that can't be saved leaves the journal;
 * - a refresh that may have reached the API without an answer kept goes again only 5 minutes later (or in a new
 *   process), even for a refused access token;
 * - a 401 unpairs: with a note (store::HoldPairing) when the journal names that refresh token, else as a revocation.
 * The owner lock is held for the whole rotation, so two processes never rotate one pairing at once. Internal. */
#pragma once

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include "muse_gadget/pairing.h"
#include "pairing/muse_api.h"
#include "pairing/store.h"

namespace muse::gadget::tokens {

inline constexpr int64_t kRefreshAgeS = 3 * 3600;    /* service.py TOKEN_REFRESH_AGE_S */
inline constexpr int64_t kRetryS = 300;              /* service.py TOKEN_RETRY_S */
inline constexpr int64_t kTokenLifetimeS = 4 * 3600; /* "device access tokens live about 4 hours" */

/* What the keeper calls: the real API and clocks, or a test's. */
struct Api {
	std::function<api::FetchResult(std::string_view access_token, std::string_view root)> fetch_vms;
	std::function<api::RefreshResult(std::string_view refresh_token, std::string_view device_id, std::string_view root,
					 std::string_view sdk_token)>
	    refresh;
	std::function<int64_t()> now;          /* Unix seconds */
	std::function<int64_t()> monotonic_ms; /* for the retry holds */
};

Api RealApi();

/* How a rotation ended (service.py Rotation). */
enum class Rotation {
	Saved,           /* the rotated pair is saved */
	Refused,         /* 401, and no earlier rotation of that token was cut short: unpaired */
	RefusedAfterCut, /* 401 after a rotation of that token was cut short or unanswered: unpaired, with a note */
	NotUsed,         /* the API never used the token: it can go again */
	Unanswered,      /* the API may have rotated the pair with no answer kept: it goes again only later */
	Replaced,        /* the stored pairing changed meanwhile: nothing was saved */
};

using Log = std::function<void(std::string_view)>;

/* service.py rotate_tokens(), blocking, under the owner lock. *rotated gets the saved pair on Saved. */
Rotation RotateTokens(const std::wstring &dir, const store::PairingRecord &pairing, const Api &api,
		      std::string_view sdk_token, store::PairingRecord *rotated, const Log &log);

/* One per state directory and process: the Linux Service's refresh memory (the last attempt, the last unanswered
 * refresh token) and the steps of its connect loop up to the VM choice. */
class Keeper {
public:
	Keeper(std::wstring dir, Api api, std::string sdk_token);

	/* service.py _maybe_refresh(): the pairing to use, rotated first when due (or force). nullopt when a due refresh
	 * failed and the old token should not be used yet; *unpaired then says whether the pairing is gone. */
	std::optional<store::PairingRecord> MaybeRefresh(const store::PairingRecord &pairing, bool force, bool *unpaired,
							 std::string *why, const Log &log = {});

	/* The stored pairing as a Session config: load, refresh when due, fetch the VM list (on a 401: one forced
	 * refresh and one more fetch, as service.py does), pick the VM. */
	Reload LoadConfig(Config &config, std::string *error, const Log &log = {});

	/* A refresh now, whatever the token's age (muse_pair --refresh). */
	bool RefreshNow(std::string *message, const Log &log = {});

private:
	std::wstring dir_;
	Api api_;
	std::string sdk_token_;
	std::mutex mu_; /* one rotation at a time in this process, and the memory below */
	int64_t last_attempt_ms_;
	std::string unanswered_; /* store::TokenHash of a refresh token that may have reached the API unanswered */
	int64_t unanswered_at_ms_;
};

/* The process's keeper for a state directory (UTF-8; empty: the default), with the real API and the SDK token from
 * MUSEGADGET_SDK_TOKEN, else the one kept in the state directory. nullptr when the directory can't be made. */
Keeper *ProcessKeeper(const std::string &state_dir);

/* MUSEGADGET_SDK_TOKEN, else the state directory's copy; "" for none or one gadgets.muse.ai could not have issued. */
std::string SdkTokenFor(const std::wstring &dir);

} // namespace muse::gadget::tokens

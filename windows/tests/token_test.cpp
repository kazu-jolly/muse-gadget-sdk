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

/* Device token rotation offline: the keeper (src/pairing/token_keeper.*) against a fake Muse API in a temporary DPAPI
 * state directory, and the link's reload on a refused upgrade through the session's test seam. No network. */

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "muse_gadget/pairing.h"
#include "muse_gadget/session.h"
#include "pairing/muse_api.h"
#include "pairing/store.h"
#include "pairing/token_keeper.h"
#include "session_internal.h"

namespace mg = muse::gadget;
namespace api = muse::gadget::api;
namespace store = muse::gadget::store;
namespace tokens = muse::gadget::tokens;

static int failures;

#define CHECK(c) \
	do { \
		if (!(c)) { \
			std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
			failures++; \
		} \
	} while (0)

namespace {

constexpr const char *kNode = "gadget-0a1b2c";
constexpr const char *kSdk = "mgst_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/* The Muse API as far as rotation goes: it takes the current refresh token or the one just before it, and each
 * refresh it takes rotates the pair. fetch_vms takes only the current access token. */
struct FakeMuse {
	enum class Mode { Answer, DropAnswer, NotSent, ServerError } mode = Mode::Answer;
	std::string refresh = "hatch_refresh:r0", previous, access = "hatch_access:a0";
	int issued = 0, refresh_calls = 0, fetch_calls = 0;
	std::string last_device, last_sdk, last_fetch_token;
	int64_t wall = 1800000000, mono = 1000000;

	tokens::Api MakeApi()
	{
		tokens::Api a;
		a.refresh = [this](std::string_view r, std::string_view device, std::string_view, std::string_view sdk) {
			return Refresh(r, device, sdk);
		};
		a.fetch_vms = [this](std::string_view token, std::string_view) { return Fetch(token); };
		a.now = [this] { return wall; };
		a.monotonic_ms = [this] { return mono; };
		return a;
	}

	api::RefreshResult Refresh(std::string_view r, std::string_view device, std::string_view sdk)
	{
		refresh_calls++;
		last_device = device;
		last_sdk = sdk;
		api::RefreshResult out;
		if (mode == Mode::NotSent) {
			out.status = api::kNotSent;
			return out;
		}
		if (mode == Mode::ServerError) {
			out.status = 503;
			return out;
		}
		if (r != refresh && (previous.empty() || r != previous)) {
			out.status = 401;
			return out;
		}
		issued++;
		previous = refresh;
		refresh = "hatch_refresh:r" + std::to_string(issued);
		access = "hatch_access:a" + std::to_string(issued);
		if (mode == Mode::DropAnswer) {
			out.status = api::kNoAnswer;
			return out;
		}
		out.status = 200;
		out.access_token = access;
		out.refresh_token = refresh;
		return out;
	}

	api::FetchResult Fetch(std::string_view token)
	{
		fetch_calls++;
		last_fetch_token = token;
		api::FetchResult f;
		if (token != access) {
			f.status = 401;
			f.problem = "HTTP 401";
			return f;
		}
		f.status = 200;
		f.vms = api::ParseVmList(R"({"vm_list":[{"vm_ws_url":"wss://vm-1.example/","vm_auth_token":"bearer-)" +
					     std::to_string(issued) + R"(","vm_id":"vm-1","default":true}]})",
					 &f.problem);
		return f;
	}
};

struct TempState {
	std::string narrow;
	std::wstring dir;

	explicit TempState(const char *name)
	{
		wchar_t tmp[MAX_PATH];
		GetTempPathW(MAX_PATH, tmp);
		const std::wstring w = std::wstring(tmp) + L"muse_token_test_" + std::to_wstring(GetCurrentProcessId()) +
				       L"_" + std::wstring(name, name + strlen(name));
		char buf[MAX_PATH * 3];
		WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, buf, sizeof buf, nullptr, nullptr);
		narrow = buf;
		dir = store::StateDir(narrow);
	}

	~TempState()
	{
		WIN32_FIND_DATAW f;
		HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &f);
		if (h != INVALID_HANDLE_VALUE) {
			do {
				const std::wstring p = dir + L"\\" + f.cFileName;
				if (f.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
					RemoveDirectoryW(p.c_str());
				else
					DeleteFileW(p.c_str());
			} while (FindNextFileW(h, &f));
			FindClose(h);
		}
		RemoveDirectoryW(dir.c_str());
	}

	void Pair(const FakeMuse &muse, int64_t saved_at)
	{
		store::PairingRecord r;
		r.access_token = muse.access;
		r.refresh_token = muse.refresh;
		r.node_id = kNode;
		r.saved_at = saved_at;
		CHECK(store::SavePairing(dir, r));
	}
};

/* Due (over 3 h old): rotated, saved, then used for the VM list; the journal is gone. */
void test_rotate_saved_then_used()
{
	TempState st("saved");
	FakeMuse muse;
	st.Pair(muse, muse.wall - tokens::kRefreshAgeS - 1);
	tokens::Keeper keeper(st.dir, muse.MakeApi(), kSdk);
	mg::Config c;
	std::string err;
	CHECK(keeper.LoadConfig(c, &err) == mg::Reload::Updated);
	CHECK(muse.refresh_calls == 1 && muse.last_device == kNode && muse.last_sdk == kSdk);
	const auto saved = store::LoadPairing(st.dir);
	CHECK(saved && saved->access_token == "hatch_access:a1" && saved->refresh_token == "hatch_refresh:r1");
	CHECK(saved && saved->saved_at == muse.wall);
	CHECK(muse.last_fetch_token == "hatch_access:a1");
	CHECK(c.vm_id == "vm-1" && c.vm_auth_token == "bearer-1" && c.node_id == kNode);
	CHECK(!store::RotationPending(st.dir));
}

/* Under 3 h: no refresh; past it: one. A refresh that failed without reaching the API waits 5 minutes. */
void test_schedule()
{
	TempState st("schedule");
	FakeMuse muse;
	st.Pair(muse, muse.wall - tokens::kRefreshAgeS + 60);
	tokens::Keeper keeper(st.dir, muse.MakeApi(), "");
	mg::Config c;
	std::string err;
	CHECK(keeper.LoadConfig(c, &err) == mg::Reload::Updated && muse.refresh_calls == 0);
	muse.wall += 61;
	muse.mode = FakeMuse::Mode::NotSent;
	CHECK(keeper.LoadConfig(c, &err) == mg::Reload::Updated); /* not used: the current token still works */
	CHECK(muse.refresh_calls == 1 && muse.last_sdk.empty() && !store::RotationPending(st.dir));
	muse.mono += (tokens::kRetryS - 1) * 1000;
	CHECK(keeper.LoadConfig(c, &err) == mg::Reload::Updated && muse.refresh_calls == 1);
	muse.mono += 2000;
	muse.mode = FakeMuse::Mode::Answer;
	CHECK(keeper.LoadConfig(c, &err) == mg::Reload::Updated && muse.refresh_calls == 2);
	const auto saved = store::LoadPairing(st.dir);
	CHECK(saved && saved->refresh_token == "hatch_refresh:r1");
	/* Fresh again: none for the next 3 hours. */
	muse.wall += tokens::kRefreshAgeS - 1;
	muse.mono += tokens::kRetryS * 1000 * 10;
	CHECK(keeper.LoadConfig(c, &err) == mg::Reload::Updated && muse.refresh_calls == 2);
}

/* The API refuses a fresh-looking access token: one forced refresh, then the VM list with the new one. */
void test_fetch_401_refreshes_once()
{
	TempState st("fetch401");
	FakeMuse muse;
	st.Pair(muse, muse.wall);
	muse.access = "hatch_access:revoked-elsewhere";
	tokens::Keeper keeper(st.dir, muse.MakeApi(), "");
	mg::Config c;
	std::string err;
	CHECK(keeper.LoadConfig(c, &err) == mg::Reload::Updated);
	CHECK(muse.refresh_calls == 1 && muse.fetch_calls == 2 && c.vm_auth_token == "bearer-1");
}

/* A rotation the API took but whose answer was lost, then a new process: the old refresh token (one behind) goes
 * again, is taken, and the pair is saved. Meanwhile nothing sends it twice in a row. */
void test_answer_lost_then_recovered()
{
	TempState st("lost");
	FakeMuse muse;
	st.Pair(muse, muse.wall - tokens::kRefreshAgeS - 1);
	{
		tokens::Keeper keeper(st.dir, muse.MakeApi(), "");
		muse.mode = FakeMuse::Mode::DropAnswer;
		mg::Config c;
		std::string err;
		/* Unanswered: the old access token is refused, and the forced refresh is held off. */
		CHECK(keeper.LoadConfig(c, &err) == mg::Reload::Kept);
		CHECK(muse.refresh_calls == 1 && store::RotationPending(st.dir));
		const auto saved = store::LoadPairing(st.dir);
		CHECK(saved && saved->refresh_token == "hatch_refresh:r0"); /* the pair before, whole */
		bool unpaired = false;
		CHECK(!keeper.MaybeRefresh(*saved, true, &unpaired, &err) && !unpaired && muse.refresh_calls == 1);
	}
	muse.mode = FakeMuse::Mode::Answer;
	tokens::Keeper next(st.dir, muse.MakeApi(), ""); /* the next start */
	mg::Config c;
	std::string err;
	CHECK(next.LoadConfig(c, &err) == mg::Reload::Updated);
	CHECK(muse.refresh_calls == 2 && !store::RotationPending(st.dir));
	const auto saved = store::LoadPairing(st.dir);
	CHECK(saved && saved->refresh_token == muse.refresh && c.vm_auth_token == "bearer-2");
}

/* The rotated pair can't be saved (as if the process died before the write): the old pair and the journal stay,
 * and the next attempt recovers with the one-behind token. */
void test_save_fails()
{
	TempState st("savefail");
	FakeMuse muse;
	st.Pair(muse, muse.wall - tokens::kRefreshAgeS - 1);
	const std::wstring blocker = st.dir + L"\\pairing.dat.tmp";
	CHECK(CreateDirectoryW(blocker.c_str(), nullptr));
	{
		const auto before = store::LoadPairing(st.dir);
		store::PairingRecord rotated;
		CHECK(before && tokens::RotateTokens(st.dir, *before, muse.MakeApi(), "", &rotated, {}) ==
				    tokens::Rotation::Unanswered);
		CHECK(store::RotationPending(st.dir));
		const auto after = store::LoadPairing(st.dir);
		CHECK(after && after->refresh_token == "hatch_refresh:r0" && after->access_token == "hatch_access:a0");
	}
	RemoveDirectoryW(blocker.c_str());
	tokens::Keeper next(st.dir, muse.MakeApi(), "");
	mg::Config c;
	std::string err;
	CHECK(next.LoadConfig(c, &err) == mg::Reload::Updated && !store::RotationPending(st.dir));
}

/* Refused with no rotation cut short: a revocation, the pairing goes. Refused after one was cut short: it goes too,
 * with a note GetStoredPairing reports. Either way the app is told to pair again. */
void test_refused()
{
	{
		TempState st("revoked");
		FakeMuse muse;
		st.Pair(muse, muse.wall - tokens::kRefreshAgeS - 1);
		muse.refresh = "hatch_refresh:other";
		muse.access = "hatch_access:other";
		tokens::Keeper keeper(st.dir, muse.MakeApi(), "");
		mg::Config c;
		std::string err;
		CHECK(keeper.LoadConfig(c, &err) == mg::Reload::Unpaired && err.find("pair again") != std::string::npos);
		bool missing = false;
		CHECK(!store::LoadPairing(st.dir, &missing) && missing && !store::PairingHeld(st.dir));
		CHECK(!mg::GetStoredPairing(st.narrow).paired && mg::GetStoredPairing(st.narrow).problem.empty());
		CHECK(keeper.LoadConfig(c, &err) == mg::Reload::Unpaired);
	}
	{
		TempState st("held");
		FakeMuse muse;
		st.Pair(muse, muse.wall - tokens::kRefreshAgeS - 1);
		CHECK(store::BeginRotation(st.dir, muse.refresh)); /* a rotation that died before its answer */
		muse.refresh = "hatch_refresh:two-ahead";
		tokens::Keeper keeper(st.dir, muse.MakeApi(), "");
		mg::Config c;
		std::string err;
		CHECK(keeper.LoadConfig(c, &err) == mg::Reload::Unpaired);
		CHECK(store::PairingHeld(st.dir) && !store::RotationPending(st.dir));
		const mg::StoredPairing s = mg::GetStoredPairing(st.narrow);
		CHECK(!s.paired && s.problem.find("pair again") != std::string::npos);
		CHECK(mg::ForgetPairing(nullptr, st.narrow) && !store::PairingHeld(st.dir));
	}
}

void test_api_helpers()
{
	api::RefreshResult r;
	CHECK(api::ParseRefreshAnswer(R"({"payload":{"access_token":"a","refresh_token":"b"}})", r) &&
	      r.access_token == "a" && r.refresh_token == "b");
	api::RefreshResult flat;
	CHECK(api::ParseRefreshAnswer(R"({"access_token":"a","refresh_token":"b"})", flat));
	api::RefreshResult missing;
	CHECK(!api::ParseRefreshAnswer(R"({"access_token":"a"})", missing) && missing.access_token.empty());
	CHECK(api::MayHaveRotated(api::kNoAnswer) && api::MayHaveRotated(500) && api::MayHaveRotated(504));
	CHECK(!api::MayHaveRotated(api::kNotSent) && !api::MayHaveRotated(503) && !api::MayHaveRotated(401) &&
	      !api::MayHaveRotated(307));
	CHECK(store::TokenHash("x").size() == 32 && store::TokenHash("x") != store::TokenHash("y"));
}

/* The link: an upgrade refused with 401 reloads at once and redials with the fresh bearer before any AuthRejected;
 * a second refusal is reported; a reload that finds the pairing gone stops the link as Unpaired. */
void test_session_reload()
{
	std::mutex mu;
	std::condition_variable cv;
	std::vector<std::string> bearers;
	std::vector<mg::LinkState> states;
	int reloads = 0;
	std::atomic<bool> unpair{false};

	mg::Config config;
	config.vm_id = "vm-1";
	config.vm_auth_token = "bearer-old";
	config.node_id = kNode;
	config.display_name = "test";
	mg::Callbacks cb;
	cb.on_state = [&](mg::LinkState s) {
		std::lock_guard<std::mutex> lock(mu);
		states.push_back(s);
		cv.notify_all();
	};
	cb.reload = [&](mg::Config &c) {
		std::lock_guard<std::mutex> lock(mu);
		reloads++;
		if (unpair)
			return mg::Reload::Unpaired;
		c.vm_auth_token = "bearer-" + std::to_string(reloads);
		return mg::Reload::Updated;
	};
	mg::detail::Timing t;
	t.backoff_base = t.backoff_max = t.auth_floor = t.healthy_reconnect = std::chrono::milliseconds(5);
	auto session = mg::detail::Hooks::Create(
	    config, cb,
	    [&](const mg::detail::ConnectRequest &r) {
		    std::lock_guard<std::mutex> lock(mu);
		    bearers.push_back(r.bearer);
		    if (bearers.size() == 3)
			    unpair = true;
		    cv.notify_all();
		    mg::WsConnect w;
		    w.http_status = 401;
		    return w;
	    },
	    t);
	CHECK(session != nullptr);
	if (!session)
		return;
	session->Start();
	{
		std::unique_lock<std::mutex> lock(mu);
		CHECK(cv.wait_for(lock, std::chrono::seconds(10), [&] {
			return !states.empty() && states.back() == mg::LinkState::Unpaired;
		}));
	}
	session->Stop();
	std::lock_guard<std::mutex> lock(mu);
	CHECK(bearers.size() == 3);
	CHECK(bearers.size() >= 2 && bearers[0] == "bearer-old" && bearers[1] == "bearer-1");
	CHECK(bearers.size() >= 3 && bearers[2] == "bearer-2");
	/* AuthRejected only after the redial with the fresh bearer was refused too. */
	size_t rejected = 0;
	for (const mg::LinkState s : states)
		rejected += s == mg::LinkState::AuthRejected;
	CHECK(rejected >= 1);
	CHECK(states.size() >= 2 && states[0] == mg::LinkState::Connecting && states[1] == mg::LinkState::AuthRejected);
	CHECK(reloads == 3);
}

} // namespace

int main()
{
	test_api_helpers();
	test_rotate_saved_then_used();
	test_schedule();
	test_fetch_401_refreshes_once();
	test_answer_lost_then_recovered();
	test_save_fails();
	test_refused();
	test_session_reload();
	if (failures)
		std::printf("%d failures\n", failures);
	else
		std::printf("token_test: ok\n");
	return failures ? 1 : 0;
}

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

/* muse_link: a live check of the link with the stored pairing (muse_pair). It registers one harmless command,
 * mascot.say {"text"}, which prints the text, and prints each state change and invoke until Ctrl+C or --seconds.
 * -v adds the session's log (credentials as length and a SHA-256 prefix only); --send posts one message to the Muse
 * as this device once it is online. A VM the edge can't reach is woken as the Linux service does (WakeVm). */

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "json.h"
#include "muse_gadget/pairing.h"
#include "muse_gadget/session.h"

namespace mg = muse::gadget;
using Clock = std::chrono::steady_clock;

namespace {

/* Tasks from the session (its executor) run here, on the main thread. */
std::mutex g_mu;
std::condition_variable g_cv;
std::deque<std::function<void()>> g_tasks;
bool g_quit = false;
const Clock::time_point g_start = Clock::now();

void Post(std::function<void()> task)
{
	std::lock_guard<std::mutex> lock(g_mu);
	g_tasks.push_back(std::move(task));
	g_cv.notify_all();
}

BOOL WINAPI OnCtrl(DWORD type)
{
	if (type != CTRL_C_EVENT && type != CTRL_BREAK_EVENT && type != CTRL_CLOSE_EVENT)
		return FALSE;
	std::lock_guard<std::mutex> lock(g_mu);
	g_quit = true;
	g_cv.notify_all();
	return TRUE;
}

void Print(const char *tag, std::string_view text)
{
	const double t = std::chrono::duration<double>(Clock::now() - g_start).count();
	std::printf("[%7.2f] %s %.*s\n", t, tag, static_cast<int>(text.size()), text.data());
	std::fflush(stdout);
}

std::string ComputerName()
{
	wchar_t w[MAX_COMPUTERNAME_LENGTH + 1];
	DWORD n = MAX_COMPUTERNAME_LENGTH + 1;
	if (!GetComputerNameW(w, &n) || n == 0)
		return "Windows PC";
	char out[(MAX_COMPUTERNAME_LENGTH + 1) * 3];
	const int len = WideCharToMultiByte(CP_UTF8, 0, w, static_cast<int>(n), out, sizeof out, nullptr, nullptr);
	return len > 0 ? std::string(out, static_cast<size_t>(len)) : "Windows PC";
}

mg::CommandResult Say(std::string_view args)
{
	std::vector<mg::json::Member> m;
	std::string text;
	const mg::json::Member *f = mg::json::ParseObject(args, &m) ? mg::json::Find(m, "text") : nullptr;
	if (!f || !mg::json::DecodeString(f->raw, text))
		return mg::CommandResult::Error("text must be a string");
	Print("mascot.say:", text);
	return mg::CommandResult::Ok();
}

int Usage(int code)
{
	std::printf("usage: muse_link [-v] [--seconds N] [--send TEXT] [--name NAME] [--no-wake]\n"
		    "Connects with the pairing muse_pair stored, registers mascot.say {\"text\"} (prints the text), and\n"
		    "prints state changes and invokes until Ctrl+C or N seconds.\n"
		    "  -v           the session's log (credentials as length and SHA-256 prefix only)\n"
		    "  --send TEXT  once online, post TEXT to the Muse as this device (a real chat message)\n"
		    "  --name NAME  the display name (default: this PC's name)\n"
		    "  --no-wake    don't ask the Muse API to wake a VM the edge can't reach (HTTP 502-504)\n");
	return code;
}

} // namespace

int main(int argc, char **argv)
{
	bool verbose = false, send = false, wake = true;
	int seconds = 0;
	std::string send_text, name;
	for (int i = 1; i < argc; i++) {
		const std::string a = argv[i];
		if (a == "-v" || a == "--verbose")
			verbose = true;
		else if (a == "--seconds" && i + 1 < argc)
			seconds = std::atoi(argv[++i]);
		else if (a == "--send" && i + 1 < argc) {
			send = true;
			send_text = argv[++i];
		} else if (a == "--no-wake")
			wake = false;
		else if (a == "--name" && i + 1 < argc)
			name = argv[++i];
		else
			return Usage(a == "-h" || a == "--help" ? 0 : 2);
	}
	if (seconds < 0)
		return Usage(2);

	mg::Config config;
	std::string error;
	Print("loading", "the stored pairing and the VM list");
	if (!mg::LoadSessionConfig(config, &error)) {
		Print("error:", error);
		return 1;
	}
	config.display_name = name.empty() ? ComputerName() : name;
	Print("device", config.node_id + " (" + config.display_name + "), Noise host " + config.noise_host);

	mg::Callbacks callbacks;
	callbacks.executor = Post;
	std::atomic<bool> sent{false}, online{false};
	mg::Session *session_ptr = nullptr;
	callbacks.on_state = [&](mg::LinkState s) {
		Print("state:", mg::to_string(s));
		if (s == mg::LinkState::Online)
			online = true;
		if (s == mg::LinkState::Unpaired)
			OnCtrl(CTRL_C_EVENT);
		if (s == mg::LinkState::Online && send && !sent.exchange(true) && session_ptr) {
			const bool queued = session_ptr->SendUserMessage(send_text, [](bool accepted) {
				Print("send:", accepted ? "accepted by the Muse" : "not accepted");
			});
			Print("send:", queued ? "posted" : "refused before sending");
		}
	};
	/* service.py _start_wake(): at most one wake every 30 s; 10 minutes after a refusal or a 404; a limit (429, or
	 * 503) holds the next off for 2 minutes here (the Linux service reads Retry-After). */
	const std::string vm_id = config.vm_id;
	Clock::time_point next_wake = Clock::now();
	callbacks.on_unreachable = [&] {
		if (!wake || Clock::now() < next_wake)
			return;
		std::string why;
		const int status = mg::WakeVm(vm_id, &why);
		const bool refused = status == 401 || status == 403 || status == 404;
		const bool limited = status == 429 || status == 503;
		next_wake = Clock::now() + std::chrono::seconds(refused ? 600 : limited ? 120 : 30);
		Print("wake:", status ? "asked the Muse API to wake the VM: HTTP " + std::to_string(status) +
						(refused ? " (refused: opening the Muse app wakes it)" : "")
				      : "no answer (" + why + ")");
	};
	if (verbose)
		callbacks.on_log = [](std::string_view line) { Print("log:", line); };
	/* Before each reconnect: a fresh VM bearer, and the device token refreshed when due (service.py). */
	callbacks.reload = [](mg::Config &c) {
		std::string why;
		const mg::Reload r = mg::ReloadSessionConfig(c, &why);
		if (r != mg::Reload::Updated)
			Print("reload:", why);
		return r;
	};

	auto session = mg::Session::Create(std::move(config), std::move(callbacks), &error);
	if (!session) {
		Print("error:", error);
		return 1;
	}
	session_ptr = session.get();
	mg::Command say;
	say.name = "mascot.say";
	say.description = "Show a short line of text on this Windows PC (printed to the console).";
	say.required = R"({"text": {"type": "string", "description": "What to say"}})";
	say.handler = Say;
	if (!session->RegisterCommand(std::move(say), &error)) {
		Print("error:", error);
		return 1;
	}

	SetConsoleCtrlHandler(OnCtrl, TRUE);
	session->Start();
	const auto end = seconds ? Clock::now() + std::chrono::seconds(seconds) : Clock::time_point::max();
	std::unique_lock<std::mutex> lock(g_mu);
	while (!g_quit) {
		if (g_tasks.empty()) {
			if (Clock::now() >= end)
				break;
			if (seconds)
				g_cv.wait_until(lock, end);
			else
				g_cv.wait(lock);
			continue;
		}
		auto task = std::move(g_tasks.front());
		g_tasks.pop_front();
		lock.unlock();
		task();
		lock.lock();
	}
	lock.unlock();
	Print("stopping", "");
	session->Stop();
	/* Whatever the session queued before it stopped (its Stopped state, a send result). */
	lock.lock();
	while (!g_tasks.empty()) {
		auto task = std::move(g_tasks.front());
		g_tasks.pop_front();
		lock.unlock();
		task();
		lock.lock();
	}
	return online ? 0 : 1; /* 0: it got online */
}

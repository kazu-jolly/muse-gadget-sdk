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

/* muse_pair: pair this PC with the Muse app over Bluetooth (as `musegadget pair` does on Linux), take over a pairing
 * the Linux SDK made (--import, e.g. from WSL), show whether a pairing is stored and its token's age, rotate the device
 * token now, or forget it. The SDK token comes from MUSEGADGET_SDK_TOKEN, or is asked for without echo. */

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <string>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "muse_gadget/pairing.h"

namespace mg = muse::gadget;

namespace {

std::atomic<mg::Pairing *> g_pairing{nullptr};

BOOL WINAPI OnCtrl(DWORD type)
{
	if (type != CTRL_C_EVENT && type != CTRL_BREAK_EVENT && type != CTRL_CLOSE_EVENT)
		return FALSE;
	if (mg::Pairing *p = g_pairing.load())
		p->Stop();
	return TRUE;
}

std::string Trim(std::string s)
{
	const char *ws = " \t\r\n";
	const size_t a = s.find_first_not_of(ws), b = s.find_last_not_of(ws);
	return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
}

/* MUSEGADGET_SDK_TOKEN, else one line from the console with echo off. */
std::string SdkToken()
{
	char *env = nullptr;
	size_t len = 0;
	if (_dupenv_s(&env, &len, "MUSEGADGET_SDK_TOKEN") == 0 && env) {
		std::string t = Trim(env);
		SecureZeroMemory(env, len);
		free(env);
		if (!t.empty())
			return t;
	}
	HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
	DWORD mode = 0;
	const bool console = GetConsoleMode(in, &mode) != 0;
	std::printf("SDK token from gadgets.muse.ai (Enter for none): ");
	std::fflush(stdout);
	if (console)
		SetConsoleMode(in, mode & ~static_cast<DWORD>(ENABLE_ECHO_INPUT));
	std::string line;
	std::getline(std::cin, line);
	if (console)
		SetConsoleMode(in, mode);
	std::printf("\n");
	std::string t = Trim(line);
	SecureZeroMemory(line.data(), line.size());
	return t;
}

std::string When(int64_t unix_s)
{
	char when[32] = "unknown";
	const std::time_t t = static_cast<std::time_t>(unix_s);
	std::tm tm{};
	if (unix_s > 0 && localtime_s(&tm, &t) == 0)
		std::strftime(when, sizeof when, "%Y-%m-%d %H:%M", &tm);
	return when;
}

int Status()
{
	const mg::StoredPairing s = mg::GetStoredPairing();
	if (s.paired) {
		const long long age = static_cast<long long>(std::time(nullptr)) - s.saved_at;
		std::printf("Paired as %s.\n", s.node_id.c_str());
		std::printf("Access token issued %s (%lld h %02lld min ago); refreshed at the first connection after %s;\n"
			    "the Muse takes it until about %s.\n",
			    When(s.saved_at).c_str(), age / 3600, age % 3600 / 60, When(s.refresh_due_at).c_str(),
			    When(s.expires_about).c_str());
		if (s.rotation_unfinished)
			std::printf("A token refresh was cut short or unanswered; the next one settles it.\n");
		return 0;
	}
	std::printf("%s\n", s.problem.empty() ? "Not paired." : s.problem.c_str());
	return s.problem.empty() ? 0 : 1;
}

int Refresh()
{
	std::string message;
	const bool ok = mg::RefreshDeviceToken(&message);
	std::printf("%s%s\n", ok ? "" : "Not refreshed: ", message.c_str());
	return ok ? 0 : 1;
}

int Forget()
{
	std::string error;
	if (!mg::ForgetPairing(&error)) {
		std::printf("Couldn't forget the pairing: %s\n", error.c_str());
		return 1;
	}
	std::printf("Pairing forgotten.\n");
	return 0;
}

int Import(const std::string &dir, bool force)
{
	mg::ImportOptions options;
	options.linux_state_dir = dir;
	options.force = force;
	options.on_log = [](std::string_view line) {
		std::printf("- %.*s\n", static_cast<int>(line.size()), line.data());
	};
	std::string error;
	if (!mg::ImportLinuxPairing(options, &error)) {
		std::printf("Not imported: %s\n", error.c_str());
		return 1;
	}
	std::printf("Imported. Don't run the Linux client on this pairing any more (`musegadget run` or its service): "
		    "only one device may use it.\n");
	return 0;
}

int Pair(bool force, bool verbose)
{
	mg::PairingOptions options;
	options.force = force;
	options.sdk_token = SdkToken();
	if (options.sdk_token.empty())
		std::printf("No SDK token: this PC pairs now, but Muse will stop pairing gadgets without one.\n");
	mg::PairingCallbacks callbacks;
	callbacks.on_open = [](std::string_view name, int seconds) {
		std::printf("Bluetooth setup is open for %d minutes. In the Muse app, add a device and choose this PC "
			    "(its setup name is %.*s; the app may show the PC's Bluetooth name).\n",
			    seconds / 60, static_cast<int>(name.size()), name.data());
	};
	callbacks.on_progress = [](std::string_view line) {
		std::printf("- %.*s\n", static_cast<int>(line.size()), line.data());
	};
	if (verbose)
		callbacks.on_log = [](std::string_view line) {
			std::fprintf(stderr, "  %.*s\n", static_cast<int>(line.size()), line.data());
		};
	std::string error;
	auto pairing = mg::Pairing::Start(std::move(options), std::move(callbacks), &error);
	if (!pairing) {
		std::printf("Pairing didn't start: %s\n", error.c_str());
		return 1;
	}
	g_pairing = pairing.get();
	SetConsoleCtrlHandler(OnCtrl, TRUE);
	const mg::PairingOutcome outcome = pairing->Wait();
	g_pairing = nullptr;
	switch (outcome) {
	case mg::PairingOutcome::Paired:
		std::printf("Paired.\n");
		return 0;
	case mg::PairingOutcome::WindowClosed:
		std::printf("Not paired: the setup window closed first. Run muse_pair again.\n");
		return 1;
	case mg::PairingOutcome::Stopped:
		std::printf("Not paired: cancelled.\n");
		return 1;
	}
	return 1;
}

} // namespace

int main(int argc, char **argv)
{
	bool force = false, verbose = false, import = false;
	std::string import_dir;
	for (int i = 1; i < argc; i++) {
		const std::string a = argv[i];
		if (a == "--status")
			return Status();
		if (a == "--forget")
			return Forget();
		if (a == "--refresh")
			return Refresh();
		if (a == "--force")
			force = true;
		else if (a == "-v" || a == "--verbose")
			verbose = true;
		else if (a == "--import" && i + 1 < argc) {
			import = true;
			import_dir = argv[++i];
		} else {
			std::printf("usage: muse_pair [--force] [-v]   pair this PC with the Muse app over Bluetooth\n"
				    "       muse_pair --import DIR [--force]\n"
				    "                                   take over the Linux SDK's pairing from its state\n"
				    "                                   directory (identity.json, pairing.json), e.g.\n"
				    "                                   \\\\wsl.localhost\\Ubuntu\\root\\mgstate\n"
				    "       muse_pair --status          whether a pairing is stored\n"
				    "       muse_pair --forget          delete the stored pairing\n"
				    "       muse_pair --refresh         rotate the device token now (normally every 3 h)\n"
				    "The SDK token comes from MUSEGADGET_SDK_TOKEN, or is asked for.\n");
			return a == "-h" || a == "--help" ? 0 : 2;
		}
	}
	if (import)
		return Import(import_dir, force);
	return Pair(force, verbose);
}

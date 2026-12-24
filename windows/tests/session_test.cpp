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

/* The link against a fake VM, offline. This program is the gadget: it runs the real Session over a real WinHTTP
 * WebSocket on 127.0.0.1 (plain ws://, through the test seam in session_internal.h), against tests/fake_vm.py, which
 * is the Linux SDK's FakeVm behind a loopback server. argv: the command that starts the fake VM, minus its mode
 * argument; the mode comes first: session_test full|auth <command...>. With no command it exits 77 (skipped). */

#include <windows.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "control.h"
#include "muse_gadget/session.h"
#include "noise/BcryptCryptoBackend.h"
#include "session_internal.h"

using namespace muse::gadget;
using namespace std::chrono_literals;

static int failures;

#define CHECK(c) \
	do { \
		if (!(c)) { \
			std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
			failures++; \
		} \
	} while (0)

static const char kBearer[] = "test-bearer-0123456789";

/* The fake VM process: its stdout says which port it listens on. */
class Vm {
public:
	bool start(const std::wstring &cmdline)
	{
		SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
		HANDLE out_w = nullptr;
		if (!CreatePipe(&out_, &out_w, &sa, 0))
			return false;
		SetHandleInformation(out_, HANDLE_FLAG_INHERIT, 0);
		STARTUPINFOW si{};
		si.cb = sizeof si;
		si.dwFlags = STARTF_USESTDHANDLES;
		si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
		si.hStdOutput = out_w;
		si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
		PROCESS_INFORMATION pi{};
		std::wstring cmd = cmdline;
		const bool ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi) != 0;
		CloseHandle(out_w);
		if (ok) {
			proc_ = pi.hProcess;
			CloseHandle(pi.hThread);
		}
		return ok;
	}

	/* "PORT <n>\n" from the child, or 0. */
	int port()
	{
		std::string line;
		char c;
		DWORD n;
		while (ReadFile(out_, &c, 1, &n, nullptr) && n == 1 && c != '\n')
			line.push_back(c);
		return line.rfind("PORT ", 0) == 0 ? std::atoi(line.c_str() + 5) : 0;
	}

	/* The child's exit code, -1 if it is still running after timeout_ms. */
	int wait(DWORD timeout_ms)
	{
		if (WaitForSingleObject(proc_, timeout_ms) != WAIT_OBJECT_0)
			return -1;
		DWORD code = 1;
		GetExitCodeProcess(proc_, &code);
		return static_cast<int>(code);
	}

	void kill() { TerminateProcess(proc_, 1); }

private:
	HANDLE out_ = nullptr, proc_ = nullptr;
};

/* Stands in for an app's UI thread: tasks the link hands to the executor run here, one at a time. */
class UiThread {
public:
	UiThread() : thread_([this] { run(); }) {}
	~UiThread()
	{
		{
			std::lock_guard<std::mutex> lock(mu_);
			quit_ = true;
		}
		cv_.notify_all();
		thread_.join();
	}
	void post(std::function<void()> task)
	{
		{
			std::lock_guard<std::mutex> lock(mu_);
			tasks_.push_back(std::move(task));
		}
		cv_.notify_all();
	}
	std::thread::id id() const { return thread_.get_id(); }

private:
	void run()
	{
		for (;;) {
			std::function<void()> task;
			{
				std::unique_lock<std::mutex> lock(mu_);
				cv_.wait(lock, [this] { return quit_ || !tasks_.empty(); });
				if (tasks_.empty())
					return;
				task = std::move(tasks_.front());
				tasks_.pop_front();
			}
			task();
		}
	}
	std::mutex mu_;
	std::condition_variable cv_;
	std::deque<std::function<void()>> tasks_;
	bool quit_ = false;
	std::thread thread_;
};

struct Observed {
	std::mutex mu;
	std::condition_variable cv;
	std::vector<LinkState> states;
	std::vector<std::string> logs;
	std::vector<std::string> args;
	std::vector<std::thread::id> handler_threads;
	int answered = -1; /* the user message's answer: -1 not yet, else 0 or 1 */

	template <class Pred> bool wait_for(Pred pred, std::chrono::seconds limit = 30s)
	{
		std::unique_lock<std::mutex> lock(mu);
		return cv.wait_for(lock, limit, pred);
	}
	int count(LinkState s)
	{
		int n = 0;
		for (LinkState x : states)
			n += x == s;
		return n;
	}
};

static std::wstring command_line(int argc, char **argv, int first)
{
	std::wstring out;
	for (int i = first; i < argc; i++) {
		const int n = MultiByteToWideChar(CP_UTF8, 0, argv[i], -1, nullptr, 0);
		std::wstring w(static_cast<size_t>(n), L'\0');
		MultiByteToWideChar(CP_UTF8, 0, argv[i], -1, w.data(), n);
		w.resize(static_cast<size_t>(n) - 1);
		out += (i > first ? L" \"" : L"\"") + w + L"\"";
	}
	return out;
}

static Config make_config()
{
	Config c;
	c.vm_id = "vm 1&x";
	c.vm_auth_token = kBearer;
	c.node_id = "gadget-abcdef";
	c.display_name = "Test PC";
	return c;
}

static detail::SocketFactory loopback(int port)
{
	return [port](const detail::ConnectRequest &r) {
		WsEndpoint e = r.endpoint;
		e.secure = false; /* the test seam: plain ws:// to the fake VM */
		e.host = "127.0.0.1";
		e.port = static_cast<uint16_t>(port);
		return WinHttpWebSocketConnect(e, r.bearer, r.user_agent, 10000);
	};
}

static detail::Timing quick()
{
	return {50ms, 200ms, 100ms, 30s, 50ms};
}

static void no_secrets(Observed &o)
{
	std::lock_guard<std::mutex> lock(o.mu);
	for (const std::string &line : o.logs)
		CHECK(line.find(kBearer) == std::string::npos && line.find("test-bearer") == std::string::npos);
	/* The fingerprint is there: its length and a SHA-256 prefix. */
	muse::gadget::noise::BcryptCryptoBackend be;
	uint8_t d[32];
	(void)be.Sha256(musegadgets::noise::core::ConstByteSpan(reinterpret_cast<const uint8_t *>(kBearer), sizeof kBearer - 1),
			musegadgets::noise::core::ByteSpan(d, 32));
	char want[64];
	std::snprintf(want, sizeof want, "bearer %zu chars, sha256 %02x%02x%02x%02x", sizeof kBearer - 1, d[0], d[1], d[2], d[3]);
	bool found = false;
	for (const std::string &line : o.logs)
		found = found || line.find(want) != std::string::npos;
	CHECK(found);
}

static void test_config()
{
	std::string why;
	Config good = make_config();
	good.noise_host = "hatch.metaaivm.com";
	CHECK(Session::Create(good, {}, &why) != nullptr);
	for (int i = 0; i < 9; i++) {
		Config c = good;
		switch (i) {
		case 0: c.vm_id.clear(); break;
		case 1: c.vm_auth_token = "has space"; break;
		case 2: c.vm_auth_token = "line\r\nbreak"; break;
		case 3: c.node_id.clear(); break;
		case 4: c.model_id = "Not Valid"; break;
		case 5: c.model_name = "bad \"name\""; break;
		case 6: c.guide = std::string(5000, 'g'); break;
		case 7: c.noise_host = "evil.example.com"; break;
		case 8: c.noise_host = "hatch.metaaivm.com.evil.test"; break;
		}
		why.clear();
		CHECK(Session::Create(c, {}, &why) == nullptr && !why.empty());
	}

	auto s = Session::Create(good, {});
	Command ok{"mascot.say", "Say a line.", "{}", "{}", 1000, [](std::string_view) { return CommandResult::Ok(); }};
	CHECK(s->RegisterCommand(ok, &why));
	CHECK(!s->RegisterCommand(ok, &why)); /* twice */
	for (const char *name : {"system.run", "file.read", "file.write", "device.guide", "link.invoke", "mascot", "Mascot.say"}) {
		Command bad = ok;
		bad.name = name;
		CHECK(!s->RegisterCommand(bad, &why));
	}
	Command both = ok;
	both.name = "mascot.both";
	both.required = both.optional = "{\"a\":{\"type\":\"string\",\"description\":\"x\"}}";
	CHECK(!s->RegisterCommand(both, &why));
	Command nohandler = ok;
	nohandler.name = "mascot.none";
	nohandler.handler = nullptr;
	CHECK(!s->RegisterCommand(nohandler, &why));
	/* Nothing is sent before Start, and Stop is fine without it. */
	CHECK(!s->SendUserMessage("hi"));
	CHECK(s->state() == LinkState::Offline);
	s->Stop();
}

static void test_full(int argc, char **argv)
{
	Vm vm;
	if (!vm.start(command_line(argc, argv, 2))) {
		std::printf("FAIL: cannot start the fake VM\n");
		failures++;
		return;
	}
	const int port = vm.port();
	CHECK(port > 0);
	if (port <= 0) {
		vm.kill();
		return;
	}

	Observed o;
	UiThread ui;
	Callbacks cb;
	cb.executor = [&](std::function<void()> task) { ui.post(std::move(task)); };
	cb.on_state = [&](LinkState s) {
		{
			std::lock_guard<std::mutex> lock(o.mu);
			o.states.push_back(s);
			o.handler_threads.push_back(std::this_thread::get_id());
		}
		o.cv.notify_all();
	};
	cb.on_log = [&](std::string_view line) {
		std::lock_guard<std::mutex> lock(o.mu);
		o.logs.emplace_back(line);
	};

	std::string why;
	auto session = detail::Hooks::Create(make_config(), cb, loopback(port), quick(), &why);
	CHECK(session != nullptr);
	if (!session) {
		vm.kill();
		return;
	}
	std::thread::id handler_thread;
	Command say;
	say.name = "mascot.say";
	say.description = "Say a line.";
	say.required = "{\"text\":{\"type\":\"string\",\"description\":\"What to say.\"}}";
	say.timeout_ms = 30000;
	say.handler = [&](std::string_view args) {
		std::lock_guard<std::mutex> lock(o.mu);
		o.args.emplace_back(args);
		handler_thread = std::this_thread::get_id();
		return CommandResult::Ok("{\"echo\":" + std::string(args) + "}");
	};
	CHECK(session->RegisterCommand(say, &why));
	Command fail;
	fail.name = "mascot.fail";
	fail.description = "Always throws.";
	fail.handler = [](std::string_view) -> CommandResult { throw std::runtime_error("secret params leaked"); };
	CHECK(session->RegisterCommand(fail, &why));

	session->Start();
	CHECK(o.wait_for([&] { return o.count(LinkState::Online) >= 1; }));
	CHECK(session->SendUserMessage("hello from the mascot", [&](bool accepted) {
		{
			std::lock_guard<std::mutex> lock(o.mu);
			o.answered = accepted ? 1 : 0;
			o.handler_threads.push_back(std::this_thread::get_id());
		}
		o.cv.notify_all();
	}));
	CHECK(!session->SendUserMessage("")); /* empty */
	CHECK(o.wait_for([&] { return o.answered != -1; }));
	CHECK(o.answered == 1);

	/* The VM drops the connection after the user message: the gadget goes offline and comes back, and the VM then
	 * unpairs it, which ends the link. */
	CHECK(o.wait_for([&] { return o.count(LinkState::Unpaired) == 1; }));
	{
		std::lock_guard<std::mutex> lock(o.mu);
		const std::vector<LinkState> want = {LinkState::Connecting, LinkState::Online, LinkState::Offline,
						     LinkState::Connecting, LinkState::Online, LinkState::Unpaired};
		CHECK(o.states == want);
		/* Only the registered handler ran, with the invoke's params as sent, and on the app's own thread. */
		CHECK(o.args.size() == 2);
		CHECK(o.args.size() == 2 && o.args[0] == "{\"text\":\"hello\",\"n\":3}");
		CHECK(o.args.size() == 2 && o.args[1] == "{\"text\":\"" + std::string(150000, 'x') + "\"}");
		CHECK(handler_thread == ui.id());
		for (std::thread::id id : o.handler_threads)
			CHECK(id == ui.id());
	}
	CHECK(session->state() == LinkState::Unpaired);
	/* The link has ended on its own; it can no longer send. */
	CHECK(!session->SendUserMessage("late"));
	session->Stop();
	CHECK(session->state() == LinkState::Unpaired);
	CHECK(vm.wait(30000) == 0);
	no_secrets(o);
	{
		std::lock_guard<std::mutex> lock(o.mu);
		for (const std::string &line : o.logs)
			CHECK(line.find("secret params") == std::string::npos && line.find("hello") == std::string::npos);
	}
}

static void test_auth(int argc, char **argv)
{
	Vm vm;
	if (!vm.start(command_line(argc, argv, 2))) {
		std::printf("FAIL: cannot start the fake VM\n");
		failures++;
		return;
	}
	const int port = vm.port();
	CHECK(port > 0);
	if (port <= 0) {
		vm.kill();
		return;
	}
	Observed o;
	Callbacks cb;
	cb.on_state = [&](LinkState s) {
		{
			std::lock_guard<std::mutex> lock(o.mu);
			o.states.push_back(s);
		}
		o.cv.notify_all();
	};
	cb.on_log = [&](std::string_view line) {
		std::lock_guard<std::mutex> lock(o.mu);
		o.logs.emplace_back(line);
	};
	auto session = detail::Hooks::Create(make_config(), cb, loopback(port), quick());
	CHECK(session != nullptr);
	if (!session) {
		vm.kill();
		return;
	}
	session->Start();
	/* HTTP 401: the bearer is stale. The link says so, and keeps trying (slowly): the VM sees a second attempt. */
	CHECK(o.wait_for([&] { return o.count(LinkState::AuthRejected) >= 1; }));
	CHECK(vm.wait(30000) == 0);
	session->Stop();
	CHECK(session->state() == LinkState::Stopped);
	no_secrets(o);
}

/* A refused upgrade without a network: 502, 503 and 504 (the edge can't reach the VM) are told to on_unreachable, as
 * link_client.py's UNREACHABLE; a 500 or a 401 is not. */
static void test_unreachable()
{
	const int answers[] = {502, 500, 503, 401, 504};
	std::atomic<int> dialled{0}, unreachable{0};
	std::mutex mu;
	std::condition_variable cv;
	Callbacks cb;
	cb.on_unreachable = [&] { unreachable++; };
	auto factory = [&](const detail::ConnectRequest &) {
		WsConnect c;
		const int n = dialled++;
		c.http_status = n < 5 ? answers[n] : 502;
		if (n >= 4)
			cv.notify_all();
		return c;
	};
	auto s = detail::Hooks::Create(make_config(), cb, factory, {1ms, 1ms, 1ms, 30s, 1ms});
	CHECK(s != nullptr);
	s->Start();
	{
		std::unique_lock<std::mutex> lock(mu);
		cv.wait_for(lock, 10s, [&] { return dialled.load() >= 5; });
	}
	s->Stop();
	const int d = dialled.load(), u = unreachable.load();
	CHECK(d >= 5);
	CHECK(u == 3 + (d - 5)); /* 502, 503, 504, and any 502 after */
}

int main(int argc, char **argv)
{
	test_config();
	test_unreachable();
	if (argc < 3) {
		std::printf("session_test: no fake VM command (uv not found); network scenarios skipped\n");
		return failures ? 1 : 77;
	}
	const std::string mode = argv[1];
	if (mode == "full")
		test_full(argc, argv);
	else
		test_auth(argc, argv);
	if (failures == 0)
		std::printf("session_test (%s): ok\n", mode.c_str());
	return failures ? 1 : 0;
}

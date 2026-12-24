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

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <map>
#include <mutex>
#include <optional>
#include <thread>

#include <xplat/noise/core/ClientSession.h>

#include "control.h"
#include "json.h"
#include "muse_gadget/gadget.h"
#include "muse_gadget/session.h"
#include "noise/BcryptCryptoBackend.h"
#include "session_internal.h"

namespace muse::gadget {

namespace core = musegadgets::noise::core;
using Bytes = std::vector<uint8_t>;
using std::chrono::milliseconds;

namespace {

constexpr const char *kDefaultNoiseHost = "hatch.metaaivm.com";
constexpr int kHandshakeTimeoutMs = 20000;
constexpr size_t kMaxInlineRequest = 64 * 1024; /* link_client.py: bigger bodies go up in parts, which this does not */
constexpr size_t kMaxChatMessage = 32 * 1024;
constexpr size_t kMaxResponse = 1024 * 1024;
constexpr size_t kPlainScratch = 70000;

core::ConstByteSpan cs(const Bytes &b)
{
	return core::ConstByteSpan(b.data(), b.size());
}

core::ByteSpan bs(Bytes &b)
{
	return core::ByteSpan(b.data(), b.size());
}

/* What a log line may show of a credential: its length and a SHA-256 prefix (esp32/tools/redact.py). */
std::string Fingerprint(noise::BcryptCryptoBackend &be, std::string_view secret)
{
	if (secret.empty())
		return "none";
	uint8_t digest[32] = {};
	(void)be.Sha256(core::ConstByteSpan(reinterpret_cast<const uint8_t *>(secret.data()), secret.size()),
			core::ByteSpan(digest, sizeof digest));
	char out[64];
	std::snprintf(out, sizeof out, "%zu chars, sha256 %02x%02x%02x%02x", secret.size(), digest[0], digest[1], digest[2],
		      digest[3]);
	return out;
}

std::string Uuid4(noise::BcryptCryptoBackend &be)
{
	uint8_t b[16] = {};
	(void)be.Random(core::ByteSpan(b, sizeof b));
	b[6] = static_cast<uint8_t>((b[6] & 0x0f) | 0x40);
	b[8] = static_cast<uint8_t>((b[8] & 0x3f) | 0x80);
	char out[40];
	std::snprintf(out, sizeof out, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", b[0], b[1],
		      b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
	return out;
}

/* JavaScript's encodeURIComponent, which the firmware and the Linux client use for vm_id. */
std::string UriComponent(std::string_view s)
{
	static const char hex[] = "0123456789ABCDEF";
	std::string out;
	for (const char ch : s) {
		const unsigned char c = static_cast<unsigned char>(ch);
		if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || std::string_view("-_.!~*'()").find(ch) != std::string_view::npos) {
			out.push_back(ch);
		} else {
			out.push_back('%');
			out.push_back(hex[c >> 4]);
			out.push_back(hex[c & 15]);
		}
	}
	return out;
}

bool PlainText(std::string_view s)
{
	for (char c : s)
		if (static_cast<unsigned char>(c) < 0x21 || static_cast<unsigned char>(c) > 0x7e)
			return false;
	return true;
}

enum class Outcome { Closed, Forbidden, Unpaired, Stopped };

/* One WebSocket and the Noise session on it. All of the core's state is behind mu_, which is held while a message is
 * encrypted and written (the order on the wire is the order of the nonces) and while one is decrypted, not while the
 * thread waits for the next. */
class Connection {
public:
	struct Event {
		bool failed = false;
		bool complete = false;
		int64_t stream_id = 0;
		core::ServiceFrameKind kind = core::ServiceFrameKind::None;
		int status = 0;
		bool end_body = false;
		std::string reason;
		Bytes data;
	};

	explicit Connection(std::unique_ptr<WebSocket> ws)
	    : ws_(std::move(ws)), session_(backend_), out_(core::ClientSession::kMaxOutboundWebSocketPayloadSize),
	      plain_(kPlainScratch), whole_(kMaxResponse)
	{
	}

	noise::BcryptCryptoBackend &backend() { return backend_; }
	WebSocket &ws() { return *ws_; }

	void Close()
	{
		closing_ = true;
		ws_->Close();
	}

	bool Handshake()
	{
		Bytes m1(1024);
		core::StatusWithSize w = session_.WriteHandshakeMessage1(bs(m1));
		if (!w.ok() || !ws_->Send(m1.data(), w.size()))
			return false;
		Bytes m2;
		if (ws_->Receive(m2) != WebSocket::Recv::Message)
			return false;
		Bytes hello(m2.size());
		size_t hello_len = 0;
		if (!session_.ReadHandshakeMessage2(cs(m2), bs(hello), hello_len).ok())
			return false;
		/* The bearer authenticated the upgrade already; message 3 carries nothing. */
		Bytes m3(1024);
		w = session_.WriteHandshakeMessage3(core::ConstByteSpan(), bs(m3));
		return w.ok() && ws_->Send(m3.data(), w.size()) && session_.isEstablished();
	}

	/* The long-lived POST that carries the control messages both ways. */
	bool OpenControl()
	{
		std::lock_guard<std::mutex> lock(mu_);
		core::ApplicationRequestView req;
		req.verb = "POST";
		req.path = control::kControlPath;
		req.end_body = false;
		control_stream_ = next_stream_++;
		return SendRequestLocked(core::ServiceType::Gadget, control_stream_, req);
	}

	bool SendControl(std::string_view json)
	{
		const Bytes framed = control::Frame(json);
		if (framed.size() > control::kMaxControlMessage)
			return false;
		std::lock_guard<std::mutex> lock(mu_);
		if (!running_)
			return false;
		Bytes svc(framed.size() + 512), env(framed.size() + 512);
		core::BodyChunkView chunk;
		chunk.data = cs(framed);
		chunk.end_body = false;
		return Drain(session_.StartOutboundBodyChunk(core::ServiceType::Gadget, control_stream_, chunk, bs(svc), bs(env)));
	}

	/* POST /chat/stream on the daemon, with done called when the Muse has answered or the link ends. */
	bool SendChat(const std::string &body, std::function<void(bool)> done)
	{
		const std::string request_id = Uuid4(backend_);
		const core::HeaderView headers[3] = {{"Content-Type", "application/json"},
						     {"x-request-id", request_id},
						     {"x-app-id", control::kAppId}};
		core::ApplicationRequestView req;
		req.verb = "POST";
		req.path = control::kChatPath;
		req.headers = core::Span<const core::HeaderView>(headers, 3);
		req.body = core::ConstByteSpan(reinterpret_cast<const uint8_t *>(body.data()), body.size());
		req.end_body = true;
		std::lock_guard<std::mutex> lock(mu_);
		if (!running_)
			return false;
		const int64_t stream = next_stream_++;
		pending_[stream].done = std::move(done);
		if (!SendRequestLocked(core::ServiceType::Daemon, stream, req)) {
			pending_.erase(stream);
			return false;
		}
		return true;
	}

	void MarkRunning()
	{
		std::lock_guard<std::mutex> lock(mu_);
		running_ = true;
	}

	/* Decrypts one WebSocket message. The frame's data is copied out of the scratch. */
	Event Inbound(const Bytes &message)
	{
		Event ev;
		std::lock_guard<std::mutex> lock(mu_);
		core::HeaderView headers[16];
		auto res = session_.ProcessInboundWebSocketPayload(cs(message), bs(plain_), bs(whole_),
								   core::Span<core::HeaderView>(headers, 16));
		if (!res.ok() || res.frame_status == core::InboundFrameStatus::Violation) {
			ev.failed = true;
			return ev;
		}
		if (res.frame_status != core::InboundFrameStatus::Complete)
			return ev;
		const core::DecodedServiceFrame &f = res.frame;
		ev.complete = true;
		ev.stream_id = f.stream_id;
		ev.kind = f.kind;
		if (f.kind == core::ServiceFrameKind::Response) {
			ev.status = f.response.status;
			ev.end_body = f.response.end_body;
			ev.data.assign(f.response.body.data(), f.response.body.data() + f.response.body.size());
		} else if (f.kind == core::ServiceFrameKind::BodyChunk) {
			ev.end_body = f.body_chunk.end_body;
			ev.data.assign(f.body_chunk.data.data(), f.body_chunk.data.data() + f.body_chunk.data.size());
		} else if (f.kind == core::ServiceFrameKind::Reset) {
			ev.reason = std::string(f.reset.reason);
		}
		return ev;
	}

	int64_t control_stream() const { return control_stream_; }

	/* A response or chunk on a request this side made: when it is whole, the callback to run and what to tell it. */
	std::optional<std::pair<std::function<void(bool)>, bool>> OnReply(const Event &ev)
	{
		std::lock_guard<std::mutex> lock(mu_);
		auto it = pending_.find(ev.stream_id);
		if (it == pending_.end())
			return std::nullopt;
		Pending &p = it->second;
		bool finished = ev.end_body, accepted = false;
		if (ev.kind == core::ServiceFrameKind::Reset) {
			finished = true;
		} else if (ev.kind == core::ServiceFrameKind::Response) {
			p.status = ev.status;
		} else if (!p.status) {
			finished = true; /* a body with no head first */
			p.status = -1;
		}
		if (p.body.size() + ev.data.size() > kMaxResponse) {
			p.status = -1;
			finished = true;
		} else {
			p.body.append(reinterpret_cast<const char *>(ev.data.data()), ev.data.size());
		}
		if (!finished)
			return std::nullopt;
		/* Muse acknowledges a message with a 2xx and a JSON object (link_client.acknowledgement). */
		accepted = p.status >= 200 && p.status < 300 && json::ParseObject(p.body);
		auto done = std::move(p.done);
		pending_.erase(it);
		return std::make_pair(std::move(done), accepted);
	}

	/* The link is over: every request still waiting is told it failed. */
	std::vector<std::function<void(bool)>> Finish()
	{
		std::lock_guard<std::mutex> lock(mu_);
		running_ = false;
		std::vector<std::function<void(bool)>> waiting;
		for (auto &[id, p] : pending_)
			waiting.push_back(std::move(p.done));
		pending_.clear();
		return waiting;
	}

	bool closing() const { return closing_; }

private:
	struct Pending {
		std::function<void(bool)> done;
		int status = 0;
		std::string body;
	};

	bool SendRequestLocked(core::ServiceType service, int64_t stream, const core::ApplicationRequestView &req)
	{
		const size_t room = req.body.size() + 1024;
		Bytes svc(room), env(room);
		return Drain(session_.StartOutboundApplicationRequest(service, stream, req, bs(svc), bs(env)));
	}

	/* Writes out what the core has encrypted; any failure ends the connection, since the cipher state is then unsure. */
	bool Drain(core::StatusWithSize started)
	{
		bool ok = started.ok();
		while (ok && session_.HasOutboundWebSocketPayload()) {
			core::StatusWithSize w = session_.WriteNextOutboundWebSocketPayload(bs(out_));
			ok = w.ok() && ws_->Send(out_.data(), w.size());
		}
		if (!ok)
			ws_->Close();
		return ok;
	}

	std::mutex mu_;
	std::unique_ptr<WebSocket> ws_;
	noise::BcryptCryptoBackend backend_;
	core::ClientSession session_;
	Bytes out_, plain_, whole_;
	int64_t next_stream_ = 1, control_stream_ = 0;
	bool running_ = false;
	std::atomic<bool> closing_{false};
	std::map<int64_t, Pending> pending_;
};

} // namespace

std::string_view to_string(LinkState state) noexcept
{
	switch (state) {
	case LinkState::Connecting: return "connecting";
	case LinkState::Online: return "online";
	case LinkState::Offline: return "offline";
	case LinkState::AuthRejected: return "auth_rejected";
	case LinkState::Forbidden: return "forbidden";
	case LinkState::Unpaired: return "unpaired";
	case LinkState::Stopped: return "stopped";
	}
	return "unknown";
}

struct Session::Impl {
	Config config;
	Callbacks callbacks;
	detail::SocketFactory factory;
	detail::Timing timing;
	control::Device device;
	control::CommandSpecs specs;
	std::map<std::string, std::function<CommandResult(std::string_view)>> handlers;

	std::mutex mu; /* stop, started, conn, state */
	std::condition_variable wake;
	bool stop = false, started = false;
	std::shared_ptr<Connection> conn;
	LinkState state = LinkState::Offline;
	std::thread thread;

	void Post(std::function<void()> task)
	{
		if (callbacks.executor)
			callbacks.executor(std::move(task));
		else
			task();
	}

	void Log(std::string_view line)
	{
		if (callbacks.on_log)
			callbacks.on_log(line);
	}

	void SetState(LinkState next)
	{
		{
			std::lock_guard<std::mutex> lock(mu);
			if (state == next)
				return;
			state = next;
		}
		if (callbacks.on_state)
			Post([cb = callbacks.on_state, next] { cb(next); });
	}

	/* True once Stop() has been asked for. */
	bool Stopping()
	{
		std::lock_guard<std::mutex> lock(mu);
		return stop;
	}

	/* Sleeps for delay, or until Stop(). True when it was stopped. */
	bool Sleep(milliseconds delay)
	{
		std::unique_lock<std::mutex> lock(mu);
		return wake.wait_for(lock, delay, [&] { return stop; });
	}

	void Loop();
	Outcome Serve(const std::shared_ptr<Connection> &c);
	void Invoke(const std::shared_ptr<Connection> &c, const control::Inbound &in);
	void Finish(const std::shared_ptr<Connection> &c);
};

void Session::Impl::Loop()
{
	milliseconds floor{0};
	int failures = 0;
	bool first = true, auth_retried = false;
	while (!Stopping()) {
		SetState(LinkState::Connecting);
		if (!first && callbacks.reload) {
			/* service.py fetches the VM list (refreshing the device token when due) before every connection. */
			Config next = config;
			const Reload r = callbacks.reload(next);
			if (r == Reload::Unpaired) {
				Log("the pairing is gone; the link stops");
				SetState(LinkState::Unpaired);
				return;
			}
			if (r == Reload::Updated && !next.vm_id.empty() && next.vm_id.size() <= 256 &&
			    !next.vm_auth_token.empty() && PlainText(next.vm_auth_token)) {
				config.vm_id = next.vm_id;
				config.vm_auth_token = next.vm_auth_token;
			}
			if (Stopping())
				break;
		}
		first = false;
		const auto began = std::chrono::steady_clock::now();
		noise::BcryptCryptoBackend be;
		Log("connecting; bearer " + Fingerprint(be, config.vm_auth_token));

		detail::ConnectRequest request;
		request.endpoint.host = config.noise_host;
		request.endpoint.target = std::string(control::kNoisePath) + "?vm_id=" + UriComponent(config.vm_id);
		request.bearer = config.vm_auth_token;
		request.user_agent = "musegadget-windows/" + config.version + " (Windows)";
		WsConnect connect = factory(request);

		Outcome outcome = Outcome::Closed;
		LinkState refused = LinkState::Offline;
		if (!connect.socket && connect.http_status == 401 && callbacks.reload && !auth_retried) {
			/* The bearer may be stale: fetch a fresh one and redial once before reporting it. */
			Log("the VM bearer was refused (HTTP 401); fetching a fresh one");
			auth_retried = true;
			continue;
		}
		if (connect.socket)
			auth_retried = false;
		if (!connect.socket) {
			if (connect.http_status == 401)
				refused = LinkState::AuthRejected;
			else if (connect.http_status == 403)
				refused = LinkState::Forbidden;
			Log("could not connect: " + (connect.http_status ? "HTTP " + std::to_string(connect.http_status) : "no answer"));
			if (connect.http_status >= 502 && connect.http_status <= 504 && callbacks.on_unreachable)
				Post(callbacks.on_unreachable);
		} else {
			auto c = std::make_shared<Connection>(std::move(connect.socket));
			{
				std::lock_guard<std::mutex> lock(mu);
				conn = c;
				if (stop)
					c->Close();
			}
			outcome = Serve(c);
			Finish(c);
			std::lock_guard<std::mutex> lock(mu);
			conn.reset();
		}
		if (outcome == Outcome::Stopped || Stopping())
			break;
		if (outcome == Outcome::Unpaired) {
			SetState(LinkState::Unpaired);
			return;
		}
		if (outcome == Outcome::Forbidden)
			refused = LinkState::Forbidden;

		/* service.py: a session that held for a while resets the backoff and, if it just closed, reconnects soon; a
		 * refusal makes the waits at least auth_floor. */
		const bool healthy = std::chrono::steady_clock::now() - began >= timing.healthy_after;
		if (healthy) {
			failures = 0;
			floor = milliseconds{0};
		}
		if (refused != LinkState::Offline)
			floor = timing.auth_floor;
		SetState(refused);
		milliseconds delay = timing.healthy_reconnect;
		if (!(healthy && outcome == Outcome::Closed)) {
			const long long cap = timing.backoff_max.count();
			long long d = timing.backoff_base.count();
			for (int i = 0; i < std::min(failures, 16) && d < cap; i++)
				d *= 2;
			delay = std::max(milliseconds(std::min(d, cap)), floor);
			failures++;
		}
		Log("reconnecting in " + std::to_string(delay.count()) + " ms");
		if (Sleep(delay))
			break;
	}
	SetState(LinkState::Stopped);
}

Outcome Session::Impl::Serve(const std::shared_ptr<Connection> &c)
{
	WebSocket &ws = c->ws();
	ws.SetReceiveTimeout(kHandshakeTimeoutMs);
	if (!c->Handshake()) {
		Log("Noise handshake failed");
		return Stopping() ? Outcome::Stopped : Outcome::Closed;
	}
	ws.SetReceiveTimeout(0);
	Log("Noise session established");

	const std::string register_id = Uuid4(c->backend());
	const std::string register_message = control::RegisterMessage(device, specs, register_id);
	if (control::Frame(register_message).size() > control::kMaxControlMessage) {
		Log("link.register exceeds the VM's control message budget");
		return Outcome::Forbidden;
	}
	if (!c->OpenControl()) {
		Log("could not open the control stream");
		return Outcome::Closed;
	}
	c->MarkRunning();
	if (!c->SendControl(register_message))
		return Outcome::Closed;
	Log("sent link.register as " + device.node_id);

	control::MessageDecoder decoder;
	Bytes message;
	for (;;) {
		const WebSocket::Recv r = ws.Receive(message);
		if (r != WebSocket::Recv::Message) {
			Log("control connection closed");
			return Stopping() ? Outcome::Stopped : Outcome::Closed;
		}
		Connection::Event ev = c->Inbound(message);
		if (ev.failed) {
			Log("could not decrypt a message; ending the connection");
			return Outcome::Closed;
		}
		if (!ev.complete)
			continue;
		if (ev.stream_id != c->control_stream()) {
			if (auto reply = c->OnReply(ev))
				Post([done = std::move(reply->first), accepted = reply->second] { if (done) done(accepted); });
			continue;
		}
		if (ev.kind == core::ServiceFrameKind::Reset) {
			Log("control stream reset");
			return Outcome::Closed;
		}
		if (ev.kind == core::ServiceFrameKind::Response && (ev.status < 200 || ev.status >= 300)) {
			Log("/api/gadget/control refused: HTTP " + std::to_string(ev.status));
			return ev.status == 403 ? Outcome::Forbidden : Outcome::Closed;
		}
		if (ev.kind != core::ServiceFrameKind::Response && ev.kind != core::ServiceFrameKind::BodyChunk)
			continue;
		std::vector<std::string> messages;
		const bool framing_ok = decoder.Feed(ev.data.data(), ev.data.size(), messages);
		for (const std::string &text : messages) {
			const control::Inbound in = control::Classify(text, register_id);
			switch (in.kind) {
			case control::Inbound::Kind::RegisterReply:
				if (!in.ok) {
					Log("link.register rejected");
					return Outcome::Forbidden;
				}
				Log("registered with the Muse");
				SetState(LinkState::Online);
				break;
			case control::Inbound::Kind::Unpaired:
				Log("the Muse removed this device");
				return Outcome::Unpaired;
			case control::Inbound::Kind::Invoke:
				Invoke(c, in);
				break;
			case control::Inbound::Kind::Ignore:
				break;
			}
		}
		if (!framing_ok) {
			Log("inbound control message too large");
			return Outcome::Closed;
		}
		if (ev.end_body) {
			Log("control stream ended by the VM");
			return Outcome::Closed;
		}
	}
}

void Session::Impl::Invoke(const std::shared_ptr<Connection> &c, const control::Inbound &in)
{
	const auto reply = [c, id = in.id_raw](bool ok, std::string_view payload, std::string_view error) {
		c->SendControl(control::ResultMessage(id, ok, payload, error));
	};
	if (!in.command_is_string) {
		reply(false, {}, "command must be a string");
		return;
	}
	Log("invoke " + in.command); /* the name is the app's own; params and results are never logged */
	if (in.command == control::kGuideCommand && !device.guide.empty()) {
		reply(true, "{\"format\":\"markdown\",\"guide\":" + json::Quote(device.guide) + "}", {});
		return;
	}
	const auto it = handlers.find(in.command);
	if (it == handlers.end()) {
		reply(false, {}, "unknown command");
		return;
	}
	Post([handler = it->second, params = in.params, reply] {
		CommandResult result;
		try {
			result = handler(params);
		} catch (...) {
			result = CommandResult::Error("command failed"); /* the exception's text can carry parameters */
		}
		if (result.ok && !json::IsValid(result.payload_json))
			result = CommandResult::Error("command failed");
		reply(result.ok, result.payload_json, result.error);
	});
}

void Session::Impl::Finish(const std::shared_ptr<Connection> &c)
{
	c->Close();
	for (auto &done : c->Finish())
		if (done)
			Post([done = std::move(done)] { done(false); });
}

Session::Session(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

Session::~Session()
{
	Stop();
}

std::unique_ptr<Session> detail::Hooks::Create(Config config, Callbacks callbacks, SocketFactory factory, Timing timing,
					       std::string *error)
{
	const auto fail = [&](const char *why) -> std::unique_ptr<Session> {
		if (error)
			*error = why;
		return nullptr;
	};
	if (config.vm_id.empty() || config.vm_id.size() > 256)
		return fail("vm_id is required");
	if (config.vm_auth_token.empty() || !PlainText(config.vm_auth_token))
		return fail("vm_auth_token is required, printable ASCII without spaces");
	if (config.node_id.empty() || config.display_name.empty() || config.version.empty())
		return fail("node_id, display_name and version are required");
	if (!control::ValidModelId(config.model_id))
		return fail("model_id must be 1 to 64 lowercase letters, digits and hyphens");
	if (!control::ValidModelName(config.model_name))
		return fail("model_name must be 1 to 128 printable ASCII characters, without \" or backslash");
	if (!config.guide.empty() && !control::ValidGuide(config.guide))
		return fail("guide must be 1 to 4096 bytes of UTF-8");
	if (config.noise_host.empty() || !PlainText(config.noise_host))
		return fail("noise_host is not a host name");

	auto impl = std::make_unique<Session::Impl>();
	impl->device = {config.node_id, config.display_name, config.version, config.model_id, config.model_name, config.guide};
	impl->config = std::move(config);
	impl->callbacks = std::move(callbacks);
	impl->factory = std::move(factory);
	impl->timing = timing;
	return std::unique_ptr<Session>(new Session(std::move(impl)));
}

std::unique_ptr<Session> Session::Create(Config config, Callbacks callbacks, std::string *error)
{
	if (config.noise_host != kDefaultNoiseHost) {
		/* Pairing names the Noise host, and only Muse's own is dialled with the bearer: other names under the same
		 * domains are not Muse's ingress (server_hosts.py). */
		if (error)
			*error = "noise_host must be " + std::string(kDefaultNoiseHost);
		return nullptr;
	}
	return detail::Hooks::Create(
	    std::move(config), std::move(callbacks),
	    [](const detail::ConnectRequest &r) {
		    return WinHttpWebSocketConnect(r.endpoint, r.bearer, r.user_agent, kHandshakeTimeoutMs);
	    },
	    detail::Timing{}, error);
}

bool Session::RegisterCommand(Command command, std::string *error)
{
	const auto fail = [&](const char *why) {
		if (error)
			*error = why;
		return false;
	};
	std::lock_guard<std::mutex> lock(impl_->mu);
	if (impl_->started)
		return fail("commands are registered before Start()");
	if (!control::ValidCommandName(command.name))
		return fail("the name must be lowercase words joined by dots, not starting with system. file. device. link.");
	if (command.description.empty() || !json::IsValid(json::Quote(command.description)))
		return fail("description is required, UTF-8");
	if (!control::ValidParams(command.required) || !control::ValidParams(command.optional))
		return fail("required and optional must be JSON objects of {\"type\": ..., \"description\": ...}");
	std::vector<json::Member> required, optional;
	json::ParseObject(command.required, &required);
	json::ParseObject(command.optional, &optional);
	for (const json::Member &m : required)
		if (json::Find(optional, m.key))
			return fail("a parameter is both required and optional");
	if (command.timeout_ms < 1 || command.timeout_ms > 600000)
		return fail("timeout_ms must be 1 to 600000");
	if (!command.handler)
		return fail("a handler is required");
	if (impl_->handlers.count(command.name))
		return fail("that command is already registered");
	impl_->specs[command.name] = {command.description, command.required, command.optional,
				      command.timeout_ms + control::kTimeoutGraceMs};
	impl_->handlers[command.name] = std::move(command.handler);
	return true;
}

void Session::Start()
{
	std::lock_guard<std::mutex> lock(impl_->mu);
	if (impl_->started)
		return;
	impl_->started = true;
	impl_->thread = std::thread([impl = impl_.get()] { impl->Loop(); });
}

bool Session::SendUserMessage(std::string text, std::function<void(bool)> done)
{
	std::shared_ptr<Connection> c;
	{
		std::lock_guard<std::mutex> lock(impl_->mu);
		c = impl_->conn;
	}
	if (!c || text.empty() || text.size() > kMaxChatMessage || !json::IsValid(json::Quote(text)))
		return false;
	const std::string body = control::ChatBody(text, impl_->config.node_id);
	if (body.size() > kMaxInlineRequest)
		return false;
	return c->SendChat(body, std::move(done));
}

void Session::Stop()
{
	std::shared_ptr<Connection> c;
	{
		std::lock_guard<std::mutex> lock(impl_->mu);
		impl_->stop = true;
		c = impl_->conn;
	}
	impl_->wake.notify_all();
	if (c)
		c->Close();
	if (impl_->thread.joinable() && impl_->thread.get_id() != std::this_thread::get_id())
		impl_->thread.join();
}

LinkState Session::state() const
{
	std::lock_guard<std::mutex> lock(impl_->mu);
	return impl_->state;
}

} // namespace muse::gadget

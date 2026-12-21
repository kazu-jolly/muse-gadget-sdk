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

/*
 * The Noise client session against the Linux SDK's own implementation. This program is the gadget (initiator); it
 * starts the command given in argv as the VM (windows/tests/noise_peer.py under uv) and talks to it over pipes, one
 * websocket payload per length-prefixed message. With no command it exits 77, which CTest reports as skipped.
 */

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <xplat/noise/core/ClientSession.h>

#include "noise/BcryptCryptoBackend.h"

namespace core = musegadgets::noise::core;
using Bytes = std::vector<uint8_t>;

static int failures;

#define CHECK(c) \
	do { \
		if (!(c)) { \
			std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
			failures++; \
		} \
	} while (0)

static core::ConstByteSpan cs(const Bytes &b)
{
	return core::ConstByteSpan(b.data(), b.size());
}

static core::ByteSpan bs(Bytes &b)
{
	return core::ByteSpan(b.data(), b.size());
}

static Bytes pattern(size_t n)
{
	Bytes b(n);
	for (size_t i = 0; i < n; i++)
		b[i] = static_cast<uint8_t>(i % 251);
	return b;
}

static Bytes keyrange(uint8_t first)
{
	Bytes b(32);
	for (size_t i = 0; i < b.size(); i++)
		b[i] = static_cast<uint8_t>(first + i);
	return b;
}

/* The child process and its pipes. */
class Peer {
public:
	bool start(const std::wstring &cmdline)
	{
		SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
		HANDLE child_in = nullptr, child_out = nullptr;
		if (!CreatePipe(&child_in, &to_, &sa, 0) || !CreatePipe(&from_, &child_out, &sa, 0))
			return false;
		SetHandleInformation(to_, HANDLE_FLAG_INHERIT, 0);
		SetHandleInformation(from_, HANDLE_FLAG_INHERIT, 0);
		STARTUPINFOW si{};
		si.cb = sizeof si;
		si.dwFlags = STARTF_USESTDHANDLES;
		si.hStdInput = child_in;
		si.hStdOutput = child_out;
		si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
		PROCESS_INFORMATION pi{};
		std::wstring cmd = cmdline;
		bool ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi) != 0;
		CloseHandle(child_in);
		CloseHandle(child_out);
		if (ok) {
			proc_ = pi.hProcess;
			CloseHandle(pi.hThread);
		}
		return ok;
	}

	bool write_msg(const Bytes &m)
	{
		Bytes framed(4 + m.size());
		const uint32_t n = static_cast<uint32_t>(m.size());
		std::memcpy(framed.data(), &n, 4); /* little-endian host */
		if (!m.empty())
			std::memcpy(framed.data() + 4, m.data(), m.size());
		return write_all(framed.data(), framed.size());
	}

	bool read_msg(Bytes &m)
	{
		uint32_t n = 0;
		if (!read_all(&n, 4) || n > (1u << 24))
			return false;
		m.resize(n);
		return n == 0 || read_all(m.data(), n);
	}

	/* Closes the child's stdin, which ends its loop, and returns its exit code (-1 on timeout). */
	int finish()
	{
		CloseHandle(to_);
		to_ = nullptr;
		if (WaitForSingleObject(proc_, 30000) != WAIT_OBJECT_0) {
			TerminateProcess(proc_, 1);
			return -1;
		}
		DWORD code = 1;
		GetExitCodeProcess(proc_, &code);
		return static_cast<int>(code);
	}

private:
	bool write_all(const void *p, size_t n)
	{
		const auto *b = static_cast<const uint8_t *>(p);
		while (n) {
			DWORD w = 0;
			if (!WriteFile(to_, b, static_cast<DWORD>(n), &w, nullptr) || !w)
				return false;
			b += w;
			n -= w;
		}
		return true;
	}

	bool read_all(void *p, size_t n)
	{
		auto *b = static_cast<uint8_t *>(p);
		while (n) {
			DWORD r = 0;
			if (!ReadFile(from_, b, static_cast<DWORD>(n), &r, nullptr) || !r)
				return false;
			b += r;
			n -= r;
		}
		return true;
	}

	HANDLE to_ = nullptr, from_ = nullptr, proc_ = nullptr;
};

struct Reply {
	bool ok = false;
	int status = 0;
	std::string path, service, verb;
	Bytes body;
};

class Client {
public:
	explicit Client(Peer &peer) : peer_(peer), session_(be_) {}

	bool handshake()
	{
		/* The keys the Python peer expects (noise_peer.py): injected through the core's test hooks. */
		const Bytes e = keyrange(0x10), s = keyrange(0x20);
		Bytes e_pub(32), s_pub(32);
		if (!be_.X25519PublicFromPrivate(cs(e), bs(e_pub)).ok() || !be_.X25519PublicFromPrivate(cs(s), bs(s_pub)).ok() ||
		    !session_.SetEphemeralKeypairForTesting(cs(e), cs(e_pub)).ok() ||
		    !session_.SetStaticKeypairForTesting(cs(s), cs(s_pub)).ok())
			return false;

		Bytes buf(1024);
		core::StatusWithSize w = session_.WriteHandshakeMessage1(bs(buf));
		if (!w.ok() || !peer_.write_msg(Bytes(buf.begin(), buf.begin() + w.size())))
			return false;

		Bytes msg2, hello(256);
		size_t hello_len = 0;
		if (!peer_.read_msg(msg2) || !session_.ReadHandshakeMessage2(cs(msg2), bs(hello), hello_len).ok())
			return false;
		CHECK(std::string(hello.begin(), hello.begin() + hello_len) == "muse-vm-hello");

		w = session_.WriteHandshakeMessage3(core::ConstByteSpan(), bs(buf));
		if (!w.ok() || !peer_.write_msg(Bytes(buf.begin(), buf.begin() + w.size())))
			return false;
		CHECK(session_.isEstablished());

		return true;
	}

	/* One POST through the session, and the decoded reply. A tampered reply gives ok == false. */
	Reply request(const std::string &path, const Bytes &body, core::ServiceType service)
	{
		Reply r;
		const core::HeaderView hdr[1] = {{"x-test", "1"}};
		core::ApplicationRequestView req;
		req.verb = "POST";
		req.path = path;
		req.headers = core::Span<const core::HeaderView>(hdr, 1);
		req.body = cs(body);
		req.end_body = true;

		Bytes svc(body.size() + 512), env(body.size() + 512), ws(core::ClientSession::kMaxOutboundWebSocketPayloadSize);
		if (!session_.StartOutboundApplicationRequest(service, next_stream_, req, bs(svc), bs(env)).ok())
			return r;
		while (session_.HasOutboundWebSocketPayload()) {
			core::StatusWithSize w = session_.WriteNextOutboundWebSocketPayload(bs(ws));
			if (!w.ok() || !peer_.write_msg(Bytes(ws.begin(), ws.begin() + w.size())))
				return r;
		}

		Bytes in, plain(70000), reassembled(1 << 20);
		core::HeaderView headers[8];
		for (;;) {
			if (!peer_.read_msg(in))
				return r;
			auto res = session_.ProcessInboundWebSocketPayload(cs(in), bs(plain), bs(reassembled),
									   core::Span<core::HeaderView>(headers, 8));
			if (res.frame_status == core::InboundFrameStatus::NeedMore && res.ok())
				continue;
			if (res.frame_status != core::InboundFrameStatus::Complete || !res.ok())
				return r;
			const auto &f = res.frame;
			if (f.kind != core::ServiceFrameKind::Response || f.stream_id != next_stream_)
				return r;
			r.status = f.response.status;
			for (size_t i = 0; i < f.response.headers.size(); i++) {
				const core::HeaderView &h = f.response.headers[i];
				if (h.key == "x-path")
					r.path = std::string(h.value);
				else if (h.key == "x-service")
					r.service = std::string(h.value);
				else if (h.key == "x-verb")
					r.verb = std::string(h.value);
			}
			r.body.assign(f.response.body.data(), f.response.body.data() + f.response.body.size());
			r.ok = true;
			next_stream_++;
			return r;
		}
	}

	bool established() const { return session_.isEstablished(); }

	/* What /echo must answer: the SHA-256 of the body and its length. */
	Bytes echo_expected(const Bytes &body)
	{
		Bytes d(32 + 4);
		(void)be_.Sha256(cs(body), core::ByteSpan(d.data(), 32));
		const uint32_t n = static_cast<uint32_t>(body.size());
		for (int i = 0; i < 4; i++)
			d[32 + i] = static_cast<uint8_t>(n >> (24 - 8 * i));
		return d;
	}

private:
	Peer &peer_;
	muse::gadget::noise::BcryptCryptoBackend be_;
	core::ClientSession session_;
	int64_t next_stream_ = 1;
};

static std::wstring command_line(int argc, char **argv)
{
	std::wstring out;
	for (int i = 1; i < argc; i++) {
		const int n = MultiByteToWideChar(CP_UTF8, 0, argv[i], -1, nullptr, 0);
		std::wstring w(static_cast<size_t>(n), L'\0');
		MultiByteToWideChar(CP_UTF8, 0, argv[i], -1, w.data(), n);
		w.resize(static_cast<size_t>(n) - 1);
		out += (i > 1 ? L" \"" : L"\"") + w + L"\"";
	}
	return out;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		std::printf("noise_interop_test: no peer command (uv not found), skipped\n");
		return 77;
	}
	Peer peer;
	if (!peer.start(command_line(argc, argv))) {
		std::printf("FAIL: cannot start the peer\n");
		return 1;
	}
	Client c(peer);
	if (!c.handshake()) {
		std::printf("FAIL: handshake\n");
		peer.finish();
		return 1;
	}

	/* Request bodies around the 65489-byte chunk size (the envelope adds a little, so these split), and empty. */
	for (size_t n : {size_t(0), size_t(1), size_t(60000), size_t(65489), size_t(200000)}) {
		const Bytes body = pattern(n);
		Reply r = c.request("/echo", body, core::ServiceType::Gadget);
		CHECK(r.ok && r.status == 200 && r.path == "/echo" && r.verb == "POST" && r.service == "6");
		CHECK(r.body == c.echo_expected(body));
	}
	/* The other services map to their envelope values. */
	{
		Reply r = c.request("/echo", {}, core::ServiceType::Daemon);
		CHECK(r.ok && r.service == "0");
	}
	/* Responses that need reassembly, and one with no body. */
	for (size_t n : {size_t(0), size_t(1), size_t(65489), size_t(150000)}) {
		Reply r = c.request("/blob/" + std::to_string(n), {}, core::ServiceType::Gadget);
		CHECK(r.ok && r.status == 200 && r.body == pattern(n));
	}
	{
		Reply r = c.request("/empty", {}, core::ServiceType::Gadget);
		CHECK(r.ok && r.status == 204 && r.body.empty());
	}
	CHECK(c.established());

	/* A reply with a flipped tag bit is refused, and the session is over. */
	Reply bad = c.request("/tamper", {}, core::ServiceType::Gadget);
	CHECK(!bad.ok);
	CHECK(!c.established());

	const int code = peer.finish();
	CHECK(code == 0);
	if (failures == 0)
		std::printf("noise_interop_test: ok\n");
	return failures ? 1 : 0;
}

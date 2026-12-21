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

#include "ws.h"

#include <windows.h>
#include <winhttp.h>

#include <atomic>
#include <mutex>

namespace muse::gadget {

namespace {

/* The most the Linux client takes in one message (link_client.py, max_size). */
constexpr size_t kMaxMessage = 128 * 1024;
constexpr DWORD kKeepAliveMs = 20000;

std::wstring Widen(std::string_view s)
{
	if (s.empty())
		return {};
	const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
	std::wstring w(static_cast<size_t>(n > 0 ? n : 0), L'\0');
	if (n > 0)
		MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
	return w;
}

class WinHttpSocket final : public WebSocket {
public:
	WinHttpSocket(HINTERNET session, HINTERNET connect, HINTERNET ws) : session_(session), connect_(connect), ws_(ws) {}

	~WinHttpSocket() override
	{
		Close();
		if (connect_)
			WinHttpCloseHandle(connect_);
		if (session_)
			WinHttpCloseHandle(session_);
	}

	bool Send(const uint8_t *data, size_t size) override
	{
		if (closed_ || size > MAXDWORD)
			return false;
		return WinHttpWebSocketSend(ws_, WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE,
					    const_cast<uint8_t *>(data), static_cast<DWORD>(size)) == ERROR_SUCCESS;
	}

	Recv Receive(std::vector<uint8_t> &message) override
	{
		message.clear();
		uint8_t buf[16 * 1024];
		bool text = false;
		for (;;) {
			if (closed_)
				return Recv::Closed;
			DWORD got = 0;
			WINHTTP_WEB_SOCKET_BUFFER_TYPE type;
			const DWORD err = WinHttpWebSocketReceive(ws_, buf, sizeof buf, &got, &type);
			if (err == ERROR_WINHTTP_TIMEOUT)
				return Recv::Timeout;
			if (err != ERROR_SUCCESS)
				return closed_ ? Recv::Closed : Recv::Error;
			if (type == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE)
				return Recv::Closed;
			text = text || type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE ||
			       type == WINHTTP_WEB_SOCKET_UTF8_FRAGMENT_BUFFER_TYPE;
			if (message.size() + got > kMaxMessage)
				return Recv::Error;
			message.insert(message.end(), buf, buf + got);
			if (type == WINHTTP_WEB_SOCKET_BINARY_MESSAGE_BUFFER_TYPE ||
			    type == WINHTTP_WEB_SOCKET_UTF8_MESSAGE_BUFFER_TYPE) {
				if (!text)
					return Recv::Message;
				message.clear(); /* a text message: the Noise connection carries none */
				text = false;
			}
		}
	}

	void SetReceiveTimeout(int milliseconds) override
	{
		/* WinHTTP: 0 would mean "none" only at some versions; INT_MAX-ish is as good as forever. */
		DWORD ms = milliseconds > 0 ? static_cast<DWORD>(milliseconds) : 0x7fffffff;
		WinHttpSetOption(ws_, WINHTTP_OPTION_RECEIVE_TIMEOUT, &ms, sizeof ms);
	}

	void Close() override
	{
		std::lock_guard<std::mutex> lock(close_mu_);
		if (closed_.exchange(true))
			return;
		/* A close frame, then the handle: closing it is what wakes a Receive blocked on another thread. */
		WinHttpWebSocketClose(ws_, WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS, nullptr, 0);
		WinHttpCloseHandle(ws_);
	}

private:
	HINTERNET session_, connect_, ws_;
	std::atomic<bool> closed_{false};
	std::mutex close_mu_;
};

struct Handles {
	HINTERNET session = nullptr, connect = nullptr, request = nullptr;
	~Handles()
	{
		if (request)
			WinHttpCloseHandle(request);
		if (connect)
			WinHttpCloseHandle(connect);
		if (session)
			WinHttpCloseHandle(session);
	}
};

} // namespace

WsConnect WinHttpWebSocketConnect(const WsEndpoint &endpoint, std::string_view bearer, std::string_view user_agent,
				  int timeout_ms)
{
	WsConnect result;
	Handles h;
	h.session = WinHttpOpen(Widen(user_agent).c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
				WINHTTP_NO_PROXY_BYPASS, 0);
	if (!h.session)
		return result;
	WinHttpSetTimeouts(h.session, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
	h.connect = WinHttpConnect(h.session, Widen(endpoint.host).c_str(), endpoint.port, 0);
	if (!h.connect)
		return result;
	h.request = WinHttpOpenRequest(h.connect, L"GET", Widen(endpoint.target).c_str(), nullptr, WINHTTP_NO_REFERER,
				       WINHTTP_DEFAULT_ACCEPT_TYPES, endpoint.secure ? WINHTTP_FLAG_SECURE : 0);
	if (!h.request)
		return result;
	DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
	WinHttpSetOption(h.request, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof policy);
	DWORD keepalive = kKeepAliveMs;
	WinHttpSetOption(h.request, WINHTTP_OPTION_WEB_SOCKET_KEEPALIVE_INTERVAL, &keepalive, sizeof keepalive);
	if (!WinHttpSetOption(h.request, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0))
		return result;

	const std::wstring auth = L"Authorization: Bearer " + Widen(bearer);
	const BOOL sent = WinHttpSendRequest(h.request, auth.c_str(), static_cast<DWORD>(auth.size()),
					     WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
	SecureZeroMemory(const_cast<wchar_t *>(auth.data()), auth.size() * sizeof(wchar_t));
	if (!sent || !WinHttpReceiveResponse(h.request, nullptr))
		return result;

	DWORD status = 0, size = sizeof status;
	if (!WinHttpQueryHeaders(h.request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
				 WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX))
		return result;
	result.http_status = static_cast<int>(status);
	if (status != 101)
		return result;

	HINTERNET ws = WinHttpWebSocketCompleteUpgrade(h.request, 0);
	if (!ws)
		return result;
	WinHttpCloseHandle(h.request);
	h.request = nullptr;
	/* The socket owns the connection handles from here. */
	result.socket = std::make_unique<WinHttpSocket>(h.session, h.connect, ws);
	h.session = h.connect = nullptr;
	return result;
}

} // namespace muse::gadget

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

/* The WebSocket the link runs on: whole binary messages in and out. An interface so tests can stand in their own;
 * winhttp_ws.cpp is the real one. Internal. */
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace muse::gadget {

class WebSocket {
public:
	enum class Recv { Message, Closed, Error, Timeout };

	virtual ~WebSocket() = default;

	/* One binary message. False when the connection is gone. Calls are serialized by the caller. */
	virtual bool Send(const uint8_t *data, size_t size) = 0;

	/* Blocks for the next binary message (a fragmented one arrives whole; text messages are dropped). One thread at a
	 * time, which may be a different one than Send's. */
	virtual Recv Receive(std::vector<uint8_t> &message) = 0;

	/* How long Receive waits for a message, 0 for as long as it takes. */
	virtual void SetReceiveTimeout(int milliseconds) = 0;

	/* Ends the connection and wakes a blocked Receive. Safe from any thread, and more than once. */
	virtual void Close() = 0;
};

struct WsEndpoint {
	bool secure = true;
	std::string host;
	uint16_t port = 443;
	std::string target; /* path and query, such as "/v1/noise?vm_id=..." */
};

/* What a connection attempt came to: a socket, or the HTTP status that refused the upgrade (0: no answer at all). */
struct WsConnect {
	std::unique_ptr<WebSocket> socket;
	int http_status = 0;
};

/* A WebSocket upgrade over WinHTTP with the VM bearer in the Authorization header. A redirect is never followed:
 * the bearer must not leave the origin it was meant for. */
WsConnect WinHttpWebSocketConnect(const WsEndpoint &endpoint, std::string_view bearer, std::string_view user_agent,
				  int timeout_ms);

} // namespace muse::gadget

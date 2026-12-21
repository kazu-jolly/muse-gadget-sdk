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

/* What tests may swap in: the socket the link dials and the waits between attempts. Not installed, not part of the
 * public API, and nothing in Config reaches it: a release build of an app cannot turn it on. */
#pragma once

#include <chrono>
#include <functional>
#include <memory>
#include <string>

#include "muse_gadget/session.h"
#include "ws.h"

namespace muse::gadget::detail {

struct ConnectRequest {
	WsEndpoint endpoint; /* wss://<noise_host>/v1/noise?vm_id=... as the real link would dial it */
	std::string bearer;
	std::string user_agent;
};

using SocketFactory = std::function<WsConnect(const ConnectRequest &)>;

/* link_client.py / service.py's policy, in milliseconds. */
struct Timing {
	std::chrono::milliseconds backoff_base{2000};
	std::chrono::milliseconds backoff_max{60000};
	std::chrono::milliseconds auth_floor{15000};
	std::chrono::milliseconds healthy_after{30000};
	std::chrono::milliseconds healthy_reconnect{1000};
};

struct Hooks {
	/* As Session::Create, except the socket comes from factory and the host is not checked. */
	static std::unique_ptr<Session> Create(Config config, Callbacks callbacks, SocketFactory factory, Timing timing,
					       std::string *error = nullptr);
};

} // namespace muse::gadget::detail

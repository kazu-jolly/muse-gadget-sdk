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

/* The gadget's always-on link to the user's Muse VM: a WebSocket to the VM's Noise endpoint, the Noise XX handshake,
 * then the control channel. The app registers commands the Muse may invoke and can send the Muse a message. The
 * wire behaviour is the Linux SDK's (linux/src/musegadget/link_client.py). */
#pragma once

#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

namespace muse::gadget {

enum class LinkState {
	Connecting,   /* dialling, handshaking or registering */
	Online,       /* registered: the Muse sees this device and may invoke its commands */
	Offline,      /* the connection ended or failed; it reconnects after a delay */
	AuthRejected, /* the edge refused the VM bearer (HTTP 401): the app should fetch a fresh one; retries slowly */
	Forbidden,    /* authenticated but not allowed right now (HTTP 403 or a refused registration); retries slowly */
	Unpaired,     /* the Muse removed this device: the link has stopped for good */
	Stopped,      /* Stop() was called */
};

std::string_view to_string(LinkState state) noexcept;

/* What a connection needs. The VM id and its bearer come from the pairing (the Muse API's VM list); the SDK token
 * (mgst_...) is for pairing and token refresh, and is not part of the link. Neither is ever logged in full. */
struct Config {
	std::string vm_id;         /* the VM session id the pairing names */
	std::string vm_auth_token; /* that VM's bearer for the Noise upgrade */
	std::string node_id;       /* this device's id, "gadget-xxxxxx", as registered at pairing */
	std::string display_name;
	std::string version = "0.1.0";
	std::string model_id = "muse-gadget-windows";   /* 1 to 64 of a-z, 0-9, - */
	std::string model_name = "Windows gadget";      /* 1 to 128 printable ASCII, no " or \ */
	std::string guide;                              /* optional usage guide, Markdown, up to 4096 bytes */
	std::string noise_host = "hatch.metaaivm.com";  /* the only host the Muse app names; others are refused */
};

/* What Callbacks::reload came to. */
enum class Reload {
	Updated,  /* a fresh vm_id and vm_auth_token are in the config */
	Kept,     /* nothing new (the network, the API): the link dials with what it has */
	Unpaired, /* the pairing is gone (revoked, or a refused refresh token): the link stops, LinkState::Unpaired */
};

struct Callbacks {
	/* Runs everything the app is called with (state changes, command handlers, send results). It gets a task to run
	 * where it likes, such as a PostMessage to the UI thread. Unset: tasks run inline on the link's own thread, so a
	 * slow handler holds up the link. The task may run after Stop(); it is then harmless. */
	std::function<void(std::function<void()>)> executor;
	std::function<void(LinkState)> on_state;
	/* The edge answered the upgrade with 502, 503 or 504: it can't reach the VM, which is likely suspended and stays so
	 * until something wakes it (link_client.py's UNREACHABLE). Through the executor. WakeVm() (pairing.h) is the
	 * Linux service's answer; the link keeps retrying either way. */
	std::function<void()> on_unreachable;
	/* Before each reconnect, on the link's own thread (it may block on the network): put a fresh vm_id and
	 * vm_auth_token in the config it is given, as the Linux service fetches the VM list before every connection
	 * (refreshing the device token when it is due). Only those two fields are taken. ReloadSessionConfig (pairing.h)
	 * does it for the stored pairing. When the upgrade is refused with 401 it is called at once and the link redials
	 * once before it reports AuthRejected. Unset: the config never changes. */
	std::function<Reload(Config &config)> reload;
	/* Diagnostics, one line each, on the link's thread. Never holds a secret: credentials appear as length and a
	 * SHA-256 prefix only. */
	std::function<void(std::string_view)> on_log;
};

struct CommandResult {
	bool ok = true;
	std::string payload_json = "{}"; /* ok: the result, any JSON value */
	std::string error;               /* not ok: what to tell the Muse */

	static CommandResult Ok(std::string json = "{}") { return {true, std::move(json), {}}; }
	static CommandResult Error(std::string text) { return {false, {}, std::move(text)}; }
};

/* A command the Muse may invoke. Only commands registered here are advertised, and any other is refused. */
struct Command {
	std::string name;            /* "mascot.say": lowercase words joined by dots; not system. file. device. link. */
	std::string description;
	std::string required = "{}"; /* JSON object: {"text": {"type": "string", "description": "..."}} */
	std::string optional = "{}"; /* the same, for optional parameters; types: string integer number boolean object array */
	int timeout_ms = 30000;      /* how long the handler may run; the Muse waits 5 s longer */
	/* Gets the invoke's params as a JSON object. A thrown exception becomes an error result without its text. */
	std::function<CommandResult(std::string_view json_args)> handler;
};

namespace detail {
struct Hooks;
}

class Session {
public:
	/* Checks the config. Null (and the reason in *error) when something is wrong. Nothing is dialled yet. */
	static std::unique_ptr<Session> Create(Config config, Callbacks callbacks, std::string *error = nullptr);

	/* Advertises a command at registration, so call it before Start. False (and the reason in *error) for a name or
	 * parameter spec the Muse would not take, a duplicate, or a session that has started. */
	bool RegisterCommand(Command command, std::string *error = nullptr);

	/* Connects, and keeps the link up with the Linux client's backoff until Stop() or the Muse unpairs the device. */
	void Start();

	/* Posts a message to the Muse as coming from this device. False at once when the link is not up or the text is
	 * empty, not UTF-8 or over 32 KiB. Otherwise done(accepted) is told the Muse's answer (through the executor),
	 * or false when the link drops first. */
	bool SendUserMessage(std::string text, std::function<void(bool accepted)> done = {});

	/* Ends the link and waits for its thread; may take as long as a connection attempt (20 s) that is in flight.
	 * Not from inside a callback run inline. Also what the destructor does. */
	void Stop();

	LinkState state() const;

	~Session();
	Session(const Session &) = delete;
	Session &operator=(const Session &) = delete;

private:
	friend struct detail::Hooks;
	struct Impl;
	explicit Session(std::unique_ptr<Impl> impl);
	std::unique_ptr<Impl> impl_;
};

} // namespace muse::gadget

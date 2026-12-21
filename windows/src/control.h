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

/* The control channel's messages, as link_client.py sends and reads them: JSON, each prefixed with its length as a
 * little-endian u32 on the long-lived POST /api/gadget/control stream. Internal. */
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace muse::gadget::control {

inline constexpr std::string_view kNoisePath = "/v1/noise";
inline constexpr std::string_view kControlPath = "/api/gadget/control";
inline constexpr std::string_view kChatPath = "/chat/stream";
/* What the Linux client names itself in x-app-id. */
inline constexpr std::string_view kAppId = "musegadget";
inline constexpr std::string_view kGuideCommand = "device.guide";
/* The VM's documented limit per device control message, with its length prefix. */
inline constexpr size_t kMaxControlMessage = 256 * 1024;
inline constexpr size_t kMaxInboundMessage = 4 * 1024 * 1024;
/* The Muse waits this much longer than a command may run, so a timeout reaches it as an error. */
inline constexpr int kTimeoutGraceMs = 5000;

/* link.register's device description, and the commands it advertises (by name, so the order is stable). */
struct Device {
	std::string node_id, display_name, version, model_id, model_name;
	std::string guide; /* empty: none */
};

struct CommandSpec {
	std::string description;
	std::string required = "{}"; /* JSON objects of {"type": ..., "description": ...} */
	std::string optional = "{}";
	int timeout_ms = 0;
};

using CommandSpecs = std::map<std::string, CommandSpec>;

/* Parameter specs as the Muse takes them: an object whose members are {"type": one of string, integer, number,
 * boolean, object, array; "description": a string} and nothing else. */
bool ValidParams(std::string_view json);

/* A drop-in command's name: lowercase words joined by dots, at most 64, and not one of the prefixes the SDK and the
 * Muse keep (system. file. device. link.). */
bool ValidCommandName(std::string_view name);

/* model_id: 1 to 64 of [a-z0-9-]. model_name: 1 to 128 printable ASCII without " or \. */
bool ValidModelId(std::string_view id);
bool ValidModelName(std::string_view name);

/* The device guide (Markdown) must be 1 to 4096 bytes of UTF-8. */
bool ValidGuide(std::string_view guide);

/* The link.register request, unframed JSON. */
std::string RegisterMessage(const Device &device, const CommandSpecs &commands, std::string_view request_id);

/* The link.result for an invoke. id is the invoke's id exactly as it came (a raw JSON value). payload_json is the
 * payload of a success, and error is the text of a failure. */
std::string ResultMessage(std::string_view id_raw, bool ok, std::string_view payload_json, std::string_view error);

/* The POST /chat/stream body that sends one user message. */
std::string ChatBody(std::string_view message, std::string_view device_id);

/* json behind its u32 little-endian length. */
std::vector<uint8_t> Frame(std::string_view json);

/* Splits the control stream into messages. A message may span chunks. Empty messages (keepalives), malformed JSON
 * and anything but an object are dropped. A length over kMaxInboundMessage is an error and ends the stream. */
class MessageDecoder {
public:
	/* Appends the complete messages in data to out; false after a framing error. */
	bool Feed(const uint8_t *data, size_t size, std::vector<std::string> &out);

private:
	std::vector<uint8_t> buf_;
	bool failed_ = false;
};

struct Inbound {
	enum class Kind { Ignore, RegisterReply, Invoke, Unpaired } kind = Kind::Ignore;
	bool ok = false;           /* RegisterReply: the registration was accepted */
	std::string id_raw;        /* Invoke: the id, as sent */
	std::string command;       /* Invoke: its name */
	bool command_is_string = true;
	std::string params = "{}"; /* Invoke: the params object as sent, "{}" for anything else */
};

/* What one decoded message is, given the id of the link.register request. */
Inbound Classify(std::string_view message, std::string_view register_id);

} // namespace muse::gadget::control

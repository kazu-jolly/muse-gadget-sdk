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

#include "control.h"

#include <cstring>

#include "json.h"

namespace muse::gadget::control {

namespace {

bool Lower(char c)
{
	return c >= 'a' && c <= 'z';
}

bool Word(char c)
{
	return Lower(c) || (c >= '0' && c <= '9') || c == '_';
}

} // namespace

bool ValidParams(std::string_view text)
{
	std::vector<json::Member> params;
	if (!json::ParseObject(text, &params))
		return false;
	for (const json::Member &p : params) {
		std::vector<json::Member> spec;
		if (!json::ParseObject(p.raw, &spec) || spec.size() != 2)
			return false;
		const json::Member *type = json::Find(spec, "type"), *desc = json::Find(spec, "description");
		std::string t, d;
		if (!type || !desc || !json::DecodeString(type->raw, t) || !json::DecodeString(desc->raw, d))
			return false;
		if (t != "string" && t != "integer" && t != "number" && t != "boolean" && t != "object" && t != "array")
			return false;
	}
	return true;
}

bool ValidCommandName(std::string_view name)
{
	if (name.empty() || name.size() > 64)
		return false;
	for (std::string_view reserved : {"system.", "file.", "device.", "link."})
		if (name.substr(0, reserved.size()) == reserved)
			return false;
	/* [a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+ */
	size_t words = 0;
	bool start = true;
	for (char c : name) {
		if (start) {
			if (!Lower(c))
				return false;
			start = false;
			words++;
		} else if (c == '.') {
			start = true;
		} else if (!Word(c)) {
			return false;
		}
	}
	return !start && words >= 2;
}

bool ValidModelId(std::string_view id)
{
	if (id.empty() || id.size() > 64)
		return false;
	for (char c : id)
		if (!(Lower(c) || (c >= '0' && c <= '9') || c == '-'))
			return false;
	return true;
}

bool ValidModelName(std::string_view name)
{
	if (name.empty() || name.size() > 128)
		return false;
	for (char c : name)
		if (c < 0x20 || c > 0x7e || c == '"' || c == '\\')
			return false;
	return true;
}

bool ValidGuide(std::string_view guide)
{
	return !guide.empty() && guide.size() <= 4096 && json::IsValid(json::Quote(guide));
}

std::string RegisterMessage(const Device &device, const CommandSpecs &commands, std::string_view request_id)
{
	std::string out = "{\"type\":\"req\",\"id\":" + json::Quote(request_id) + ",\"method\":\"link.register\",\"params\":{";
	out += "\"node_id\":" + json::Quote(device.node_id);
	out += ",\"display_name\":" + json::Quote(device.display_name);
	out += ",\"platform\":\"windows\",\"version\":" + json::Quote(device.version);
	out += ",\"device_family\":\"gadget\",\"model_id\":" + json::Quote(device.model_id);
	out += ",\"metadata\":{\"model_name\":" + json::Quote(device.model_name) + "}";
	out += ",\"is_wakeup_supported\":false,\"commands_v2\":{";
	bool first = true;
	const auto add = [&](const std::string &name, const CommandSpec &spec) {
		if (!first)
			out += ",";
		first = false;
		out += json::Quote(name) + ":{\"description\":" + json::Quote(spec.description);
		out += ",\"required\":" + spec.required + ",\"optional\":" + spec.optional;
		if (spec.timeout_ms > 0)
			out += ",\"timeout_ms\":" + std::to_string(spec.timeout_ms);
		out += "}";
	};
	/* device.guide sorts among the names like any other (it is added after them in link_client.py, which Python
	 * dicts keep as insertion order; the Muse reads an object, so the order is not part of the contract). */
	for (const auto &[name, spec] : commands)
		add(name, spec);
	if (!device.guide.empty())
		add(std::string(kGuideCommand),
		    {"This device's usage guide (Markdown): what it is, its controls and limits.", "{}", "{}", 0});
	out += "}}}";
	return out;
}

std::string ResultMessage(std::string_view id_raw, bool ok, std::string_view payload_json, std::string_view error)
{
	std::string out = "{\"method\":\"link.result\",\"id\":";
	out += id_raw;
	if (ok) {
		out += ",\"ok\":true,\"payload\":";
		out += payload_json;
	} else {
		out += ",\"ok\":false,\"error\":" + json::Quote(error);
	}
	out += "}";
	return out;
}

std::string ChatBody(std::string_view message, std::string_view device_id)
{
	return "{\"message\":" + json::Quote(message) + ",\"output_modality\":\"text\",\"device_id\":" +
	       json::Quote(device_id) + "}";
}

std::vector<uint8_t> Frame(std::string_view text)
{
	std::vector<uint8_t> out(4 + text.size());
	const uint32_t n = static_cast<uint32_t>(text.size());
	for (int i = 0; i < 4; i++)
		out[static_cast<size_t>(i)] = static_cast<uint8_t>(n >> (8 * i));
	std::memcpy(out.data() + 4, text.data(), text.size());
	return out;
}

bool MessageDecoder::Feed(const uint8_t *data, size_t size, std::vector<std::string> &out)
{
	if (failed_)
		return false;
	buf_.insert(buf_.end(), data, data + size);
	size_t pos = 0;
	while (buf_.size() - pos >= 4) {
		const uint8_t *p = buf_.data() + pos;
		const size_t len = static_cast<size_t>(p[0]) | static_cast<size_t>(p[1]) << 8 |
				   static_cast<size_t>(p[2]) << 16 | static_cast<size_t>(p[3]) << 24;
		if (len > kMaxInboundMessage) {
			failed_ = true;
			buf_.clear();
			return !out.empty();
		}
		if (buf_.size() - pos < 4 + len)
			break;
		std::string_view raw(reinterpret_cast<const char *>(p + 4), len);
		pos += 4 + len;
		if (raw.empty() || !json::ParseObject(raw))
			continue; /* keepalive, or malformed or not an object: dropped */
		out.emplace_back(raw);
	}
	buf_.erase(buf_.begin(), buf_.begin() + static_cast<std::ptrdiff_t>(pos));
	return true;
}

Inbound Classify(std::string_view message, std::string_view register_id)
{
	Inbound in;
	std::vector<json::Member> m;
	if (!json::ParseObject(message, &m))
		return in;
	const json::Member *id = json::Find(m, "id"), *method = json::Find(m, "method");
	std::string text;
	const bool no_method = !method || method->raw == "null";
	if (id && no_method && json::DecodeString(id->raw, text) && text == register_id) {
		const json::Member *error = json::Find(m, "error"), *ok = json::Find(m, "ok");
		in.kind = Inbound::Kind::RegisterReply;
		in.ok = !(error && json::Truthy(error->raw)) && !(ok && ok->raw == "false");
		return in;
	}
	if (const json::Member *event = json::Find(m, "event")) {
		if (json::DecodeString(event->raw, text) && (text == "link.unpaired" || text == "node.unpaired")) {
			in.kind = Inbound::Kind::Unpaired;
			return in;
		}
	}
	if (!method || !json::DecodeString(method->raw, text) || text != "link.invoke")
		return in;
	if (!id || !json::Truthy(id->raw) || (id->raw[0] != '"' && id->raw[0] != '-' && (id->raw[0] < '0' || id->raw[0] > '9')))
		return in; /* no usable id to answer: not run */
	in.kind = Inbound::Kind::Invoke;
	in.id_raw = std::string(id->raw);
	if (const json::Member *command = json::Find(m, "command"); command && json::Truthy(command->raw)) {
		in.command_is_string = json::DecodeString(command->raw, in.command);
		if (!in.command_is_string)
			in.command.clear();
	}
	if (const json::Member *params = json::Find(m, "params"); params && params->raw[0] == '{')
		in.params = std::string(params->raw);
	return in;
}

} // namespace muse::gadget::control

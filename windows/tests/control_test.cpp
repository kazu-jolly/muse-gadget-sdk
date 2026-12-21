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

/* The control channel's messages: shapes from linux/tests/test_link_client.py and test_link_transport.py. */

#include <cstdio>
#include <string>

#include "control.h"
#include "json.h"

namespace control = muse::gadget::control;
namespace json = muse::gadget::json;

static int failures;

#define CHECK(c) \
	do { \
		if (!(c)) { \
			std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
			failures++; \
		} \
	} while (0)

static void test_json()
{
	CHECK(json::IsValid("{}") && json::IsValid(" [1, 2.5e3, -0, \"x\", null, true, {\"a\": []}] "));
	CHECK(!json::IsValid("") && !json::IsValid("{") && !json::IsValid("[1,]") && !json::IsValid("{\"a\":1,}"));
	CHECK(!json::IsValid("01") && !json::IsValid("1.") && !json::IsValid("\"\t\"") && !json::IsValid("{} {}"));
	CHECK(!json::IsValid("\"\\x\"") && !json::IsValid("'a'") && !json::IsValid("nul"));
	CHECK(!json::IsValid("\"\xC0\x80\"") && !json::IsValid("\"\xED\xA0\x80\"") && !json::IsValid("\"\xFF\""));
	CHECK(json::IsValid("\"caf\xC3\xA9 \xF0\x9F\x98\x80\""));
	CHECK(!json::IsValid(std::string(100, '[') + std::string(100, ']')));
	CHECK(json::IsValid(std::string(60, '[') + std::string(60, ']')));

	std::vector<json::Member> m;
	CHECK(json::ParseObject("{\"a\": 1, \"b\" :{\"c\":[1, 2]},\"a\":\"two\"}", &m) && m.size() == 3);
	CHECK(m[1].key == "b" && m[1].raw == "{\"c\":[1, 2]}");
	const json::Member *a = json::Find(m, "a");
	std::string text;
	CHECK(a && json::DecodeString(a->raw, text) && text == "two"); /* the last duplicate wins */
	CHECK(!json::ParseObject("[1]") && !json::ParseObject("\"s\"") && !json::ParseObject("{\"a\":}"));

	CHECK(json::DecodeString("\"a\\n\\u00e9\\ud83d\\ude00\\\"\"", text) && text == "a\n\xC3\xA9\xF0\x9F\x98\x80\"");
	CHECK(!json::DecodeString("\"\\ud83d\"", text) && !json::DecodeString("\"a\" x", text));
	int64_t n = 0;
	CHECK(json::DecodeInt("5000", n) && n == 5000 && json::DecodeInt("-7", n) && n == -7 && !json::DecodeInt("1.5", n));

	CHECK(!json::Truthy("null") && !json::Truthy("false") && !json::Truthy("0") && !json::Truthy("0.0") && !json::Truthy("\"\""));
	CHECK(!json::Truthy("[]") && !json::Truthy("{}") && json::Truthy("1") && json::Truthy("\"x\"") && json::Truthy("{\"a\":1}"));

	CHECK(json::Quote("a\"b\\c\n\x01\xC3\xA9") == "\"a\\\"b\\\\c\\n\\u0001\xC3\xA9\"");
}

static void test_frames()
{
	const std::vector<uint8_t> f = control::Frame("{\"a\":1}");
	CHECK(f.size() == 11 && f[0] == 7 && f[1] == 0 && f[2] == 0 && f[3] == 0 && f[4] == '{');

	/* test_decoder_handles_split_and_batched_messages */
	std::vector<uint8_t> data = control::Frame("{\"a\":1}");
	for (const std::string &s : {std::string("{\"b\":2}"), std::string()}) {
		const auto g = control::Frame(s);
		data.insert(data.end(), g.begin(), g.end());
	}
	control::MessageDecoder d;
	std::vector<std::string> out;
	CHECK(d.Feed(data.data(), 5, out) && out.empty());
	CHECK(d.Feed(data.data() + 5, data.size() - 5, out) && out.size() == 2 && out[0] == "{\"a\":1}" && out[1] == "{\"b\":2}");

	/* Malformed JSON and non-objects are dropped, the rest go on. */
	control::MessageDecoder d2;
	out.clear();
	std::vector<uint8_t> mix;
	for (const char *s : {"{nope", "[1]", "{\"ok\":true}"}) {
		const auto g = control::Frame(s);
		mix.insert(mix.end(), g.begin(), g.end());
	}
	CHECK(d2.Feed(mix.data(), mix.size(), out) && out.size() == 1 && out[0] == "{\"ok\":true}");

	/* A length over the limit ends the stream, but the messages before it are kept. */
	control::MessageDecoder d3;
	out.clear();
	std::vector<uint8_t> big = control::Frame("{\"a\":1}");
	const uint8_t huge[4] = {0xff, 0xff, 0xff, 0x7f};
	big.insert(big.end(), huge, huge + 4);
	CHECK(d3.Feed(big.data(), big.size(), out) && out.size() == 1);
	CHECK(!d3.Feed(big.data(), 1, out));
}

static void test_register()
{
	control::Device dev{"gadget-abcdef", "My PC", "0.1.0", "muse-gadget-windows", "Windows gadget", ""};
	control::CommandSpecs cmds;
	cmds["mascot.say"] = {"Say a line.", "{\"text\":{\"type\":\"string\",\"description\":\"What to say.\"}}", "{}", 35000};
	const std::string reg = control::RegisterMessage(dev, cmds, "id-1");
	CHECK(reg == "{\"type\":\"req\",\"id\":\"id-1\",\"method\":\"link.register\",\"params\":{\"node_id\":\"gadget-abcdef\","
		     "\"display_name\":\"My PC\",\"platform\":\"windows\",\"version\":\"0.1.0\",\"device_family\":\"gadget\","
		     "\"model_id\":\"muse-gadget-windows\",\"metadata\":{\"model_name\":\"Windows gadget\"},"
		     "\"is_wakeup_supported\":false,\"commands_v2\":{\"mascot.say\":{\"description\":\"Say a line.\","
		     "\"required\":{\"text\":{\"type\":\"string\",\"description\":\"What to say.\"}},\"optional\":{},"
		     "\"timeout_ms\":35000}}}}");
	CHECK(json::IsValid(reg));
	CHECK(reg.find("system.run") == std::string::npos && reg.find("file.read") == std::string::npos);

	/* test_register_describes_the_model: device.guide is advertised with a spec and no timeout when there is a guide. */
	dev.guide = "# Lamp\n\nTap to toggle.\n";
	const std::string with_guide = control::RegisterMessage(dev, {}, "id-2");
	CHECK(with_guide.find("\"device.guide\":{\"description\":\"This device's usage guide (Markdown): what it is, its "
			      "controls and limits.\",\"required\":{},\"optional\":{}}") != std::string::npos);

	/* The model rules of test_description_rejects_what_muse_would_not_take. */
	CHECK(control::ValidModelId("acme-robot-2") && !control::ValidModelId("") && !control::ValidModelId("Acme") &&
	      !control::ValidModelId(std::string(65, 'a')) && !control::ValidModelId("acme_robot"));
	CHECK(control::ValidModelName("Acme Robot 2") && control::ValidModelName(std::string(128, '~')) &&
	      !control::ValidModelName("") && !control::ValidModelName(std::string(129, 'x')) &&
	      !control::ValidModelName("Caf\xC3\xA9") && !control::ValidModelName("Acme\nRobot") &&
	      !control::ValidModelName("Acme \"Robot\"") && !control::ValidModelName("Acme\\Robot"));
	CHECK(control::ValidGuide("# x") && !control::ValidGuide("") && !control::ValidGuide(std::string(4097, 'x')));

	/* commands.py's naming rules. */
	CHECK(control::ValidCommandName("mascot.say") && control::ValidCommandName("sensors.read_all.now"));
	CHECK(!control::ValidCommandName("mascot") && !control::ValidCommandName("Mascot.say") &&
	      !control::ValidCommandName("mascot.") && !control::ValidCommandName(".say") &&
	      !control::ValidCommandName("mascot.1say") && !control::ValidCommandName("system.run") &&
	      !control::ValidCommandName("file.read") && !control::ValidCommandName("device.guide") &&
	      !control::ValidCommandName("link.register") && !control::ValidCommandName("a." + std::string(64, 'b')));
	CHECK(control::ValidParams("{}") && control::ValidParams("{\"n\":{\"type\":\"integer\",\"description\":\"x\"}}"));
	CHECK(!control::ValidParams("{\"n\":{\"type\":\"int\",\"description\":\"x\"}}") &&
	      !control::ValidParams("{\"n\":{\"type\":\"string\"}}") &&
	      !control::ValidParams("{\"n\":{\"type\":\"string\",\"description\":\"x\",\"extra\":1}}") &&
	      !control::ValidParams("[]"));
}

static void test_results()
{
	/* test_register_invoke_result_and_unpair */
	CHECK(control::ResultMessage("\"inv-1\"", true, "{\"stdout\":\"hi\\n\",\"exit_code\":0}", "") ==
	      "{\"method\":\"link.result\",\"id\":\"inv-1\",\"ok\":true,\"payload\":{\"stdout\":\"hi\\n\",\"exit_code\":0}}");
	CHECK(control::ResultMessage("7", false, "", "command failed") ==
	      "{\"method\":\"link.result\",\"id\":7,\"ok\":false,\"error\":\"command failed\"}");
	/* test_noise_connection_omits_compression_and_carries_control_and_chat */
	CHECK(control::ChatBody("porch light on", "gadget-abcdef") ==
	      "{\"message\":\"porch light on\",\"output_modality\":\"text\",\"device_id\":\"gadget-abcdef\"}");
}

static void test_classify()
{
	using Kind = control::Inbound::Kind;
	auto in = control::Classify("{\"type\":\"res\",\"id\":\"reg-1\",\"ok\":true}", "reg-1");
	CHECK(in.kind == Kind::RegisterReply && in.ok);
	in = control::Classify("{\"id\":\"reg-1\",\"ok\":false}", "reg-1");
	CHECK(in.kind == Kind::RegisterReply && !in.ok);
	in = control::Classify("{\"id\":\"reg-1\",\"error\":{\"code\":1}}", "reg-1");
	CHECK(in.kind == Kind::RegisterReply && !in.ok);
	in = control::Classify("{\"id\":\"other\",\"ok\":true}", "reg-1");
	CHECK(in.kind == Kind::Ignore);

	in = control::Classify("{\"method\":\"link.invoke\",\"id\":\"inv-1\",\"command\":\"system.run\","
			       "\"params\":{\"command\":\"echo hi\"},\"timeout_ms\":5000}", "reg-1");
	CHECK(in.kind == Kind::Invoke && in.id_raw == "\"inv-1\"" && in.command == "system.run" && in.command_is_string &&
	      in.params == "{\"command\":\"echo hi\"}");
	in = control::Classify("{\"method\":\"link.invoke\",\"id\":3,\"command\":\"mascot.say\",\"params\":[1]}", "reg-1");
	CHECK(in.kind == Kind::Invoke && in.id_raw == "3" && in.params == "{}");
	in = control::Classify("{\"method\":\"link.invoke\",\"id\":\"x\",\"command\":5}", "reg-1");
	CHECK(in.kind == Kind::Invoke && !in.command_is_string);
	in = control::Classify("{\"method\":\"link.invoke\",\"id\":\"\",\"command\":\"a.b\"}", "reg-1");
	CHECK(in.kind == Kind::Ignore); /* no id to answer */
	in = control::Classify("{\"method\":\"link.invoke\",\"command\":\"a.b\"}", "reg-1");
	CHECK(in.kind == Kind::Ignore);

	CHECK(control::Classify("{\"type\":\"evt\",\"event\":\"link.unpaired\"}", "r").kind == Kind::Unpaired);
	CHECK(control::Classify("{\"event\":\"node.unpaired\"}", "r").kind == Kind::Unpaired);
	CHECK(control::Classify("{\"event\":\"something.else\"}", "r").kind == Kind::Ignore);
	CHECK(control::Classify("not json", "r").kind == Kind::Ignore);
}

int main()
{
	test_json();
	test_frames();
	test_register();
	test_results();
	test_classify();
	if (failures == 0)
		std::printf("control_test: ok\n");
	return failures ? 1 : 0;
}

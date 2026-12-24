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

/* Just enough JSON for the control channel: validate a value, split an object into its members, decode a string,
 * and quote one. No tree: a member keeps the text of its value, which the caller hands on untouched. Internal. */
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace muse::gadget::json {

/* One member of an object: the decoded key and the exact text of its value (no surrounding space). */
struct Member {
	std::string key;
	std::string_view raw;
};

/* True when text is exactly one JSON value (RFC 8259, UTF-8, nesting under 64). */
bool IsValid(std::string_view text);

/* True when text is one JSON object. members, when given, lists its members in order. */
bool ParseObject(std::string_view text, std::vector<Member> *members = nullptr);

/* True when text is one JSON array; elements gets the exact text of each element, in order. */
bool ParseArray(std::string_view text, std::vector<std::string_view> &elements);

/* The last member named key (a later duplicate wins, as in Python's json), or nullptr. */
const Member *Find(const std::vector<Member> &members, std::string_view key);

/* raw is a JSON string literal: its decoded UTF-8. */
bool DecodeString(std::string_view raw, std::string &out);

/* raw is a JSON integer, such as 5000. */
bool DecodeInt(std::string_view raw, int64_t &out);

/* Python's truth value of a JSON value: false for null, false, 0, "", [] and {}. */
bool Truthy(std::string_view raw);

/* text as a JSON string literal. Characters from U+0080 up stay as UTF-8. */
std::string Quote(std::string_view text);

} // namespace muse::gadget::json

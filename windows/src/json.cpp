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

#include "json.h"

#include <cstdlib>

namespace muse::gadget::json {

namespace {

constexpr int kMaxDepth = 64;

class Scanner {
public:
	explicit Scanner(std::string_view text) : s_(text) {}

	/* One value at the cursor; false on any error. members, when given, receives an object's members. */
	bool Value(std::vector<Member> *members = nullptr)
	{
		Space();
		if (pos_ >= s_.size() || depth_ >= kMaxDepth)
			return false;
		const char c = s_[pos_];
		depth_++;
		bool ok;
		if (c == '{')
			ok = Object(members);
		else if (members)
			ok = false;
		else if (c == '[')
			ok = Array();
		else if (c == '"')
			ok = String(nullptr);
		else if (c == '-' || (c >= '0' && c <= '9'))
			ok = Number();
		else
			ok = Literal("true") || Literal("false") || Literal("null");
		depth_--;
		return ok;
	}

	/* An array at the cursor; elements receives the exact text of each element (no surrounding space). */
	bool Elements(std::vector<std::string_view> &elements)
	{
		Space();
		if (pos_ >= s_.size() || s_[pos_] != '[')
			return false;
		pos_++;
		Space();
		if (pos_ < s_.size() && s_[pos_] == ']') {
			pos_++;
			return true;
		}
		for (;;) {
			Space();
			const size_t start = pos_;
			if (!Value())
				return false;
			elements.push_back(s_.substr(start, pos_ - start));
			Space();
			if (pos_ >= s_.size())
				return false;
			if (s_[pos_] == ',') {
				pos_++;
				continue;
			}
			if (s_[pos_] != ']')
				return false;
			pos_++;
			return true;
		}
	}

	bool AtEnd()
	{
		Space();
		return pos_ == s_.size();
	}

	/* A string literal at the cursor, decoded into out when given. */
	bool String(std::string *out)
	{
		if (pos_ >= s_.size() || s_[pos_] != '"')
			return false;
		pos_++;
		while (pos_ < s_.size()) {
			const unsigned char c = static_cast<unsigned char>(s_[pos_]);
			if (c == '"') {
				pos_++;
				return true;
			}
			if (c < 0x20)
				return false;
			if (c == '\\') {
				if (!Escape(out))
					return false;
			} else if (c < 0x80) {
				if (out)
					out->push_back(static_cast<char>(c));
				pos_++;
			} else {
				const size_t n = Utf8Length();
				if (!n)
					return false;
				if (out)
					out->append(s_.substr(pos_, n));
				pos_ += n;
			}
		}
		return false;
	}

private:
	void Space()
	{
		while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\n' || s_[pos_] == '\r'))
			pos_++;
	}

	bool Literal(std::string_view word)
	{
		if (s_.substr(pos_, word.size()) != word)
			return false;
		pos_ += word.size();
		return true;
	}

	bool Number()
	{
		if (s_[pos_] == '-')
			pos_++;
		if (pos_ >= s_.size())
			return false;
		if (s_[pos_] == '0')
			pos_++;
		else if (!Digits())
			return false;
		if (pos_ < s_.size() && s_[pos_] == '.') {
			pos_++;
			if (!Digits())
				return false;
		}
		if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
			pos_++;
			if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-'))
				pos_++;
			if (!Digits())
				return false;
		}
		return true;
	}

	bool Digits()
	{
		const size_t start = pos_;
		while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9')
			pos_++;
		return pos_ > start;
	}

	bool Array()
	{
		pos_++;
		Space();
		if (pos_ < s_.size() && s_[pos_] == ']') {
			pos_++;
			return true;
		}
		for (;;) {
			if (!Value())
				return false;
			Space();
			if (pos_ >= s_.size())
				return false;
			if (s_[pos_] == ',') {
				pos_++;
				continue;
			}
			if (s_[pos_] != ']')
				return false;
			pos_++;
			return true;
		}
	}

	bool Object(std::vector<Member> *members)
	{
		pos_++;
		Space();
		if (pos_ < s_.size() && s_[pos_] == '}') {
			pos_++;
			return true;
		}
		for (;;) {
			Space();
			Member m;
			if (!String(&m.key))
				return false;
			Space();
			if (pos_ >= s_.size() || s_[pos_] != ':')
				return false;
			pos_++;
			Space();
			const size_t start = pos_;
			if (!Value())
				return false;
			m.raw = s_.substr(start, pos_ - start);
			if (members)
				members->push_back(std::move(m));
			Space();
			if (pos_ >= s_.size())
				return false;
			if (s_[pos_] == ',') {
				pos_++;
				continue;
			}
			if (s_[pos_] != '}')
				return false;
			pos_++;
			return true;
		}
	}

	/* Cursor on a backslash. */
	bool Escape(std::string *out)
	{
		pos_++;
		if (pos_ >= s_.size())
			return false;
		const char c = s_[pos_++];
		char plain = 0;
		switch (c) {
		case '"': plain = '"'; break;
		case '\\': plain = '\\'; break;
		case '/': plain = '/'; break;
		case 'b': plain = '\b'; break;
		case 'f': plain = '\f'; break;
		case 'n': plain = '\n'; break;
		case 'r': plain = '\r'; break;
		case 't': plain = '\t'; break;
		case 'u': break;
		default: return false;
		}
		if (c != 'u') {
			if (out)
				out->push_back(plain);
			return true;
		}
		uint32_t cp;
		if (!Hex4(cp))
			return false;
		if (cp >= 0xD800 && cp < 0xDC00) {
			uint32_t low;
			if (s_.substr(pos_, 2) != "\\u")
				return false;
			pos_ += 2;
			if (!Hex4(low) || low < 0xDC00 || low > 0xDFFF)
				return false;
			cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
		} else if (cp >= 0xDC00 && cp <= 0xDFFF) {
			return false;
		}
		if (out)
			AppendUtf8(*out, cp);
		return true;
	}

	bool Hex4(uint32_t &cp)
	{
		if (pos_ + 4 > s_.size())
			return false;
		cp = 0;
		for (int i = 0; i < 4; i++) {
			const char h = s_[pos_++];
			cp <<= 4;
			if (h >= '0' && h <= '9')
				cp |= static_cast<uint32_t>(h - '0');
			else if (h >= 'a' && h <= 'f')
				cp |= static_cast<uint32_t>(h - 'a' + 10);
			else if (h >= 'A' && h <= 'F')
				cp |= static_cast<uint32_t>(h - 'A' + 10);
			else
				return false;
		}
		return true;
	}

	static void AppendUtf8(std::string &out, uint32_t cp)
	{
		if (cp < 0x80) {
			out.push_back(static_cast<char>(cp));
		} else if (cp < 0x800) {
			out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
			out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
		} else if (cp < 0x10000) {
			out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
			out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
			out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
		} else {
			out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
			out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
			out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
			out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
		}
	}

	/* The length of the well-formed multi-byte UTF-8 sequence at the cursor (no overlongs, no surrogates), or 0. */
	size_t Utf8Length() const
	{
		const auto b = [&](size_t i) { return pos_ + i < s_.size() ? static_cast<unsigned char>(s_[pos_ + i]) : 0; };
		const auto cont = [&](size_t i) { return (b(i) & 0xC0) == 0x80; };
		const unsigned c = b(0);
		if (c >= 0xC2 && c <= 0xDF)
			return cont(1) ? 2 : 0;
		if (c >= 0xE0 && c <= 0xEF) {
			if (!cont(1) || !cont(2) || (c == 0xE0 && b(1) < 0xA0) || (c == 0xED && b(1) >= 0xA0))
				return 0;
			return 3;
		}
		if (c >= 0xF0 && c <= 0xF4) {
			if (!cont(1) || !cont(2) || !cont(3) || (c == 0xF0 && b(1) < 0x90) || (c == 0xF4 && b(1) >= 0x90))
				return 0;
			return 4;
		}
		return 0;
	}

	std::string_view s_;
	size_t pos_ = 0;
	int depth_ = 0;
};

} // namespace

bool IsValid(std::string_view text)
{
	Scanner s(text);
	return s.Value() && s.AtEnd();
}

bool ParseObject(std::string_view text, std::vector<Member> *members)
{
	std::vector<Member> found;
	Scanner s(text);
	if (!s.Value(&found) || !s.AtEnd())
		return false;
	if (members)
		*members = std::move(found);
	return true;
}

bool ParseArray(std::string_view text, std::vector<std::string_view> &elements)
{
	std::vector<std::string_view> found;
	Scanner s(text);
	if (!s.Elements(found) || !s.AtEnd())
		return false;
	elements = std::move(found);
	return true;
}

const Member *Find(const std::vector<Member> &members, std::string_view key)
{
	for (auto it = members.rbegin(); it != members.rend(); ++it)
		if (it->key == key)
			return &*it;
	return nullptr;
}

bool DecodeString(std::string_view raw, std::string &out)
{
	std::string text;
	Scanner s(raw);
	if (!s.String(&text) || !s.AtEnd())
		return false;
	out = std::move(text);
	return true;
}

bool DecodeInt(std::string_view raw, int64_t &out)
{
	if (raw.empty() || raw.size() > 18)
		return false;
	size_t i = raw[0] == '-' ? 1 : 0;
	if (i == raw.size())
		return false;
	int64_t v = 0;
	for (; i < raw.size(); i++) {
		if (raw[i] < '0' || raw[i] > '9')
			return false;
		v = v * 10 + (raw[i] - '0');
	}
	out = raw[0] == '-' ? -v : v;
	return true;
}

bool Truthy(std::string_view raw)
{
	if (raw == "null" || raw == "false" || raw == "\"\"" || raw == "[]" || raw == "{}")
		return false;
	if (!raw.empty() && (raw[0] == '-' || (raw[0] >= '0' && raw[0] <= '9')))
		return std::strtod(std::string(raw).c_str(), nullptr) != 0.0;
	return true;
}

std::string Quote(std::string_view text)
{
	static const char hex[] = "0123456789abcdef";
	std::string out = "\"";
	for (const char ch : text) {
		const unsigned char c = static_cast<unsigned char>(ch);
		switch (c) {
		case '"': out += "\\\""; break;
		case '\\': out += "\\\\"; break;
		case '\n': out += "\\n"; break;
		case '\r': out += "\\r"; break;
		case '\t': out += "\\t"; break;
		case '\b': out += "\\b"; break;
		case '\f': out += "\\f"; break;
		default:
			if (c < 0x20) {
				out += "\\u00";
				out.push_back(hex[c >> 4]);
				out.push_back(hex[c & 15]);
			} else {
				out.push_back(ch);
			}
		}
	}
	out.push_back('"');
	return out;
}

} // namespace muse::gadget::json

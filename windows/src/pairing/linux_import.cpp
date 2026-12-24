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

/* ImportLinuxPairing(): the Linux SDK's identity.json (identity.py) and pairing.json (pair.py _verify_and_save(),
 * checked as config.py pairing_problem() does) into the DPAPI store. */

#include <cmath>
#include <cstdlib>
#include <optional>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "json.h"
#include "muse_gadget/pairing.h"
#include "pairing/store.h"

namespace muse::gadget {

namespace {

constexpr DWORD kMaxFile = 64 * 1024;

std::wstring Widen(std::string_view s)
{
	const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
	std::wstring w(static_cast<size_t>(n > 0 ? n : 0), L'\0');
	if (n > 0)
		MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
	return w;
}

void Wipe(std::string &s)
{
	SecureZeroMemory(s.data(), s.size());
	s.clear();
}

/* The file's bytes, or nullopt with *why set. */
std::optional<std::string> ReadSmallFile(const std::wstring &path, const char *name, std::string &why)
{
	HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
			       nullptr);
	if (f == INVALID_HANDLE_VALUE) {
		const DWORD e = GetLastError();
		why = std::string(name) + (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND
						   ? " is missing"
						   : " can't be opened (error " + std::to_string(e) + ")");
		return std::nullopt;
	}
	LARGE_INTEGER size{};
	std::string text;
	DWORD got = 0;
	bool ok = GetFileSizeEx(f, &size) && size.QuadPart > 0 && size.QuadPart <= kMaxFile;
	if (ok) {
		text.resize(static_cast<size_t>(size.QuadPart));
		ok = ReadFile(f, text.data(), static_cast<DWORD>(text.size()), &got, nullptr) && got == text.size();
	}
	CloseHandle(f);
	if (!ok) {
		Wipe(text);
		why = std::string(name) + " is empty, too large or unreadable";
		return std::nullopt;
	}
	return text;
}

/* A string member: absent gives "" (ok), anything but a string is invalid. */
bool StringMember(const std::vector<json::Member> &m, std::string_view key, std::string &out)
{
	out.clear();
	const json::Member *f = json::Find(m, key);
	return !f || json::DecodeString(f->raw, out);
}

bool Blank(std::string_view s)
{
	return s.find_first_not_of(" \t\r\n") == std::string_view::npos;
}

/* pairing_problem(): a number from 0 up; older records leave it out (0). */
bool SavedAt(const std::vector<json::Member> &m, int64_t &out)
{
	out = 0;
	const json::Member *f = json::Find(m, "access_token_saved_at");
	if (!f)
		return true;
	if (json::DecodeInt(f->raw, out))
		return out >= 0;
	if (!json::IsValid(f->raw) || f->raw.empty() || !(f->raw[0] == '-' || (f->raw[0] >= '0' && f->raw[0] <= '9')))
		return false;
	const std::string raw(f->raw);
	const double d = std::strtod(raw.c_str(), nullptr);
	if (!std::isfinite(d) || d < 0 || d > 9.0e15)
		return false;
	out = static_cast<int64_t>(d);
	return true;
}

std::string HttpsOnly(const std::string &url)
{
	return url.rfind("https://", 0) == 0 ? url : std::string();
}

} // namespace

bool ImportLinuxPairing(const ImportOptions &opt, std::string *error)
{
	std::string sink;
	std::string &err = error ? *error : sink;
	const auto log = [&](const std::string &line) {
		if (opt.on_log)
			opt.on_log(line);
	};
	if (opt.linux_state_dir.empty()) {
		err = "no Linux state directory given";
		return false;
	}
	std::wstring src = Widen(opt.linux_state_dir);
	while (!src.empty() && (src.back() == L'\\' || src.back() == L'/'))
		src.pop_back();

	/* identity.json: {"mac": "aa:bb:..."} */
	auto id_text = ReadSmallFile(src + L"\\identity.json", "identity.json", err);
	if (!id_text)
		return false;
	std::vector<json::Member> m;
	std::string mac;
	if (!json::ParseObject(*id_text, &m) || !StringMember(m, "mac", mac) || !store::ValidMac(mac)) {
		err = "identity.json is not a Linux SDK identity (no valid \"mac\")";
		return false;
	}
	const store::Identity identity{mac};

	/* pairing.json */
	auto text = ReadSmallFile(src + L"\\pairing.json", "pairing.json", err);
	if (!text)
		return false;
	store::PairingRecord rec;
	std::string token_type, api_url, api_url_v2;
	m.clear();
	const bool parsed = json::ParseObject(*text, &m);
	const bool strings = parsed && StringMember(m, "access_token", rec.access_token) &&
			     StringMember(m, "refresh_token", rec.refresh_token) && StringMember(m, "username", rec.username) &&
			     StringMember(m, "api_url", api_url) && StringMember(m, "api_url_v2", api_url_v2) &&
			     StringMember(m, "noise_host", rec.noise_host) &&
			     StringMember(m, "preferred_vm_id", rec.preferred_vm_id) &&
			     StringMember(m, "node_id", rec.node_id) && StringMember(m, "token_type", token_type);
	const bool stamp = parsed && SavedAt(m, rec.saved_at);
	m.clear();
	Wipe(*text);
	if (!parsed) {
		err = "pairing.json is not a JSON object";
		return false;
	}
	if (!strings) {
		err = "pairing.json has a field of the wrong type";
		return false;
	}
	if (Blank(rec.access_token) || Blank(rec.refresh_token)) {
		err = "pairing.json lacks device tokens";
		return false;
	}
	if (!stamp) {
		err = "pairing.json has an invalid token timestamp";
		return false;
	}
	if (!token_type.empty() && token_type != "device") {
		err = "pairing.json's tokens are not device tokens";
		return false;
	}
	if (!store::ValidNodeId(rec.node_id)) {
		err = "pairing.json names no node id (made by an earlier version): pair again on Linux";
		return false;
	}
	/* The tokens are for the id get_device_info offered, which ends in the identity's suffix (identity.py). */
	const std::string suffix = "-" + identity.Suffix();
	if (rec.node_id.size() < suffix.size() ||
	    rec.node_id.compare(rec.node_id.size() - suffix.size(), suffix.size(), suffix) != 0) {
		err = "node id mismatch: pairing.json is for " + rec.node_id + " but identity.json makes " +
		      identity.SetupNodeId() + " (files from two different devices?)";
		return false;
	}
	rec.api_url = HttpsOnly(api_url);
	rec.api_url_v2 = HttpsOnly(api_url_v2);

	const std::wstring dir = store::StateDir(opt.state_dir);
	if (dir.empty()) {
		err = "can't create the state directory";
		return false;
	}
	store::OwnerLock lock(dir);
	bool missing = false;
	const bool stored = store::LoadPairing(dir, &missing).has_value() || !missing;
	if (stored && !opt.force) {
		err = "a pairing is already stored here (or one that can't be read): use --force to replace it";
		return false;
	}
	if (!lock.ok() || !store::SavePairing(dir, rec)) {
		err = "can't write the pairing to the state directory";
		return false;
	}
	store::DropRotationRecords(dir); /* the last owner's */
	if (!store::SaveIdentity(dir, identity)) {
		err = "the pairing is stored, but the identity couldn't be written";
		return false;
	}
	log("node id " + rec.node_id + (stored ? " (replaced the stored pairing)" : ""));
	log("access token " + store::Fingerprint(rec.access_token) + ", refresh token " +
	    store::Fingerprint(rec.refresh_token));
	log("API " + (rec.api_url_v2.empty() ? std::string("default") : rec.api_url_v2) + ", Noise host " +
	    (rec.noise_host.empty() ? std::string("default") : rec.noise_host) + ", preferred VM " +
	    (rec.preferred_vm_id.empty() ? "none" : "set") + ", saved at " + std::to_string(rec.saved_at));
	return true;
}

} // namespace muse::gadget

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

#include "pairing/store.h"

#include <cstdio>
#include <ctime>
#include <vector>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <dpapi.h>
#include <knownfolders.h>
#include <shlobj.h>

#include "json.h"
#include "platform.h"

namespace muse::gadget::store {

namespace {

constexpr const wchar_t *kIdentityFile = L"identity.dat";
constexpr const wchar_t *kPairingFile = L"pairing.dat";
constexpr const wchar_t *kRotationFile = L"rotation.dat";
constexpr const wchar_t *kHeldFile = L"held.dat";
constexpr const wchar_t *kSdkTokenFile = L"sdk_token.dat";
constexpr const wchar_t *kLockFile = L"owner.lock";
constexpr const wchar_t *kDescription = L"Muse Gadget";

std::wstring Widen(std::string_view s)
{
	const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
	std::wstring w(static_cast<size_t>(n > 0 ? n : 0), L'\0');
	if (n > 0)
		MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
	return w;
}

std::string Member(const std::vector<json::Member> &m, std::string_view key)
{
	const json::Member *f = json::Find(m, key);
	std::string s;
	return f && json::DecodeString(f->raw, s) ? s : std::string();
}

void Wipe(std::string &s)
{
	SecureZeroMemory(s.data(), s.size());
	s.clear();
}

bool IsHex(char c)
{
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

} // namespace

bool ValidMac(std::string_view mac)
{
	if (mac.size() != 17)
		return false;
	for (size_t i = 0; i < mac.size(); i++)
		if (i % 3 == 2 ? mac[i] != ':' : !IsHex(mac[i]))
			return false;
	return true;
}

std::wstring StateDir(const std::string &dir)
{
	std::wstring path;
	if (!dir.empty()) {
		path = Widen(dir);
	} else {
		PWSTR base = nullptr;
		if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_CREATE, nullptr, &base)) || !base) {
			CoTaskMemFree(base);
			return {};
		}
		path = std::wstring(base) + L"\\MuseGadget";
		CoTaskMemFree(base);
	}
	if (!CreateDirectoryW(path.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
		return {};
	return path;
}

bool ProtectToFile(const std::wstring &path, std::string_view plain)
{
	DATA_BLOB in{static_cast<DWORD>(plain.size()), reinterpret_cast<BYTE *>(const_cast<char *>(plain.data()))};
	DATA_BLOB out{};
	if (!CryptProtectData(&in, kDescription, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out))
		return false;
	const std::wstring tmp = path + L".tmp";
	HANDLE f = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
	DWORD written = 0;
	bool ok = f != INVALID_HANDLE_VALUE && WriteFile(f, out.pbData, out.cbData, &written, nullptr) &&
		  written == out.cbData && FlushFileBuffers(f);
	if (f != INVALID_HANDLE_VALUE)
		CloseHandle(f);
	LocalFree(out.pbData);
	ok = ok && MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
	if (!ok)
		DeleteFileW(tmp.c_str());
	return ok;
}

std::optional<std::string> UnprotectFile(const std::wstring &path, bool *missing)
{
	if (missing)
		*missing = false;
	HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
			       nullptr);
	if (f == INVALID_HANDLE_VALUE) {
		if (missing)
			*missing = GetLastError() == ERROR_FILE_NOT_FOUND;
		return std::nullopt;
	}
	LARGE_INTEGER size{};
	std::vector<BYTE> blob;
	DWORD got = 0;
	bool ok = GetFileSizeEx(f, &size) && size.QuadPart > 0 && size.QuadPart < (1 << 20);
	if (ok) {
		blob.resize(static_cast<size_t>(size.QuadPart));
		ok = ReadFile(f, blob.data(), static_cast<DWORD>(blob.size()), &got, nullptr) && got == blob.size();
	}
	CloseHandle(f);
	DATA_BLOB in{static_cast<DWORD>(blob.size()), blob.data()};
	DATA_BLOB out{};
	if (!ok || !CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out))
		return std::nullopt;
	std::string plain(reinterpret_cast<const char *>(out.pbData), out.cbData);
	SecureZeroMemory(out.pbData, out.cbData);
	LocalFree(out.pbData);
	return plain;
}

std::string Identity::Suffix() const
{
	std::string hex;
	for (const char c : mac)
		if (c != ':')
			hex.push_back(c);
	return hex.size() >= 6 ? hex.substr(hex.size() - 6) : hex;
}

std::string Identity::SetupNodeId() const
{
	return "gadget-" + Suffix();
}

std::string Identity::DeviceId() const
{
	return "hatch-link:" + mac;
}

std::string Identity::BleName() const
{
	std::string s = Suffix();
	for (char &c : s)
		c = static_cast<char>(c >= 'a' && c <= 'f' ? c - 'a' + 'A' : c);
	return "MuseGadget" + s;
}

std::optional<Identity> LoadOrCreateIdentity(const std::wstring &dir)
{
	const std::wstring path = dir + L"\\" + kIdentityFile;
	bool missing = false;
	if (auto text = UnprotectFile(path, &missing)) {
		std::vector<json::Member> m;
		Identity id{json::ParseObject(*text, &m) ? Member(m, "mac") : std::string()};
		if (ValidMac(id.mac))
			return id;
	} else if (!missing) {
		return std::nullopt; /* not the same as none: never mint a new identity over one that can't be read */
	}
	uint8_t b[6];
	if (muse_win32_random(nullptr, b, sizeof b) != 0)
		return std::nullopt;
	b[0] = static_cast<uint8_t>((b[0] & 0xFC) | 0x02); /* unicast, locally administered */
	char mac[18];
	std::snprintf(mac, sizeof mac, "%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5]);
	Identity id{mac};
	if (!SaveIdentity(dir, id))
		return std::nullopt;
	return id;
}

bool SaveIdentity(const std::wstring &dir, const Identity &identity)
{
	return ValidMac(identity.mac) && ProtectToFile(dir + L"\\" + kIdentityFile, "{\"mac\":\"" + identity.mac + "\"}");
}

PairingRecord::~PairingRecord()
{
	Wipe(access_token);
	Wipe(refresh_token);
}

bool SavePairing(const std::wstring &dir, const PairingRecord &r)
{
	std::string text = "{\"access_token\":" + json::Quote(r.access_token) +
			   ",\"refresh_token\":" + json::Quote(r.refresh_token) + ",\"token_type\":\"device\"" +
			   ",\"username\":" + json::Quote(r.username) + ",\"api_url\":" + json::Quote(r.api_url) +
			   ",\"api_url_v2\":" + json::Quote(r.api_url_v2) + ",\"noise_host\":" + json::Quote(r.noise_host) +
			   ",\"access_token_saved_at\":" + std::to_string(r.saved_at) +
			   ",\"node_id\":" + json::Quote(r.node_id);
	if (!r.preferred_vm_id.empty())
		text += ",\"preferred_vm_id\":" + json::Quote(r.preferred_vm_id);
	text += "}";
	const bool ok = ProtectToFile(dir + L"\\" + kPairingFile, text);
	Wipe(text);
	return ok;
}

std::optional<PairingRecord> LoadPairing(const std::wstring &dir, bool *missing)
{
	auto text = UnprotectFile(dir + L"\\" + kPairingFile, missing);
	if (!text)
		return std::nullopt;
	std::vector<json::Member> m;
	std::optional<PairingRecord> r;
	if (json::ParseObject(*text, &m)) {
		r.emplace();
		r->access_token = Member(m, "access_token");
		r->refresh_token = Member(m, "refresh_token");
		r->username = Member(m, "username");
		r->api_url = Member(m, "api_url");
		r->api_url_v2 = Member(m, "api_url_v2");
		r->noise_host = Member(m, "noise_host");
		r->preferred_vm_id = Member(m, "preferred_vm_id");
		r->node_id = Member(m, "node_id");
		const json::Member *at = json::Find(m, "access_token_saved_at");
		int64_t saved = 0;
		if (at && json::DecodeInt(at->raw, saved))
			r->saved_at = saved;
		if (r->access_token.empty() || !ValidNodeId(r->node_id))
			r.reset();
	}
	m.clear();
	Wipe(*text);
	return r;
}

bool ErasePairing(const std::wstring &dir)
{
	const std::wstring path = dir + L"\\" + kPairingFile;
	return DeleteFileW(path.c_str()) || GetLastError() == ERROR_FILE_NOT_FOUND;
}

std::string Fingerprint(std::string_view secret)
{
	if (secret.empty())
		return "none";
	uint8_t d[32] = {};
	if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<char *>(secret.data())),
		       static_cast<ULONG>(secret.size()), d, sizeof d) != 0)
		return std::to_string(secret.size()) + " chars";
	char out[64];
	std::snprintf(out, sizeof out, "%zu chars, sha256 %02x%02x%02x%02x", secret.size(), d[0], d[1], d[2], d[3]);
	return out;
}

std::string TokenHash(std::string_view token)
{
	if (token.empty())
		return {};
	uint8_t d[32] = {};
	if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<char *>(token.data())),
		       static_cast<ULONG>(token.size()), d, sizeof d) != 0)
		return {};
	static const char hex[] = "0123456789abcdef";
	std::string out;
	for (int i = 0; i < 16; i++) {
		out.push_back(hex[d[i] >> 4]);
		out.push_back(hex[d[i] & 15]);
	}
	return out;
}

namespace {

std::string Field(const std::wstring &path, std::string_view key, bool *missing = nullptr)
{
	auto text = UnprotectFile(path, missing);
	std::vector<json::Member> m;
	return text && json::ParseObject(*text, &m) ? Member(m, key) : std::string();
}

} // namespace

bool BeginRotation(const std::wstring &dir, std::string_view refresh_token)
{
	const std::string hash = TokenHash(refresh_token);
	return !hash.empty() &&
	       ProtectToFile(dir + L"\\" + kRotationFile, "{\"refresh_token_hash\":\"" + hash +
								"\",\"started_at\":" + std::to_string(std::time(nullptr)) + "}");
}

bool RotationJournaled(const std::wstring &dir, std::string_view refresh_token)
{
	const std::string hash = TokenHash(refresh_token);
	return !hash.empty() && Field(dir + L"\\" + kRotationFile, "refresh_token_hash") == hash;
}

bool RotationPending(const std::wstring &dir)
{
	return GetFileAttributesW((dir + L"\\" + kRotationFile).c_str()) != INVALID_FILE_ATTRIBUTES;
}

void EndRotation(const std::wstring &dir)
{
	DeleteFileW((dir + L"\\" + kRotationFile).c_str());
}

bool HoldPairing(const std::wstring &dir, std::string_view node_id, int64_t now)
{
	/* Only a note: one that can't be written never keeps the refused pairing. */
	ProtectToFile(dir + L"\\" + kHeldFile,
		      "{\"node_id\":" + json::Quote(node_id) + ",\"held_at\":" + std::to_string(now) + "}");
	EndRotation(dir);
	return ErasePairing(dir);
}

bool PairingHeld(const std::wstring &dir)
{
	return GetFileAttributesW((dir + L"\\" + kHeldFile).c_str()) != INVALID_FILE_ATTRIBUTES;
}

void DropRotationRecords(const std::wstring &dir)
{
	EndRotation(dir);
	DeleteFileW((dir + L"\\" + kHeldFile).c_str());
}

std::string LoadSdkToken(const std::wstring &dir)
{
	return Field(dir + L"\\" + kSdkTokenFile, "sdk_token");
}

bool SaveSdkToken(const std::wstring &dir, std::string_view token)
{
	std::string text = "{\"sdk_token\":" + json::Quote(token) + "}";
	const bool ok = ProtectToFile(dir + L"\\" + kSdkTokenFile, text);
	Wipe(text);
	return ok;
}

OwnerLock::OwnerLock(const std::wstring &dir)
{
	HANDLE f = CreateFileW((dir + L"\\" + kLockFile).c_str(), GENERIC_READ | GENERIC_WRITE,
			       FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (f == INVALID_HANDLE_VALUE)
		return;
	OVERLAPPED at{};
	if (!LockFileEx(f, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &at)) {
		CloseHandle(f);
		return;
	}
	file_ = f;
}

OwnerLock::~OwnerLock()
{
	if (!file_)
		return;
	OVERLAPPED at{};
	UnlockFileEx(static_cast<HANDLE>(file_), 0, 1, 0, &at);
	CloseHandle(static_cast<HANDLE>(file_));
}

bool ValidNodeId(std::string_view id)
{
	const size_t dash = id.find('-');
	if (dash == 0 || dash == std::string_view::npos || id.size() != dash + 7)
		return false;
	for (size_t i = 0; i < dash; i++)
		if (id[i] < 'a' || id[i] > 'z')
			return false;
	for (size_t i = dash + 1; i < id.size(); i++)
		if (!IsHex(id[i]))
			return false;
	return true;
}

} // namespace muse::gadget::store

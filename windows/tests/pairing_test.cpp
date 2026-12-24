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

/* Pairing's pieces without Bluetooth: the chunked framing (linux/tests/test_ble_framing.py), base64url, the DPAPI
 * store, the VM list and its selection (test_muse_api.py, service.select_vm), the SDK token check, and the import of
 * the Linux SDK's state files. Fake secrets only. */

#include <cstdio>
#include <string>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "muse_gadget/pairing.h"
#include "pairing/framing.h"
#include "pairing/muse_api.h"
#include "pairing/pairing_session.h"
#include "pairing/store.h"

namespace setup = muse::gadget::setup;
namespace store = muse::gadget::store;
namespace api = muse::gadget::api;

static int failures;

#define CHECK(c) \
	do { \
		if (!(c)) { \
			std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
			failures++; \
		} \
	} while (0)

static setup::Bytes B(std::string_view s)
{
	return setup::Bytes(s.begin(), s.end());
}

static void test_framing()
{
	const setup::Bytes data = B(std::string(100, 'x'));
	auto p = setup::EncodeChunks(data, 23); /* 20 bytes a notification, 17 of payload */
	CHECK(p.size() == 6 && p[0].size() == 20 && p[5].size() == 3 + 100 - 5 * 17);
	CHECK(p[0][0] == 0xFE && p[0][1] == 0 && p[0][2] == 6 && p[5][1] == 5);
	p = setup::EncodeChunks(data, 517); /* capped at 160 */
	CHECK(p.size() == 1 && p[0].size() == 103);
	p = setup::EncodeChunks(B(std::string(400, 'y')), 517);
	CHECK(p.size() == 3 && p[0].size() == 160);
	p = setup::EncodeChunks({}, 3); /* MTU unknown: 20 */
	CHECK(p.size() == 1 && p[0] == setup::Bytes({0xFE, 0, 1}));
	CHECK(setup::EncodeChunks(B(std::string(255 * 17 + 1, 'z')), 23).empty());

	setup::ChunkAssembler a;
	const auto whole = B("{\"action\":\"get_device_info\"}");
	CHECK(a.Feed(whole) == whole); /* unframed: one message */
	setup::Bytes joined;
	for (const auto &c : setup::EncodeChunks(data, 23)) {
		if (auto m = a.Feed(c))
			joined = *m;
	}
	CHECK(joined == data);
	CHECK(!a.Feed({0xFE, 1, 3, 'a'}));               /* out of order: dropped */
	CHECK(!a.Feed({0xFE, 0, 2, 'a'}) && !a.Feed({0xFE, 0, 2, 'b'})); /* index 0 starts again */
	CHECK(a.Feed({0xFE, 1, 2, 'c'}) == B("bc"));
	CHECK(!a.Feed({0xFE, 0, 0}));                    /* total 0 */
	setup::ChunkAssembler small(4);
	CHECK(!small.Feed({0xFE, 0, 2, 'a', 'b', 'c'}) && !small.Feed({0xFE, 1, 2, 'd', 'e'})); /* over the limit */
	CHECK(small.Feed({0xFE, 0, 1, 'o', 'k'}) == B("ok"));
}

static void test_b64()
{
	const uint8_t bytes[] = {0xfb, 0xff, 0x00, 0x10};
	CHECK(setup::B64UrlEncode(bytes, 4) == "-_8AEA");
	std::vector<uint8_t> out;
	CHECK(setup::B64UrlDecode("-_8AEA", out) && out == std::vector<uint8_t>(bytes, bytes + 4));
	CHECK(!setup::B64UrlDecode("", out) && !setup::B64UrlDecode("abcde", out) && !setup::B64UrlDecode("ab+/", out));
	CHECK(!setup::B64UrlDecode("ab==", out) && !setup::B64UrlDecode(std::string(5000, 'A'), out));
}

static void test_store()
{
	wchar_t tmp[MAX_PATH];
	GetTempPathW(MAX_PATH, tmp);
	const std::wstring wdir = std::wstring(tmp) + L"muse_pairing_test_" + std::to_wstring(GetCurrentProcessId());
	char narrow[MAX_PATH * 3];
	WideCharToMultiByte(CP_UTF8, 0, wdir.c_str(), -1, narrow, sizeof narrow, nullptr, nullptr);
	const std::wstring dir = store::StateDir(narrow);
	CHECK(dir == wdir);

	const auto id = store::LoadOrCreateIdentity(dir);
	CHECK(id && id->mac.size() == 17 && (std::stoul(id->mac.substr(0, 2), nullptr, 16) & 3) == 2);
	CHECK(id && id->SetupNodeId() == "gadget-" + id->Suffix() && id->BleName().rfind("MuseGadget", 0) == 0);
	CHECK(id && id->BleName().size() == 16 && id->DeviceId() == "hatch-link:" + id->mac);
	const auto again = store::LoadOrCreateIdentity(dir);
	CHECK(id && again && again->mac == id->mac); /* made once, kept */

	bool missing = false;
	CHECK(!store::LoadPairing(dir, &missing) && missing);
	const std::string access = "hatch_access:" + std::string(64, 'k'), refresh = "hatch_refresh:" + std::string(90, 'r');
	{
		store::PairingRecord r;
		r.access_token = access;
		r.refresh_token = refresh;
		r.username = "caf\xC3\xA9 \"q\"";
		r.api_url_v2 = "https://api.muse.ai";
		r.noise_host = "hatch.metaaivm.com";
		r.preferred_vm_id = "vm-9";
		r.node_id = "gadget-0a1b2c";
		r.saved_at = 1700000000;
		CHECK(store::SavePairing(dir, r));
	}
	const auto back = store::LoadPairing(dir);
	CHECK(back && back->access_token == access && back->refresh_token == refresh && back->username == "caf\xC3\xA9 \"q\"");
	CHECK(back && back->node_id == "gadget-0a1b2c" && back->saved_at == 1700000000 && back->preferred_vm_id == "vm-9");
	CHECK(back && back->api_url_v2 == "https://api.muse.ai" && back->noise_host == "hatch.metaaivm.com");

	/* Sealed: the file holds no token text, and a damaged file reads as unusable, not as missing. */
	const std::wstring file = dir + L"\\pairing.dat";
	HANDLE f = CreateFileW(file.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
	std::string blob(4096, '\0');
	DWORD n = 0;
	CHECK(f != INVALID_HANDLE_VALUE && ReadFile(f, blob.data(), static_cast<DWORD>(blob.size()), &n, nullptr));
	blob.resize(n);
	CHECK(n > 0 && blob.find("hatch_access") == std::string::npos && blob.find("kkkkkkkk") == std::string::npos);
	SetFilePointer(f, 40, nullptr, FILE_BEGIN);
	DWORD w = 0;
	WriteFile(f, "XXXX", 4, &w, nullptr);
	CloseHandle(f);
	CHECK(!store::LoadPairing(dir, &missing) && !missing);
	CHECK(!muse::gadget::GetStoredPairing(narrow).paired && !muse::gadget::GetStoredPairing(narrow).problem.empty());

	CHECK(muse::gadget::ForgetPairing(nullptr, narrow) && !store::LoadPairing(dir, &missing) && missing);
	CHECK(store::ErasePairing(dir)); /* nothing left: still true */
	const auto s = muse::gadget::GetStoredPairing(narrow);
	CHECK(!s.paired && s.problem.empty());

	/* An identity that can't be read is never replaced by a new one. */
	const std::wstring idfile = dir + L"\\identity.dat";
	f = CreateFileW(idfile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
	WriteFile(f, "garbage", 7, &w, nullptr);
	CloseHandle(f);
	CHECK(!store::LoadOrCreateIdentity(dir));

	DeleteFileW(idfile.c_str());
	RemoveDirectoryW(dir.c_str());
}

static void test_fingerprint()
{
	CHECK(store::Fingerprint("") == "none");
	/* sha256("abc") = ba7816bf... */
	CHECK(store::Fingerprint("abc") == "3 chars, sha256 ba7816bf");
	CHECK(store::ValidNodeId("gadget-0a1b2c") && store::ValidNodeId("homelink-abcdef"));
	CHECK(!store::ValidNodeId("gadget-0A1B2C") && !store::ValidNodeId("-0a1b2c") && !store::ValidNodeId("gadget-0a1b2"));
}

static void test_vms()
{
	std::string problem;
	auto vms = api::ParseVmList(
		"{\"vm_list\":[{\"vm_url\":\"wss://abc-1.vm.example/\",\"vm_auth_token\":\"t1\",\"vm_name\":\"one\"},"
		"{\"vm_ws_url\":\"wss://x.example/\",\"vm_url\":\"wss://y.example/\",\"vm_auth_token\":\"t2\","
		"\"vm_id\":\"vm-2\",\"default\":true},{\"vm_url\":\"wss://z.example/\"},7]}",
		&problem);
	CHECK(vms.size() == 2 && vms[1].vm_url == "wss://x.example/" && vms[1].is_default && !vms[0].is_default);
	CHECK(api::VmSessionId(vms[0]) == "abc-1" && api::VmSessionId(vms[1]) == "vm-2");
	CHECK(api::SelectVm(vms, "") == &vms[1]);     /* the default */
	CHECK(api::SelectVm(vms, "abc-1") == &vms[0]); /* the one setup named */
	CHECK(api::SelectVm(vms, "gone") == &vms[1]);  /* no longer listed: the default */
	vms[1].is_default = false;
	CHECK(api::SelectVm(vms, "") == &vms[0]); /* else the first */
	CHECK(api::SelectVm({}, "") == nullptr);
	api::Vm odd;
	odd.vm_url = "wss://a_b.example/";
	CHECK(api::VmSessionId(odd).empty());

	CHECK(api::ParseVmList("{\"error_title\":\"Nope\",\"vm_list\":[]}", &problem).empty() && problem.find("Nope") != std::string::npos);
	CHECK(api::ParseVmList("{\"vm_list\":{}}", &problem).empty() && problem == "missing vm_list");
	CHECK(api::ParseVmList("[]", &problem).empty());

	CHECK(api::ApiRoot("") == "https://api.muse.ai" && api::ApiRoot("https://hatch-api.meta.ai") == "https://hatch-api.meta.ai");
	CHECK(api::ApiRoot("https://evil.example") == "https://api.muse.ai");
	CHECK(api::FetchVms("t", "https://evil.example").problem == "API base not allowed"); /* refused before dialling */
}

static void test_sdk_token()
{
	const std::string ok = "mgst_" + std::string(42, 'A') + "w";
	CHECK(muse::gadget::IsValidSdkToken(ok));
	CHECK(!muse::gadget::IsValidSdkToken("mgst_" + std::string(42, 'A') + "B")); /* not a last char it can have */
	CHECK(!muse::gadget::IsValidSdkToken("mgst_" + std::string(41, 'A') + "+w"));
	CHECK(!muse::gadget::IsValidSdkToken(ok.substr(1)) && !muse::gadget::IsValidSdkToken(""));
	std::string error;
	muse::gadget::PairingOptions bad;
	bad.sdk_token = "mgst_short";
	CHECK(!muse::gadget::Pairing::Start(bad, {}, &error) && error.find("not valid") != std::string::npos);
	CHECK(error.find("mgst_short") == std::string::npos);
}

static void WriteText(const std::wstring &path, std::string_view text)
{
	HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
	DWORD w = 0;
	CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text.data(), static_cast<DWORD>(text.size()), &w, nullptr));
	CloseHandle(f);
}

/* The Linux SDK's state files (pair.py _verify_and_save(), identity.py), synthetic, into the DPAPI store. */
static void test_import()
{
	wchar_t tmp[MAX_PATH];
	GetTempPathW(MAX_PATH, tmp);
	const std::wstring pid = std::to_wstring(GetCurrentProcessId());
	const std::wstring wlin = std::wstring(tmp) + L"muse_import_linux_" + pid;
	const std::wstring wwin = std::wstring(tmp) + L"muse_import_win_" + pid;
	CreateDirectoryW(wlin.c_str(), nullptr);
	char lin[MAX_PATH * 3], win[MAX_PATH * 3];
	WideCharToMultiByte(CP_UTF8, 0, wlin.c_str(), -1, lin, sizeof lin, nullptr, nullptr);
	WideCharToMultiByte(CP_UTF8, 0, wwin.c_str(), -1, win, sizeof win, nullptr, nullptr);

	const std::string access = "hatch_access:" + std::string(80, 'A'), refresh = "hatch_refresh:" + std::string(60, 'R');
	const auto pairing_json = [&](std::string_view node_id, std::string_view extra) {
		return "{\n  \"access_token\": \"" + access + "\",\n  \"refresh_token\": \"" + refresh +
		       "\",\n  \"token_type\": \"device\",\n  \"username\": \"\",\n  \"api_url\": \"https://hatch-api.meta.ai\","
		       "\n  \"api_url_v2\": \"https://api.muse.ai\",\n  \"noise_host\": \"hatch.metaaivm.com\","
		       "\n  \"access_token_saved_at\": 1798000000,\n  \"sdk_token_hint\": \"mgst_...w\",\n  \"node_id\": \"" +
		       std::string(node_id) + "\",\n  \"preferred_vm_id\": \"0f0e0d0c-aaaa-bbbb-cccc-000000000001\"," +
		       std::string(extra) + "\n  \"pairing_id\": \"" + std::string(32, 'f') + "\"\n}";
	};
	muse::gadget::ImportOptions o;
	o.linux_state_dir = std::string(lin) + "\\";
	o.state_dir = win;
	std::string logged;
	o.on_log = [&](std::string_view l) { logged += std::string(l) + "\n"; };
	std::string error;
	const auto secret_free = [&](const std::string &s) {
		return s.find("AAAAAAAA") == std::string::npos && s.find("RRRRRRRR") == std::string::npos;
	};

	CHECK(!muse::gadget::ImportLinuxPairing(o, &error) && error == "identity.json is missing");
	WriteText(wlin + L"\\identity.json", "{\"mac\": \"AA:bb:cc:dd:ee:ff\"}");
	CHECK(!muse::gadget::ImportLinuxPairing(o, &error) && error.find("no valid \"mac\"") != std::string::npos);
	WriteText(wlin + L"\\identity.json", "{\n  \"mac\": \"06:11:22:0a:1b:2c\"\n}");
	CHECK(!muse::gadget::ImportLinuxPairing(o, &error) && error == "pairing.json is missing");
	WriteText(wlin + L"\\pairing.json", "{not json");
	CHECK(!muse::gadget::ImportLinuxPairing(o, &error) && error == "pairing.json is not a JSON object");
	WriteText(wlin + L"\\pairing.json", pairing_json("gadget-ffffff", ""));
	CHECK(!muse::gadget::ImportLinuxPairing(o, &error) && error.find("node id mismatch") != std::string::npos);
	CHECK(secret_free(error));
	WriteText(wlin + L"\\pairing.json", pairing_json("not an id", ""));
	CHECK(!muse::gadget::ImportLinuxPairing(o, &error) && error.find("no node id") != std::string::npos);
	WriteText(wlin + L"\\pairing.json", "{\"access_token\": \"x\", \"refresh_token\": \" \", \"node_id\": \"gadget-0a1b2c\"}");
	CHECK(!muse::gadget::ImportLinuxPairing(o, &error) && error == "pairing.json lacks device tokens");
	WriteText(wlin + L"\\pairing.json", pairing_json("gadget-0a1b2c", "\n  \"username\": 5,"));
	CHECK(!muse::gadget::ImportLinuxPairing(o, &error) && error == "pairing.json has a field of the wrong type");
	bool missing = false;
	CHECK(!store::LoadPairing(store::StateDir(win), &missing) && missing); /* nothing written by a refusal */

	WriteText(wlin + L"\\pairing.json", pairing_json("gadget-0a1b2c", ""));
	CHECK(muse::gadget::ImportLinuxPairing(o, &error));
	CHECK(logged.find("gadget-0a1b2c") != std::string::npos && logged.find(store::Fingerprint(access)) != std::string::npos);
	CHECK(secret_free(logged) && logged.find("0f0e0d0c") == std::string::npos);
	const std::wstring dir = store::StateDir(win);
	{
		const auto r = store::LoadPairing(dir);
		CHECK(r && r->access_token == access && r->refresh_token == refresh && r->username.empty());
		CHECK(r && r->node_id == "gadget-0a1b2c" && r->saved_at == 1798000000 && r->noise_host == "hatch.metaaivm.com");
		CHECK(r && r->api_url == "https://hatch-api.meta.ai" && r->api_url_v2 == "https://api.muse.ai");
		CHECK(r && r->preferred_vm_id == "0f0e0d0c-aaaa-bbbb-cccc-000000000001");
		const auto id = store::LoadOrCreateIdentity(dir);
		CHECK(id && id->mac == "06:11:22:0a:1b:2c" && id->SetupNodeId() == r->node_id);
		const auto s = muse::gadget::GetStoredPairing(win);
		CHECK(s.paired && s.node_id == "gadget-0a1b2c");
	}

	/* A stored pairing stays without force; with force it is replaced. */
	WriteText(wlin + L"\\pairing.json", pairing_json("gadget-0a1b2c", "\n  \"api_url_v2\": \"http://plain.example\","));
	CHECK(!muse::gadget::ImportLinuxPairing(o, &error) && error.find("--force") != std::string::npos);
	o.force = true;
	CHECK(muse::gadget::ImportLinuxPairing(o, &error));
	const auto r = store::LoadPairing(dir);
	CHECK(r && r->api_url_v2.empty()); /* https only, as pairing keeps it */

	CHECK(muse::gadget::ForgetPairing(nullptr, win));
	DeleteFileW((dir + L"\\identity.dat").c_str());
	RemoveDirectoryW(dir.c_str());
	DeleteFileW((wlin + L"\\identity.json").c_str());
	DeleteFileW((wlin + L"\\pairing.json").c_str());
	RemoveDirectoryW(wlin.c_str());
}

int main()
{
	test_framing();
	test_b64();
	test_store();
	test_fingerprint();
	test_vms();
	test_sdk_token();
	test_import();
	if (failures)
		std::printf("%d failures\n", failures);
	else
		std::printf("pairing_test: ok\n");
	return failures ? 1 : 0;
}

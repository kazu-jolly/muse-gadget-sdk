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
 * store, the VM list and its selection (test_muse_api.py, service.select_vm), and the SDK token check. Fake secrets
 * only. */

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

int main()
{
	test_framing();
	test_b64();
	test_store();
	test_fingerprint();
	test_vms();
	test_sdk_token();
	if (failures)
		std::printf("%d failures\n", failures);
	else
		std::printf("pairing_test: ok\n");
	return failures ? 1 : 0;
}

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

#include "pairing/muse_api.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>

#include "json.h"
#include "muse_server_hosts.h"

namespace muse::gadget::api {

namespace {

constexpr int kFetchTimeoutMs = 15000; /* muse_api.py FETCH_TIMEOUT_S */
constexpr int kWakeTimeoutMs = 10000;  /* muse_api.py WAKE_TIMEOUT_S */
constexpr int kRefreshTimeoutMs = 15000; /* muse_api.py _post_refresh() */
constexpr size_t kMaxBody = 1 << 20;

std::string Text(const std::vector<json::Member> &m, std::string_view key)
{
	const json::Member *f = json::Find(m, key);
	std::string s;
	return f && json::DecodeString(f->raw, s) ? s : std::string();
}

bool Truthy(const std::vector<json::Member> &m, std::string_view key)
{
	const json::Member *f = json::Find(m, key);
	return f && json::Truthy(f->raw);
}

std::wstring Widen(std::string_view s)
{
	const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
	std::wstring w(static_cast<size_t>(n > 0 ? n : 0), L'\0');
	if (n > 0)
		MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
	return w;
}

struct Handles {
	HINTERNET session = nullptr, connect = nullptr, request = nullptr;
	~Handles()
	{
		if (request)
			WinHttpCloseHandle(request);
		if (connect)
			WinHttpCloseHandle(connect);
		if (session)
			WinHttpCloseHandle(session);
	}
};

bool IsLabelChar(char c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
}

} // namespace

Vm::~Vm()
{
	SecureZeroMemory(vm_auth_token.data(), vm_auth_token.size());
}

std::string ApiRoot(std::string_view api_url_v2)
{
	std::string root(api_url_v2);
	if (!muse_server_api_allowed(root.c_str()) || root.empty())
		root = kApiBase;
	while (!root.empty() && root.back() == '/')
		root.pop_back();
	return root;
}

std::vector<Vm> ParseVmList(std::string_view body, std::string *problem)
{
	std::vector<json::Member> data;
	if (!json::ParseObject(body, &data)) {
		*problem = "unexpected response";
		return {};
	}
	if (Truthy(data, "error_title") || Truthy(data, "backend_error_code")) {
		*problem = "error " + Text(data, "error_title") + " " + Text(data, "backend_error_code");
		return {};
	}
	const json::Member *list = json::Find(data, "vm_list");
	std::vector<std::string_view> entries;
	if (!list || !json::ParseArray(list->raw, entries)) {
		*problem = "missing vm_list";
		return {};
	}
	std::vector<Vm> vms;
	for (const std::string_view entry : entries) {
		std::vector<json::Member> e;
		if (!json::ParseObject(entry, &e))
			continue;
		Vm vm;
		vm.vm_url = Text(e, "vm_ws_url");
		if (vm.vm_url.empty())
			vm.vm_url = Text(e, "vm_url");
		vm.vm_auth_token = Text(e, "vm_auth_token");
		if (vm.vm_url.empty() || vm.vm_auth_token.empty())
			continue;
		vm.vm_name = Text(e, "vm_name");
		vm.vm_id = Text(e, "vm_id");
		vm.is_default = Truthy(e, "default");
		vms.push_back(vm);
	}
	if (vms.empty())
		*problem = "no VMs";
	return vms;
}

namespace {

struct Answer {
	int status = 0; /* 0: no answer */
	bool sent = false; /* the whole request went (WinHttpSendRequest succeeded) */
	std::string body, problem;
	~Answer() { SecureZeroMemory(body.data(), body.size()); }
};

/* One request to an allowed API base over TLS with the device token, never following a redirect. A 2xx's body is
 * read; any other status is only reported. */
void Request(Answer &r, const wchar_t *method, const wchar_t *path, std::string_view access_token, std::string_view root,
	     std::string_view json_body, int timeout_ms, bool api_version = true)
{
	constexpr std::string_view kScheme = "https://";
	if (root.substr(0, kScheme.size()) != kScheme || !muse_server_api_allowed(std::string(root).c_str())) {
		r.problem = "API base not allowed";
		return;
	}
	Handles h;
	const std::wstring agent = L"musegadget-windows/" + Widen(MUSE_GADGET_WIN32_VERSION) + L" (Windows)";
	h.session = WinHttpOpen(agent.c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
				WINHTTP_NO_PROXY_BYPASS, 0);
	if (h.session) {
		WinHttpSetTimeouts(h.session, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
		h.connect = WinHttpConnect(h.session, Widen(root.substr(kScheme.size())).c_str(),
					   INTERNET_DEFAULT_HTTPS_PORT, 0);
	}
	if (h.connect)
		h.request = WinHttpOpenRequest(h.connect, method, path, nullptr, WINHTTP_NO_REFERER,
					       WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
	if (!h.request) {
		r.problem = "WinHTTP error " + std::to_string(GetLastError());
		return;
	}
	DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER; /* the bearer never leaves its origin */
	WinHttpSetOption(h.request, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof policy);
	std::wstring headers = L"Authorization: Bearer " + Widen(access_token) + L"\r\n";
	if (api_version)
		headers += L"X-API-Version: 1.0.0\r\n";
	if (!json_body.empty())
		headers += L"Content-Type: application/json\r\n";
	const BOOL sent = WinHttpSendRequest(h.request, headers.c_str(), static_cast<DWORD>(headers.size()),
					     json_body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char *>(json_body.data()),
					     static_cast<DWORD>(json_body.size()), static_cast<DWORD>(json_body.size()), 0);
	SecureZeroMemory(headers.data(), headers.size() * sizeof(wchar_t));
	r.sent = sent != FALSE;
	DWORD status = 0, size = sizeof status;
	if (!sent || !WinHttpReceiveResponse(h.request, nullptr) ||
	    !WinHttpQueryHeaders(h.request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
				 WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX)) {
		r.problem = "no answer (WinHTTP error " + std::to_string(GetLastError()) + ")";
		return;
	}
	r.status = static_cast<int>(status);
	if (status < 200 || status >= 300) {
		r.problem = "HTTP " + std::to_string(status);
		return;
	}
	for (;;) {
		DWORD avail = 0, got = 0;
		if (!WinHttpQueryDataAvailable(h.request, &avail)) {
			r.problem = "the answer was cut short";
			return;
		}
		if (avail == 0)
			break;
		if (r.body.size() + avail > kMaxBody) {
			r.problem = "the answer is too large";
			return;
		}
		const size_t at = r.body.size();
		r.body.resize(at + avail);
		if (!WinHttpReadData(h.request, r.body.data() + at, avail, &got)) {
			r.problem = "the answer was cut short";
			return;
		}
		r.body.resize(at + got);
	}
}

} // namespace

FetchResult FetchVms(std::string_view access_token, std::string_view root)
{
	FetchResult r;
	Answer a;
	Request(a, L"GET", L"/fetch_vms", access_token, root, {}, kFetchTimeoutMs);
	r.status = a.status;
	r.problem = a.problem;
	if (a.problem.empty())
		r.vms = ParseVmList(a.body, &r.problem);
	return r;
}

WakeResult WakeVm(std::string_view access_token, std::string_view vm_id, std::string_view root)
{
	Answer a;
	Request(a, L"POST", L"/vm/wake", access_token, root, "{\"vm_id\":" + json::Quote(vm_id) + "}", kWakeTimeoutMs);
	return {a.status, a.problem};
}

RefreshResult::~RefreshResult()
{
	SecureZeroMemory(access_token.data(), access_token.size());
	SecureZeroMemory(refresh_token.data(), refresh_token.size());
}

bool ParseRefreshAnswer(std::string_view body, RefreshResult &r)
{
	std::vector<json::Member> data;
	if (!json::ParseObject(body, &data))
		return false;
	std::vector<json::Member> payload;
	const json::Member *p = json::Find(data, "payload");
	const std::vector<json::Member> &tokens = p && json::ParseObject(p->raw, &payload) ? payload : data;
	r.access_token = Text(tokens, "access_token");
	r.refresh_token = Text(tokens, "refresh_token");
	if (!r.access_token.empty() && !r.refresh_token.empty())
		return true;
	SecureZeroMemory(r.access_token.data(), r.access_token.size());
	SecureZeroMemory(r.refresh_token.data(), r.refresh_token.size());
	r.access_token.clear();
	r.refresh_token.clear();
	return false;
}

bool MayHaveRotated(int status)
{
	if (status == kNotSent || (status >= 300 && status < 500) || status == 503)
		return false;
	return status == kNoAnswer || status >= 500;
}

RefreshResult RefreshDeviceToken(std::string_view refresh_token, std::string_view device_id, std::string_view root,
				 std::string_view sdk_token)
{
	RefreshResult r;
	/* Apps hand over refresh tokens that already carry the hatch_refresh: prefix; doubling it makes the server
	 * refuse it (the ESP32's and Linux's rule: the part after the last colon). */
	const size_t colon = refresh_token.rfind(':');
	const std::string_view raw = colon == std::string_view::npos ? refresh_token : refresh_token.substr(colon + 1);
	std::string body = "{\"device_id\":" + json::Quote(device_id);
	if (!sdk_token.empty())
		body += ",\"sdk_token\":" + json::Quote(sdk_token);
	body += "}";
	std::string bearer = "hatch_refresh:" + std::string(raw);
	Answer a;
	Request(a, L"POST", L"/device_token/refresh", bearer, root, body, kRefreshTimeoutMs, false);
	SecureZeroMemory(bearer.data(), bearer.size());
	SecureZeroMemory(body.data(), body.size());
	r.problem = a.problem;
	if (a.status == 0) {
		r.status = a.sent ? kNoAnswer : kNotSent;
		return r;
	}
	r.status = a.status;
	if (a.status >= 200 && a.status < 300) {
		/* A 2xx is a rotation done: one whose pair can't be read is a pair lost. */
		if (!a.problem.empty() || !ParseRefreshAnswer(a.body, r)) {
			r.status = kNoAnswer;
			if (r.problem.empty())
				r.problem = "the answer lacks the tokens";
		} else {
			r.status = 200;
		}
	}
	return r;
}

std::string VmSessionId(const Vm &vm)
{
	if (!vm.vm_id.empty())
		return vm.vm_id;
	const size_t scheme = vm.vm_url.find("://");
	if (scheme == std::string::npos)
		return {};
	const std::string host = vm.vm_url.substr(scheme + 3);
	const size_t dot = host.find('.');
	if (dot == std::string::npos || dot == 0)
		return {};
	for (size_t i = 0; i < dot; i++)
		if (!IsLabelChar(host[i]))
			return {};
	return host.substr(0, dot);
}

const Vm *SelectVm(const std::vector<Vm> &vms, std::string_view preferred_vm_id)
{
	if (!preferred_vm_id.empty())
		for (const Vm &vm : vms)
			if (VmSessionId(vm) == preferred_vm_id)
				return &vm;
	for (const Vm &vm : vms)
		if (vm.is_default)
			return &vm;
	return vms.empty() ? nullptr : &vms.front();
}

} // namespace muse::gadget::api

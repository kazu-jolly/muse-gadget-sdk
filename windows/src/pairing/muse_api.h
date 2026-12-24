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

/* The Muse device API's VM list and VM wake, as linux/src/musegadget/muse_api.py fetch_vms_with_status(), wake_vm()
 * and service.py select_vm(): GET <root>/fetch_vms and POST <root>/vm/wake with the device token, over WinHTTP with
 * TLS, to the fixed hosts only and never following a redirect (the token stays on its origin). Internal. */
#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace muse::gadget::api {

/* muse_api.py API_BASE: the default root, and the first of muse_server_hosts.h's allowed API bases. */
inline constexpr const char *kApiBase = "https://api.muse.ai";

struct Vm {
	std::string vm_url, vm_auth_token, vm_name, vm_id;
	bool is_default = false;
	~Vm();
	Vm() = default;
	Vm(const Vm &) = default;
	Vm &operator=(const Vm &) = default;
};

/* api_url_v2 when it is an allowed base (muse_server_hosts.h), else kApiBase; without a trailing slash. */
std::string ApiRoot(std::string_view api_url_v2);

/* A fetch_vms body: the usable entries (a URL and a bearer each), or empty with *problem saying why. */
std::vector<Vm> ParseVmList(std::string_view body, std::string *problem);

struct FetchResult {
	std::vector<Vm> vms;
	int status = 0; /* the HTTP status; 0 when no answer came */
	std::string problem;
};

FetchResult FetchVms(std::string_view access_token, std::string_view root);

/* muse_api.py wake_vm(): POST <root>/vm/wake {"vm_id"} with the device token, asking the API to start a suspended VM.
 * status 200 also answers for a VM that is up; 0 when no answer came. */
struct WakeResult {
	int status = 0;
	std::string problem;
};

WakeResult WakeVm(std::string_view access_token, std::string_view vm_id, std::string_view root);

/* The VM id a session names for an entry: its vm_id, else the first host label of its vm_url
 * (muse_api.py vm_session_id()). "" when there is none. */
std::string VmSessionId(const Vm &vm);

/* The one setup named, else the default, else the first; nullptr for none (service.py select_vm()). */
const Vm *SelectVm(const std::vector<Vm> &vms, std::string_view preferred_vm_id);

} // namespace muse::gadget::api

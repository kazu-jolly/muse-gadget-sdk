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

/* The Windows setup logic (SetupController, PairingSession, the DPAPI store) behind an in-memory transport, speaking
 * the line protocol of xplat/mg_link_setup/tests/sim.c so that suite's phone (tests/phone.py) drives it: one command
 * per line, "OK" after each; "N <hex>" a notification, "D" a disconnect, "L <text>" a log line.
 *
 *   setup_sim --dir <state dir> [--sdk <token>] [--offline]   serve commands on stdin
 *   setup_sim --show <state dir>                              print the stored pairing (fingerprints only)
 *
 * Provisioning runs inline and the Muse API is faked: the access token "bad" is refused (auth_failed), any other
 * lists one VM. Fake tokens only. */

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>

#include "pairing/setup_controller.h"
#include "pairing/store.h"

namespace setup = muse::gadget::setup;
namespace store = muse::gadget::store;

namespace {

double g_now_s = 0;

void Line(const char *tag, const std::string &text)
{
	std::printf("%s %s\n", tag, text.c_str());
}

class MemoryTransport final : public setup::Transport {
public:
	int mtu = setup::kDefaultAttMtu;

	void SendPackets(const std::vector<setup::Bytes> &packets) override
	{
		for (const auto &p : packets) {
			std::printf("N ");
			for (const uint8_t b : p)
				std::printf("%02x", b);
			std::printf("\n");
		}
	}
	int Mtu() override { return mtu; }
	void Disconnect(double) override { std::printf("D\n"); }
};

class FakeNetwork final : public setup::Network {
public:
	bool online = true;
	bool IsOnline() override { return online; }
	bool CachedOnline() override { return online; }
	std::string CurrentConnectionEntry() override { return "{\"ssid\":\"Use current connection\",\"rssi\":-40,\"secure\":false}"; }
};

setup::Bytes FromHex(const std::string &hex)
{
	setup::Bytes out;
	for (size_t i = 0; i + 1 < hex.size(); i += 2)
		out.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
	return out;
}

int Show(const std::string &dir)
{
	const std::wstring d = store::StateDir(dir);
	const auto ident = store::LoadOrCreateIdentity(d);
	const auto rec = store::LoadPairing(d);
	if (!ident || !rec) {
		std::printf("none\n");
		return 1;
	}
	std::printf("identity %s\nnode %s\naccess %s\nrefresh %s\nusername %s\nvm %s\n", ident->SetupNodeId().c_str(),
		    rec->node_id.c_str(), store::Fingerprint(rec->access_token).c_str(),
		    store::Fingerprint(rec->refresh_token).c_str(), rec->username.c_str(), rec->preferred_vm_id.c_str());
	return 0;
}

} // namespace

int main(int argc, char **argv)
{
	std::setvbuf(stdout, nullptr, _IOFBF, 1 << 16);
	std::string dir, sdk;
	FakeNetwork network;
	for (int i = 1; i < argc; i++) {
		if (!std::strcmp(argv[i], "--show") && i + 1 < argc)
			return Show(argv[i + 1]);
		if (!std::strcmp(argv[i], "--dir") && i + 1 < argc)
			dir = argv[++i];
		else if (!std::strcmp(argv[i], "--sdk") && i + 1 < argc)
			sdk = argv[++i];
		else if (!std::strcmp(argv[i], "--offline"))
			network.online = false;
	}
	const std::wstring state = store::StateDir(dir);
	const auto ident = state.empty() ? std::nullopt : store::LoadOrCreateIdentity(state);
	if (!ident) {
		std::printf("X no state directory\n");
		return 1;
	}

	setup::PairingSession session({ident->SetupNodeId(), ident->DeviceId(), ident->mac, "0.1.0-test", sdk},
				      [] { return g_now_s; });
	MemoryTransport transport;
	setup::SetupController::Options o;
	o.pairing = &session;
	o.node_id = ident->SetupNodeId();
	o.version = "0.1.0-test";
	o.transport = &transport;
	o.network = &network;
	o.provision_inline = true;
	o.log = [](std::string_view l) { Line("L", std::string(l)); };
	o.progress = [](std::string_view l) { Line("L", "progress: " + std::string(l)); };
	o.on_complete = [] { std::printf("E provisioned\n"); };
	o.provision = [&](const setup::Credentials &c, const setup::SetupController::Commit &commit) -> std::string {
		if (c.access_token == "bad")
			return "auth_failed";
		store::PairingRecord rec;
		rec.access_token = c.access_token;
		rec.refresh_token = c.refresh_token;
		rec.username = c.username;
		rec.api_url_v2 = c.api_url_v2;
		rec.noise_host = c.noise_host;
		rec.preferred_vm_id = c.preferred_vm_id;
		rec.node_id = ident->SetupNodeId();
		rec.saved_at = 1;
		return commit([&] { return store::SavePairing(state, rec); }) ? "" : "error_storage";
	};
	setup::SetupController controller(std::move(o));

	std::string line;
	while (std::getline(std::cin, line)) {
		const size_t sp = line.find(' ');
		const std::string cmd = line.substr(0, sp), arg = sp == std::string::npos ? "" : line.substr(sp + 1);
		if (cmd == "connect" || cmd == "poll") {
			g_now_s = std::stod(arg) / 1000.0;
		} else if (cmd == "mtu") {
			transport.mtu = std::stoi(arg);
		} else if (cmd == "rx") {
			controller.OnWrite(FromHex(arg));
		} else if (cmd == "disconnect") {
			controller.OnDisconnect();
		} else if (cmd == "quit") {
			std::printf("OK\n");
			std::fflush(stdout);
			return 0;
		} else {
			std::printf("X unknown command %s\n", cmd.c_str());
		}
		std::printf("OK\n");
		std::fflush(stdout);
	}
	return 0;
}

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

/* The setup service on Windows' own Bluetooth stack (WinRT, C++/WinRT from the Windows SDK), as
 * linux/src/musegadget/ble_server.py does it on BlueZ: a GattServiceProvider for the setup service with RX (write,
 * write without response) and TX (read, notify), advertised connectable, plus a BluetoothLEAdvertisementPublisher
 * for the manufacturer data. And the PC's network state for setup. Internal; WinRT stays inside the .cpp. */
#pragma once

#include <functional>
#include <memory>
#include <string>
#include <string_view>

#include "pairing/setup_controller.h"

namespace muse::gadget::setup {

class BleServer : public Transport {
public:
	struct Sink {
		std::function<void(const Bytes &)> on_write; /* one RX write, in arrival order */
		std::function<void()> on_disconnect;          /* the phone that wrote last went away */
		std::function<void(std::string_view)> log;
	};

	/* Registers the service and starts advertising. Null with the reason in *error (Bluetooth off, no LE
	 * peripheral role, ...). Call from a thread in the multithreaded apartment. */
	static std::unique_ptr<BleServer> Open(std::string_view local_name, Sink sink, std::string *error);

	/* Stops advertising and removes the service. Also what the destructor does. */
	virtual void Close() = 0;
};

/* Windows' own view of connectivity (NetworkInformation), which answers at once, so there is no probe thread. */
std::unique_ptr<Network> CreateWindowsNetwork();

} // namespace muse::gadget::setup

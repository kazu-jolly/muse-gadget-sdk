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

#include "pairing/ble_winrt.h"

#include <chrono>
#include <mutex>
#include <thread>

#include <winrt/Windows.Devices.Bluetooth.Advertisement.h>
#include <winrt/Windows.Devices.Bluetooth.GenericAttributeProfile.h>
#include <winrt/Windows.Devices.Bluetooth.h>
#include <winrt/Windows.Devices.Radios.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Networking.Connectivity.h>
#include <winrt/Windows.Storage.Streams.h>
#include <winrt/Windows.System.Threading.h>

#include "json.h"
#include "mg_link_setup.h" /* MGLS_SERVICE_UUID, MGLS_RX_UUID, MGLS_TX_UUID */
#include "mgcommands.h"    /* MG_MIN_ATT_MTU */

namespace muse::gadget::setup {

namespace {

using namespace winrt::Windows::Devices::Bluetooth;
using namespace winrt::Windows::Devices::Bluetooth::Advertisement;
using namespace winrt::Windows::Devices::Bluetooth::GenericAttributeProfile;
using winrt::Windows::Storage::Streams::DataReader;
using winrt::Windows::Storage::Streams::DataWriter;
using winrt::Windows::Storage::Streams::IBuffer;

/* ble_server.py PAIRED_FLAG_COMPANY_ID and its flags byte: 0xFFFF (the unassigned company id) and 0x00, as the Linux
 * client sends them (informational, not authenticated). */
constexpr uint16_t kCompanyId = 0xFFFF;
constexpr uint8_t kAdvFlags = 0x00;

uint32_t Hex(std::string_view s)
{
	uint32_t v = 0;
	for (const char c : s)
		v = (v << 4) | static_cast<uint32_t>(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
	return v;
}

/* "7FDD3D1C-38EA-46CF-8B46-314ECF5F240C" as a GUID. */
winrt::guid Guid(std::string_view s)
{
	winrt::guid g{Hex(s.substr(0, 8)), static_cast<uint16_t>(Hex(s.substr(9, 4))),
		      static_cast<uint16_t>(Hex(s.substr(14, 4))), {}};
	const std::string tail = std::string(s.substr(19, 4)) + std::string(s.substr(24, 12));
	for (size_t i = 0; i < 8; i++)
		g.Data4[i] = static_cast<uint8_t>(Hex(std::string_view(tail).substr(2 * i, 2)));
	return g;
}

IBuffer ToBuffer(const Bytes &data)
{
	DataWriter w;
	w.WriteBytes(winrt::array_view<const uint8_t>(data.data(), data.data() + data.size()));
	return w.DetachBuffer();
}

std::string Message(const winrt::hresult_error &e)
{
	return winrt::to_string(e.message());
}

class WinRtBleServer final : public BleServer {
public:
	WinRtBleServer(Sink sink) : sink_(std::move(sink)) {}
	~WinRtBleServer() override { Close(); }

	bool Start(std::string_view local_name, std::string *error);

	void SendPackets(const std::vector<Bytes> &packets) override
	{
		for (size_t i = 0; i < packets.size(); i++) {
			if (i)
				std::this_thread::sleep_for(std::chrono::milliseconds(kChunkStaggerMs));
			try {
				{
					std::lock_guard<std::mutex> lock(mu_);
					last_value_ = packets[i];
				}
				tx_.NotifyValueAsync(ToBuffer(packets[i])).get(); /* in order: one at a time */
			} catch (const winrt::hresult_error &e) {
				Log("notify failed: " + Message(e));
			}
		}
	}

	int Mtu() override
	{
		std::lock_guard<std::mutex> lock(mu_);
		return mtu_;
	}

	void Disconnect(double delay_s) override
	{
		/* Windows gives a GATT server no call that drops a central. Closing our hold on the session lets the stack
		 * end the link once nothing else uses it; the apps also leave by themselves after these errors. */
		const auto delay = std::chrono::duration_cast<winrt::Windows::Foundation::TimeSpan>(
			std::chrono::duration<double>(delay_s));
		try {
			std::lock_guard<std::mutex> lock(mu_);
			timer_ = winrt::Windows::System::Threading::ThreadPoolTimer::CreateTimer(
				[this](auto &&) {
					std::lock_guard<std::mutex> inner(mu_);
					if (session_) {
						session_.Close();
						Log("released the phone's GATT session");
					}
				},
				delay);
		} catch (const winrt::hresult_error &e) {
			Log("disconnect failed: " + Message(e));
		}
	}

	void Close() override
	{
		std::lock_guard<std::mutex> lock(mu_);
		if (closed_)
			return;
		closed_ = true;
		try {
			if (timer_)
				timer_.Cancel();
			if (publisher_)
				publisher_.Stop();
			if (provider_)
				provider_.StopAdvertising();
		} catch (const winrt::hresult_error &) {
		}
		write_revoker_.revoke();
		read_revoker_.revoke();
		status_revoker_.revoke();
		mtu_revoker_.revoke();
		session_ = nullptr;
		publisher_ = nullptr;
		provider_ = nullptr;
	}

private:
	void Log(const std::string &line)
	{
		if (sink_.log)
			sink_.log(line);
	}

	void OnWrite(const GattWriteRequestedEventArgs &args)
	{
		auto deferral = args.GetDeferral();
		Bytes data;
		bool got = false;
		try {
			Track(args.Session());
			GattWriteRequest request = args.GetRequestAsync().get();
			if (request) {
				const IBuffer value = request.Value();
				data.resize(value.Length());
				DataReader::FromBuffer(value).ReadBytes(data);
				if (request.Option() == GattWriteOption::WriteWithResponse)
					request.Respond();
				got = true;
			}
		} catch (const winrt::hresult_error &e) {
			Log("write failed: " + Message(e));
		}
		deferral.Complete();
		if (got && sink_.on_write)
			sink_.on_write(data);
	}

	void OnRead(const GattReadRequestedEventArgs &args)
	{
		auto deferral = args.GetDeferral();
		try {
			GattReadRequest request = args.GetRequestAsync().get();
			Bytes value;
			{
				std::lock_guard<std::mutex> lock(mu_);
				value = last_value_;
			}
			if (request)
				request.RespondWithValue(ToBuffer(value));
		} catch (const winrt::hresult_error &e) {
			Log("read failed: " + Message(e));
		}
		deferral.Complete();
	}

	/* Follows the phone that wrote last, as ble_server.py follows the device in the write's options. */
	void Track(const GattSession &session)
	{
		std::lock_guard<std::mutex> lock(mu_);
		const winrt::hstring id = session.DeviceId().Id();
		if (session_ && session_.DeviceId().Id() == id)
			return;
		status_revoker_.revoke();
		mtu_revoker_.revoke();
		session_ = session;
		mtu_ = session.MaxPduSize();
		Log("phone connected, ATT MTU " + std::to_string(mtu_));
		if (mtu_ < MG_MIN_ATT_MTU)
			Log("the phone's MTU is under MG_MIN_ATT_MTU: setup messages go in more, smaller notifications");
		status_revoker_ = session.SessionStatusChanged(
			winrt::auto_revoke, [this, id](const GattSession &, const GattSessionStatusChangedEventArgs &a) {
				if (a.Status() != GattSessionStatus::Closed)
					return;
				bool ours;
				{
					std::lock_guard<std::mutex> inner(mu_);
					ours = session_ && session_.DeviceId().Id() == id;
					if (ours) {
						session_ = nullptr;
						mtu_ = kDefaultAttMtu;
					}
				}
				if (ours && sink_.on_disconnect)
					sink_.on_disconnect();
			});
		mtu_revoker_ = session.MaxPduSizeChanged(winrt::auto_revoke, [this](const GattSession &s, auto &&) {
			std::lock_guard<std::mutex> inner(mu_);
			if (session_ == s) {
				mtu_ = s.MaxPduSize();
				Log("ATT MTU " + std::to_string(mtu_));
			}
		});
	}

	Sink sink_;
	std::mutex mu_;
	bool closed_ = false;
	GattServiceProvider provider_{nullptr};
	GattLocalCharacteristic tx_{nullptr};
	BluetoothLEAdvertisementPublisher publisher_{nullptr};
	GattSession session_{nullptr};
	int mtu_ = kDefaultAttMtu;
	Bytes last_value_;
	winrt::Windows::System::Threading::ThreadPoolTimer timer_{nullptr};
	GattLocalCharacteristic::WriteRequested_revoker write_revoker_;
	GattLocalCharacteristic::ReadRequested_revoker read_revoker_;
	GattSession::SessionStatusChanged_revoker status_revoker_;
	GattSession::MaxPduSizeChanged_revoker mtu_revoker_;
};

bool WinRtBleServer::Start(std::string_view local_name, std::string *error)
{
	try {
		const BluetoothAdapter adapter = BluetoothAdapter::GetDefaultAsync().get();
		if (!adapter) {
			*error = "No Bluetooth adapter found; pairing needs Bluetooth LE.";
			return false;
		}
		if (!adapter.IsLowEnergySupported() || !adapter.IsPeripheralRoleSupported()) {
			*error = "This PC's Bluetooth can't act as an LE peripheral, which pairing needs.";
			return false;
		}
		const auto radio = adapter.GetRadioAsync().get();
		if (radio && radio.State() != winrt::Windows::Devices::Radios::RadioState::On) {
			*error = "Bluetooth is turned off: turn it on in Settings > Bluetooth & devices, then pair again.";
			return false;
		}

		const GattServiceProviderResult created = GattServiceProvider::CreateAsync(Guid(MGLS_SERVICE_UUID)).get();
		if (created.Error() != BluetoothError::Success) {
			*error = "Windows refused the setup service (BluetoothError " +
				 std::to_string(static_cast<int>(created.Error())) + ").";
			return false;
		}
		provider_ = created.ServiceProvider();

		GattLocalCharacteristicParameters rx_params;
		rx_params.CharacteristicProperties(GattCharacteristicProperties::Write |
						   GattCharacteristicProperties::WriteWithoutResponse);
		rx_params.WriteProtectionLevel(GattProtectionLevel::Plain); /* the records are encrypted end to end */
		const auto rx = provider_.Service().CreateCharacteristicAsync(Guid(MGLS_RX_UUID), rx_params).get();
		GattLocalCharacteristicParameters tx_params;
		tx_params.CharacteristicProperties(GattCharacteristicProperties::Read | GattCharacteristicProperties::Notify);
		tx_params.ReadProtectionLevel(GattProtectionLevel::Plain);
		const auto tx = provider_.Service().CreateCharacteristicAsync(Guid(MGLS_TX_UUID), tx_params).get();
		if (rx.Error() != BluetoothError::Success || tx.Error() != BluetoothError::Success) {
			*error = "Windows refused the setup characteristics.";
			return false;
		}
		tx_ = tx.Characteristic();
		write_revoker_ = rx.Characteristic().WriteRequested(
			winrt::auto_revoke, [this](auto &&, const GattWriteRequestedEventArgs &a) { OnWrite(a); });
		read_revoker_ = tx_.ReadRequested(
			winrt::auto_revoke, [this](auto &&, const GattReadRequestedEventArgs &a) { OnRead(a); });

		/* The service UUID, connectable. Windows puts it in the advertisement itself and names the PC with its own
		 * Bluetooth name (the GAP Device Name), which an app can't change. */
		GattServiceProviderAdvertisingParameters adv;
		adv.IsConnectable(true);
		adv.IsDiscoverable(true);
		provider_.StartAdvertising(adv);

		/* The manufacturer data goes out in a second, non-connectable advertisement, with the name where Windows
		 * takes one there. */
		BluetoothLEAdvertisement ad;
		ad.ManufacturerData().Append(BluetoothLEManufacturerData(kCompanyId, ToBuffer({kAdvFlags})));
		ad.LocalName(winrt::to_hstring(std::string(local_name)));
		try {
			publisher_ = BluetoothLEAdvertisementPublisher(ad);
			publisher_.Start();
		} catch (const winrt::hresult_error &e) {
			Log("advertising the name with the manufacturer data failed (" + Message(e) + "); without it");
			ad.LocalName(L"");
			publisher_ = BluetoothLEAdvertisementPublisher(ad);
			publisher_.Start();
		}
		Log("advertising the setup service; manufacturer data FFFF 00");
		return true;
	} catch (const winrt::hresult_error &e) {
		*error = "Bluetooth setup failed: " + Message(e);
		return false;
	}
}

class WindowsNetwork final : public Network {
public:
	bool IsOnline() override { return CachedOnline(); }

	bool CachedOnline() override
	{
		using namespace winrt::Windows::Networking::Connectivity;
		try {
			const ConnectionProfile p = NetworkInformation::GetInternetConnectionProfile();
			return p && p.GetNetworkConnectivityLevel() == NetworkConnectivityLevel::InternetAccess;
		} catch (const winrt::hresult_error &) {
			return false;
		}
	}

	std::string CurrentConnectionEntry() override
	{
		using namespace winrt::Windows::Networking::Connectivity;
		std::string ssid = "Use current connection"; /* network.py CURRENT_CONNECTION_LABEL */
		try {
			const ConnectionProfile p = NetworkInformation::GetInternetConnectionProfile();
			if (p && p.IsWlanConnectionProfile()) {
				const std::string s = winrt::to_string(p.WlanConnectionProfileDetails().GetConnectedSsid());
				if (!s.empty())
					ssid = s;
			}
		} catch (const winrt::hresult_error &) {
		}
		/* Marked open so the apps skip the password field; whatever comes back is ignored. */
		return "{\"ssid\":" + json::Quote(ssid) + ",\"rssi\":-40,\"secure\":false}";
	}
};

} // namespace

std::unique_ptr<BleServer> BleServer::Open(std::string_view local_name, Sink sink, std::string *error)
{
	auto server = std::make_unique<WinRtBleServer>(std::move(sink));
	if (!server->Start(local_name, error))
		return nullptr;
	return server;
}

std::unique_ptr<Network> CreateWindowsNetwork()
{
	return std::make_unique<WindowsNetwork>();
}

} // namespace muse::gadget::setup

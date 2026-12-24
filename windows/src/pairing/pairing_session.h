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

/* The device side of Muse community pairing v5, ported from linux/src/musegadget/pairing.py so the Muse apps see the
 * same messages: pairing_auth "none", epoch 0, policy confirm_app (a valid client_finished confirms; no press),
 * P-256 ECDH, HKDF-SHA256, AES-256-GCM records. The primitives are xplat/mg_link_setup's (mgls_crypto.h).
 * Thread-safe. Internal. */
#pragma once

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "json.h"

namespace muse::gadget::setup {

/* Wire strings the apps depend on, exactly as pairing.py sends them. */
inline constexpr int kPairingVersion = 5;
inline constexpr const char *kPairingModel = "hatch_link";
inline constexpr const char *kPairingAuth = "none";
inline constexpr const char *kPairingPolicy = "confirm_app";
inline constexpr const char *kErrorInvalidHello = "error_pairing_invalid_hello";
inline constexpr const char *kErrorDecrypt = "error_pairing_decrypt";

struct PairingIdentity {
	std::string node_id;   /* the id a new pairing offers, gadget-xxxxxx */
	std::string device_id; /* hatch-link:<mac> */
	std::string mac;
	std::string firmware_version;
	std::string sdk_token; /* mgst_..., sent once in pairing_confirmed; empty: none */
};

class PairingSession {
public:
	using Clock = std::function<double()>; /* monotonic seconds */

	explicit PairingSession(PairingIdentity identity, Clock clock = {});
	~PairingSession();

	/* The pairing members of get_device_info, as JSON members without braces (pairing.py device_info()). */
	std::string DeviceInfoMembers() const;

	bool Confirmed();
	bool IsCurrent(uint64_t generation);
	void Reset();

	/* pairing_client_hello: pairing_ready's JSON, or nullopt with the status to send in *error. */
	std::optional<std::string> HandleHello(const std::vector<json::Member> &hello, std::string *error);

	/* Opens one mobile-to-device pairing_encrypted record; any failure clears the session (error_pairing_decrypt). */
	std::optional<std::string> Decrypt(const std::vector<json::Member> &envelope);

	/* {"action":"pairing_client_finished"} as the first record confirms (confirm_app): the new generation, or 0
	 * after clearing the session. */
	uint64_t HandleClientFinished(const std::vector<json::Member> &command);

	/* Provisioning from a confirmed session: its generation, or 0. */
	uint64_t MarkProvisioning();
	bool ExtendProvisioning(uint64_t generation);
	/* Runs commit (local storage only) under the session's lock while the session is still the one provisioning. */
	bool CommitProvisioning(uint64_t generation, const std::function<bool()> &commit);

	/* A device-to-mobile record's JSON, or nullopt with no session or a stale nonzero generation. *counter gets its
	 * counter. */
	std::optional<std::string> EncryptJson(std::string_view plaintext, uint64_t generation, uint64_t *counter);
	std::optional<std::string> EncryptStatus(std::string_view status, uint64_t generation, uint64_t *counter);

private:
	enum class State { Idle, WaitClientFinished, Ready, Provisioning };

	bool ExpireLocked();
	void ResetLocked();
	void ClearLocked();
	bool ProvisioningLocked(uint64_t generation);
	double Now() const;

	PairingIdentity id_;
	Clock clock_;
	std::mutex mu_;
	uint64_t generation_ = 0;
	State state_ = State::Idle;
	double deadline_ = 0;
	uint8_t rx_key_[32] = {};
	uint8_t tx_key_[32] = {};
	std::string session_id_b64_;
	uint64_t rx_counter_ = 0, tx_counter_ = 0;
};

/* Unpadded base64url, and its strict decoder (pairing.py b64url_decode: 1 to max_chars, no length of 4n+1). */
std::string B64UrlEncode(const uint8_t *data, size_t size);
bool B64UrlDecode(std::string_view text, std::vector<uint8_t> &out, size_t max_chars = 4096);

} // namespace muse::gadget::setup

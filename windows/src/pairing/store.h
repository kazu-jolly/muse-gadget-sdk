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

/* What pairing keeps on disk, under %LOCALAPPDATA%\MuseGadget\: the identity (identity.dat) and the pairing
 * (pairing.dat), each a JSON object sealed with DPAPI for the current user (CryptProtectData), written to a temporary
 * file and moved into place. Mirrors linux/src/musegadget/identity.py and config.py's pairing.json. Internal. */
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace muse::gadget::store {

/* dir as given (UTF-8), or %LOCALAPPDATA%\MuseGadget when empty. Created when missing. Empty on failure. */
std::wstring StateDir(const std::string &dir);

/* DPAPI, current user, no UI. */
bool ProtectToFile(const std::wstring &path, std::string_view plain);
/* The plaintext, or nullopt (*missing true when there is no file). */
std::optional<std::string> UnprotectFile(const std::wstring &path, bool *missing = nullptr);

/* A random, locally administered MAC-shaped value made once and kept (identity.py): the node id and the BLE name
 * end in its last six hex digits. Never a real hardware address. */
struct Identity {
	std::string mac; /* aa:bb:cc:dd:ee:ff, lowercase */
	std::string Suffix() const;      /* the last six hex digits, lowercase */
	std::string SetupNodeId() const; /* gadget-xxxxxx */
	std::string DeviceId() const;    /* hatch-link:<mac> (a wire string the apps expect) */
	std::string BleName() const;     /* MuseGadgetXXXXXX, as the Linux client names itself */
};

std::optional<Identity> LoadOrCreateIdentity(const std::wstring &dir);
/* Replaces the identity (an import keeps the identity the pairing was made with). */
bool SaveIdentity(const std::wstring &dir, const Identity &identity);
/* identity.py's _MAC_RE: aa:bb:cc:dd:ee:ff, lowercase hex. */
bool ValidMac(std::string_view mac);

/* pairing.json's fields that matter here. Secrets: never logged. */
struct PairingRecord {
	std::string access_token, refresh_token, username, api_url, api_url_v2, noise_host, preferred_vm_id;
	std::string node_id; /* the id the tokens were issued for */
	int64_t saved_at = 0; /* Unix seconds */
	~PairingRecord();
};

bool SavePairing(const std::wstring &dir, const PairingRecord &record);
/* nullopt when there is none, or it can't be read or names no valid node id. */
std::optional<PairingRecord> LoadPairing(const std::wstring &dir, bool *missing = nullptr);
/* True when no pairing is left. */
bool ErasePairing(const std::wstring &dir);

/* config.py token_hash(): what names a token in the device's own records, a SHA-256 prefix (32 hex digits). */
std::string TokenHash(std::string_view token);

/* The device token rotation's journal (config.py ROTATION_FILE, here rotation.dat): which refresh token a rotation
 * presented (its TokenHash, never the token). Written durably before the request goes and removed once the rotated pair
 * is saved, so a stop, crash or power cut in between leaves it: that refresh token may be one behind on the server. */
bool BeginRotation(const std::wstring &dir, std::string_view refresh_token);
bool RotationJournaled(const std::wstring &dir, std::string_view refresh_token);
bool RotationPending(const std::wstring &dir); /* any journal at all */
void EndRotation(const std::wstring &dir);

/* config.py hold_pairing(): after the Muse refused the refresh token of a rotation cut short, the pairing goes and
 * a note of the device's id alone stays (held.dat), so the app can tell it from a revocation. */
bool HoldPairing(const std::wstring &dir, std::string_view node_id, int64_t now);
bool PairingHeld(const std::wstring &dir);
/* The journal and the held note, the last owner's: a new pairing, an import or a forget drops them. */
void DropRotationRecords(const std::wstring &dir);

/* The SDK token kept for token refreshes (config.py SDK_TOKEN_FILE, here sdk_token.dat, sealed): kept across
 * unpairing, as on Linux. Empty when none. */
std::string LoadSdkToken(const std::wstring &dir);
bool SaveSdkToken(const std::wstring &dir, std::string_view token);

/* config.py owner_lock(): held, by every process, while a pairing is saved, rotated or forgotten (LockFileEx on
 * owner.lock). Blocks until it is free. ok() is false when the file can't be opened. */
class OwnerLock {
public:
	explicit OwnerLock(const std::wstring &dir);
	~OwnerLock();
	bool ok() const { return file_ != nullptr; }
	OwnerLock(const OwnerLock &) = delete;
	OwnerLock &operator=(const OwnerLock &) = delete;

private:
	void *file_ = nullptr;
};

/* What a log line may show of a secret: "none", or its length and a SHA-256 prefix ("48 chars, sha256 1a2b3c4d"). */
std::string Fingerprint(std::string_view secret);

/* config.py's NODE_ID_RE: [a-z]+-[0-9a-f]{6}. */
bool ValidNodeId(std::string_view id);

} // namespace muse::gadget::store

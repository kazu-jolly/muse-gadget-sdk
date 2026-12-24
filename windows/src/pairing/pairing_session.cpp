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

#include "pairing/pairing_session.h"

#include <chrono>
#include <cstdlib>
#include <cstring>

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "mgls_crypto.h"
#include "platform.h"

namespace muse::gadget::setup {

namespace {

constexpr const char *kSuite = "p256-hkdf-sha256-aes-gcm-v1";
constexpr const char *kRecordLabel = "hatch-link ble setup v1";
constexpr const char *kSessionIdLabel = "hatch-link session id v1";
constexpr double kClientFinishedTimeoutS = 60;
constexpr double kConfirmedTimeoutS = 120;
constexpr double kProvisioningTimeoutS = 120;
constexpr size_t kPointBytes = 65, kNonceBytes = 16, kSessionIdBytes = 16, kTagBytes = 16;
constexpr size_t kMaxCiphertextB64 = 16384;
constexpr uint8_t kToDevice = 0, kFromDevice = 1;

const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* A member's decoded string, or nullopt when it is absent or not a string. */
std::optional<std::string> Str(const std::vector<json::Member> &m, std::string_view key)
{
	const json::Member *f = json::Find(m, key);
	std::string s;
	if (!f || !json::DecodeString(f->raw, s))
		return std::nullopt;
	return s;
}

void Nonce(uint8_t direction, uint64_t counter, uint8_t out[12])
{
	std::memset(out, 0, 12);
	out[0] = direction;
	for (int i = 0; i < 8; i++)
		out[4 + i] = static_cast<uint8_t>(counter >> (56 - 8 * i));
}

std::string Aad(const std::string &sid, uint8_t direction, uint64_t counter)
{
	return std::string(kRecordLabel) + "|" + sid + "|" + (direction == kToDevice ? "m2d" : "d2m") + "|" +
	       std::to_string(counter);
}

bool ParseCounter(const std::string &text, uint64_t &out)
{
	if (text.empty())
		return false;
	uint64_t v = 0;
	for (const char c : text) {
		if (c < '0' || c > '9')
			return false;
		const uint64_t d = static_cast<uint64_t>(c - '0');
		if (v > (UINT64_MAX - d) / 10)
			return false;
		v = v * 10 + d;
	}
	out = v;
	return true;
}

bool IsUtf8(const std::vector<uint8_t> &b)
{
	return b.empty() || MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, reinterpret_cast<const char *>(b.data()),
						 static_cast<int>(b.size()), nullptr, 0) > 0;
}

bool Sha256(std::string_view a, std::string_view b, std::string_view c, uint8_t out[32])
{
	mglsc_sha256_ctx_t ctx;
	return mglsc_sha256_init(&ctx) == 0 &&
	       mglsc_sha256_update(&ctx, reinterpret_cast<const uint8_t *>(a.data()), a.size()) == 0 &&
	       mglsc_sha256_update(&ctx, reinterpret_cast<const uint8_t *>(b.data()), b.size()) == 0 &&
	       mglsc_sha256_update(&ctx, reinterpret_cast<const uint8_t *>(c.data()), c.size()) == 0 &&
	       mglsc_sha256_final(&ctx, out) == 0;
}

std::string_view View(const uint8_t *p, size_t n)
{
	return std::string_view(reinterpret_cast<const char *>(p), n);
}

} // namespace

std::string B64UrlEncode(const uint8_t *data, size_t size)
{
	std::string out;
	for (size_t i = 0; i < size; i += 3) {
		const uint32_t n = (uint32_t{data[i]} << 16) | (i + 1 < size ? uint32_t{data[i + 1]} << 8 : 0) |
				   (i + 2 < size ? uint32_t{data[i + 2]} : 0);
		out.push_back(kB64[(n >> 18) & 63]);
		out.push_back(kB64[(n >> 12) & 63]);
		if (i + 1 < size)
			out.push_back(kB64[(n >> 6) & 63]);
		if (i + 2 < size)
			out.push_back(kB64[n & 63]);
	}
	return out;
}

bool B64UrlDecode(std::string_view text, std::vector<uint8_t> &out, size_t max_chars)
{
	if (text.empty() || text.size() > max_chars || text.size() % 4 == 1)
		return false;
	out.clear();
	uint32_t acc = 0;
	int bits = 0;
	for (const char c : text) {
		const char *p = std::strchr(kB64, c);
		if (c == '\0' || !p)
			return false;
		acc = (acc << 6) | static_cast<uint32_t>(p - kB64);
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out.push_back(static_cast<uint8_t>(acc >> bits));
		}
	}
	return true;
}

PairingSession::PairingSession(PairingIdentity identity, Clock clock) : id_(std::move(identity)), clock_(std::move(clock))
{
	if (id_.firmware_version.empty())
		id_.firmware_version = "unknown";
	mglsc_init(muse_win32_random, nullptr);
	ResetLocked();
}

PairingSession::~PairingSession()
{
	ClearLocked();
}

double PairingSession::Now() const
{
	if (clock_)
		return clock_();
	return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

std::string PairingSession::DeviceInfoMembers() const
{
	return "\"device_id\":" + json::Quote(id_.device_id) + ",\"mac\":" + json::Quote(id_.mac) + ",\"model\":\"" +
	       kPairingModel + "\",\"pairing_protocol\":" + std::to_string(kPairingVersion) + ",\"pairing_auth\":\"" +
	       kPairingAuth + "\",\"pairing_auth_epoch\":0,\"pairing_policy\":\"" + kPairingPolicy + "\"";
}

bool PairingSession::Confirmed()
{
	std::lock_guard<std::mutex> lock(mu_);
	ExpireLocked();
	return state_ == State::Ready || state_ == State::Provisioning;
}

bool PairingSession::IsCurrent(uint64_t generation)
{
	std::lock_guard<std::mutex> lock(mu_);
	return generation != 0 && generation == generation_;
}

void PairingSession::Reset()
{
	std::lock_guard<std::mutex> lock(mu_);
	ResetLocked();
}

std::optional<std::string> PairingSession::HandleHello(const std::vector<json::Member> &hello, std::string *error)
{
	*error = kErrorInvalidHello;
	const json::Member *version = json::Find(hello, "version");
	const bool number = version && !version->raw.empty() && (version->raw[0] == '-' || (version->raw[0] >= '0' && version->raw[0] <= '9'));
	if (!number || std::strtod(std::string(version->raw).c_str(), nullptr) != kPairingVersion ||
	    Str(hello, "pairing_auth") != std::optional<std::string>(kPairingAuth) ||
	    Str(hello, "pairing_policy") != std::optional<std::string>(kPairingPolicy))
		return std::nullopt;

	std::lock_guard<std::mutex> lock(mu_);
	ResetLocked();
	std::vector<uint8_t> mobile_pub, mobile_nonce;
	const auto pub_text = Str(hello, "mobile_pub"), nonce_text = Str(hello, "mobile_nonce");
	if (!pub_text || !nonce_text || !B64UrlDecode(*pub_text, mobile_pub) || !B64UrlDecode(*nonce_text, mobile_nonce) ||
	    mobile_pub.size() != kPointBytes || mobile_pub[0] != 0x04 || mobile_nonce.size() != kNonceBytes)
		return std::nullopt;

	mglsc_p256_t key;
	uint8_t device_pub[kPointBytes], ss[32], device_nonce[kNonceBytes];
	const bool ok = mglsc_p256_keygen(&key, device_pub) == 0;
	const bool shared = ok && mglsc_p256_ecdh(&key, mobile_pub.data(), ss) == 0;
	if (ok)
		mglsc_p256_free(&key);
	if (!shared || muse_win32_random(nullptr, device_nonce, sizeof device_nonce) != 0) {
		mglsc_wipe(ss, sizeof ss);
		return std::nullopt; /* not a point on P-256 (the only way it fails short of the RNG) */
	}

	/* As pairing.py, the transcript carries the decoded key and nonce encoded again. */
	const std::string mpub = B64UrlEncode(mobile_pub.data(), mobile_pub.size());
	const std::string mnonce = B64UrlEncode(mobile_nonce.data(), mobile_nonce.size());
	const std::string dpub = B64UrlEncode(device_pub, sizeof device_pub);
	const std::string dnonce = B64UrlEncode(device_nonce, sizeof device_nonce);
	const std::string transcript =
		"hatch-link-pairing-v" + std::to_string(kPairingVersion) + "\nversion=" + std::to_string(kPairingVersion) +
		"\ninitiator_role=mobile\nresponder_role=link\ndevice_id=" + id_.device_id + "\nnode_id=" + id_.node_id +
		"\nmac=" + id_.mac + "\nmodel=" + kPairingModel + "\nfirmware_version=" + id_.firmware_version +
		"\nselected_cipher_suite=" + kSuite + "\npairing_auth=" + kPairingAuth +
		"\npairing_auth_epoch=0\npairing_policy=" + kPairingPolicy + "\nconfirm_timeout_seconds=0\nmobile_pub=" +
		mpub + "\ndevice_pub=" + dpub + "\nmobile_nonce=" + mnonce + "\ndevice_nonce=" + dnonce;
	uint8_t th[32], salt[32], secret[32], sid[32];
	bool derived = mglsc_sha256(reinterpret_cast<const uint8_t *>(transcript.data()), transcript.size(), th) == 0 &&
		       Sha256(View(mobile_nonce.data(), mobile_nonce.size()), View(device_nonce, sizeof device_nonce),
			      View(th, sizeof th), salt);
	derived = derived &&
		  mglsc_hkdf32(salt, sizeof salt, ss, sizeof ss, reinterpret_cast<const uint8_t *>(kRecordLabel),
			       std::strlen(kRecordLabel), secret) == 0 &&
		  mglsc_hkdf_expand32(secret, reinterpret_cast<const uint8_t *>("mobile->device"), 14, rx_key_) == 0 &&
		  mglsc_hkdf_expand32(secret, reinterpret_cast<const uint8_t *>("device->mobile"), 14, tx_key_) == 0 &&
		  Sha256(kSessionIdLabel, View(th, sizeof th), View(ss, sizeof ss), sid);
	mglsc_wipe(ss, sizeof ss);
	mglsc_wipe(secret, sizeof secret);
	if (!derived) {
		ResetLocked();
		return std::nullopt;
	}
	session_id_b64_ = B64UrlEncode(sid, kSessionIdBytes);
	rx_counter_ = tx_counter_ = 0;
	state_ = State::WaitClientFinished;
	deadline_ = Now() + kClientFinishedTimeoutS;
	error->clear();
	return "{\"type\":\"pairing_ready\",\"version\":" + std::to_string(kPairingVersion) +
	       ",\"device_id\":" + json::Quote(id_.device_id) + ",\"node_id\":" + json::Quote(id_.node_id) +
	       ",\"mac\":" + json::Quote(id_.mac) + ",\"model\":\"" + kPairingModel +
	       "\",\"firmware_version\":" + json::Quote(id_.firmware_version) + ",\"pairing_auth\":\"" + kPairingAuth +
	       "\",\"pairing_auth_epoch\":0,\"pairing_policy\":\"" + kPairingPolicy + "\",\"device_pub\":\"" + dpub +
	       "\",\"device_nonce\":\"" + dnonce + "\",\"transcript_hash\":\"" + B64UrlEncode(th, sizeof th) +
	       "\",\"session_id\":\"" + session_id_b64_ + "\"}";
}

std::optional<std::string> PairingSession::Decrypt(const std::vector<json::Member> &envelope)
{
	std::lock_guard<std::mutex> lock(mu_);
	if (ExpireLocked() || state_ == State::Idle) {
		ResetLocked();
		return std::nullopt;
	}
	uint64_t counter = 0;
	std::vector<uint8_t> ct, tag;
	const auto sid = Str(envelope, "session_id"), ctr = Str(envelope, "counter");
	const auto ct_text = Str(envelope, "ciphertext"), tag_text = Str(envelope, "tag");
	bool ok = sid == session_id_b64_ && ctr && ParseCounter(*ctr, counter) && counter == rx_counter_ && ct_text &&
		  B64UrlDecode(*ct_text, ct, kMaxCiphertextB64) && tag_text && B64UrlDecode(*tag_text, tag) &&
		  tag.size() == kTagBytes;
	if (ok) {
		const size_t n = ct.size();
		ct.insert(ct.end(), tag.begin(), tag.end());
		uint8_t nonce[12];
		Nonce(kToDevice, counter, nonce);
		const std::string aad = Aad(session_id_b64_, kToDevice, counter);
		ok = mglsc_gcm_open(rx_key_, nonce, reinterpret_cast<const uint8_t *>(aad.data()), aad.size(), ct.data(), n) == 0;
		ct.resize(n);
		ok = ok && IsUtf8(ct);
	}
	if (!ok) {
		mglsc_wipe(ct.data(), ct.size());
		ResetLocked();
		return std::nullopt;
	}
	rx_counter_++;
	std::string plaintext(ct.begin(), ct.end());
	mglsc_wipe(ct.data(), ct.size());
	return plaintext;
}

uint64_t PairingSession::HandleClientFinished(const std::vector<json::Member> &command)
{
	bool exact = !command.empty() && Str(command, "action") == std::optional<std::string>("pairing_client_finished");
	for (const json::Member &m : command)
		exact = exact && m.key == "action"; /* a later duplicate wins, as in Python's dict */
	std::lock_guard<std::mutex> lock(mu_);
	if (!exact || ExpireLocked() || state_ != State::WaitClientFinished || rx_counter_ != 1) {
		ResetLocked();
		return 0;
	}
	generation_++;
	state_ = State::Ready;
	deadline_ = Now() + kConfirmedTimeoutS;
	return generation_;
}

uint64_t PairingSession::MarkProvisioning()
{
	std::lock_guard<std::mutex> lock(mu_);
	if (!ExpireLocked() && state_ == State::Ready) {
		generation_++;
		state_ = State::Provisioning;
		deadline_ = Now() + kProvisioningTimeoutS;
	}
	return state_ == State::Provisioning ? generation_ : 0;
}

bool PairingSession::ExtendProvisioning(uint64_t generation)
{
	std::lock_guard<std::mutex> lock(mu_);
	const bool valid = ProvisioningLocked(generation);
	if (valid)
		deadline_ = Now() + kProvisioningTimeoutS;
	return valid;
}

bool PairingSession::CommitProvisioning(uint64_t generation, const std::function<bool()> &commit)
{
	std::lock_guard<std::mutex> lock(mu_);
	return ProvisioningLocked(generation) && commit();
}

std::optional<std::string> PairingSession::EncryptJson(std::string_view plaintext, uint64_t generation,
							uint64_t *counter)
{
	std::lock_guard<std::mutex> lock(mu_);
	if ((generation && generation != generation_) || ExpireLocked() || state_ == State::Idle)
		return std::nullopt;
	const uint64_t c = tx_counter_;
	std::vector<uint8_t> buf(plaintext.begin(), plaintext.end());
	buf.resize(plaintext.size() + kTagBytes);
	uint8_t nonce[12];
	Nonce(kFromDevice, c, nonce);
	const std::string aad = Aad(session_id_b64_, kFromDevice, c);
	if (mglsc_gcm_seal(tx_key_, nonce, reinterpret_cast<const uint8_t *>(aad.data()), aad.size(), buf.data(),
			   plaintext.size()) != 0)
		return std::nullopt;
	tx_counter_++;
	if (counter)
		*counter = c;
	return "{\"type\":\"pairing_encrypted\",\"session_id\":\"" + session_id_b64_ + "\",\"counter\":\"" +
	       std::to_string(c) + "\",\"ciphertext\":\"" + B64UrlEncode(buf.data(), plaintext.size()) + "\",\"tag\":\"" +
	       B64UrlEncode(buf.data() + plaintext.size(), kTagBytes) + "\"}";
}

std::optional<std::string> PairingSession::EncryptStatus(std::string_view status, uint64_t generation, uint64_t *counter)
{
	std::string message = "{\"type\":\"status\",\"status\":" + json::Quote(status);
	/* Apps read only type and status, so older ones ignore the token. */
	if (!id_.sdk_token.empty() && status == "pairing_confirmed")
		message += ",\"sdk_token\":" + json::Quote(id_.sdk_token);
	message += "}";
	auto sealed = EncryptJson(message, generation, counter);
	SecureZeroMemory(message.data(), message.size());
	return sealed;
}

bool PairingSession::ProvisioningLocked(uint64_t generation)
{
	return generation != 0 && generation == generation_ && !ExpireLocked() && state_ == State::Provisioning;
}

void PairingSession::ResetLocked()
{
	generation_++;
	ClearLocked();
}

void PairingSession::ClearLocked()
{
	state_ = State::Idle;
	deadline_ = 0;
	mglsc_wipe(rx_key_, sizeof rx_key_);
	mglsc_wipe(tx_key_, sizeof tx_key_);
	session_id_b64_.clear();
	rx_counter_ = tx_counter_ = 0;
}

bool PairingSession::ExpireLocked()
{
	if (state_ == State::Idle || Now() <= deadline_)
		return false;
	/* Drop the keys but keep the generation, so the owner of the expired session can still recognise it. */
	ClearLocked();
	return true;
}

} // namespace muse::gadget::setup

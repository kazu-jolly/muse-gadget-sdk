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

#include "noise/BcryptCryptoBackend.h"

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstring>
#include <vector>

namespace muse::gadget::noise {
namespace {

using core::ByteSpan;
using core::ConstByteSpan;
using core::Status;

constexpr size_t kKey = core::CryptoBackend::kX25519KeySize;
constexpr size_t kDigest = core::CryptoBackend::kSha256DigestSize;
constexpr size_t kTag = core::CryptoBackend::kAes256GcmTagSize;

constexpr NTSTATUS kAuthTagMismatch = static_cast<NTSTATUS>(0xC000A002); /* STATUS_AUTH_TAG_MISMATCH */

bool ok(NTSTATUS s) noexcept
{
	return s >= 0;
}

bool is_zero(const uint8_t *p, size_t n) noexcept
{
	uint8_t acc = 0;
	for (size_t i = 0; i < n; i++)
		acc |= p[i];
	return acc == 0;
}

/* A CNG key handle that is destroyed with the scope. */
struct Key {
	BCRYPT_KEY_HANDLE h = nullptr;
	Key() = default;
	Key(const Key &) = delete;
	Key &operator=(const Key &) = delete;
	~Key()
	{
		if (h)
			BCryptDestroyKey(h);
	}
};

/* A byte buffer that is wiped when it goes out of scope. */
template <size_t N> struct Wiped {
	std::array<uint8_t, N> b{};
	~Wiped() { SecureZeroMemory(b.data(), b.size()); }
};

/* X25519 keys go in as BCRYPT_ECCKEY_BLOB: header, X, Y (unused for Curve25519, zero), then d for a private key. */
Status import_x25519(BCRYPT_ALG_HANDLE alg, bool is_private, const uint8_t *k32, Key &out) noexcept
{
	std::array<uint8_t, sizeof(BCRYPT_ECCKEY_BLOB) + 3 * kKey> blob{};
	auto *hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB *>(blob.data());
	hdr->dwMagic = is_private ? BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC : BCRYPT_ECDH_PUBLIC_GENERIC_MAGIC;
	hdr->cbKey = kKey;
	uint8_t *body = blob.data() + sizeof(*hdr);
	size_t len = sizeof(*hdr) + 2 * kKey;
	if (is_private) {
		/* The public part is left zero; X25519 clamps the scalar, and CNG derives what it needs from d. */
		std::memcpy(body + 2 * kKey, k32, kKey);
		body[2 * kKey] &= 248;
		body[2 * kKey + 31] &= 127;
		body[2 * kKey + 31] |= 64;
		len += kKey;
	} else {
		std::memcpy(body, k32, kKey);
	}
	NTSTATUS s = BCryptImportKeyPair(alg, nullptr, is_private ? BCRYPT_ECCPRIVATE_BLOB : BCRYPT_ECCPUBLIC_BLOB,
					 &out.h, blob.data(), static_cast<ULONG>(len), 0);
	SecureZeroMemory(blob.data(), blob.size());
	return ok(s) ? core::OkStatus() : Status::InvalidArgument();
}

} // namespace

BcryptCryptoBackend::BcryptCryptoBackend() noexcept
{
	BCRYPT_ALG_HANDLE sha = nullptr, hmac = nullptr, aes = nullptr, ecdh = nullptr;
	bool good = ok(BCryptOpenAlgorithmProvider(&sha, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) &&
		    ok(BCryptOpenAlgorithmProvider(&hmac, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG)) &&
		    ok(BCryptOpenAlgorithmProvider(&aes, BCRYPT_AES_ALGORITHM, nullptr, 0)) &&
		    ok(BCryptOpenAlgorithmProvider(&ecdh, BCRYPT_ECDH_ALGORITHM, nullptr, 0));
	if (good) {
		good = ok(BCryptSetProperty(aes, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(const_cast<wchar_t *>(BCRYPT_CHAIN_MODE_GCM)),
					    sizeof(BCRYPT_CHAIN_MODE_GCM), 0)) &&
		       ok(BCryptSetProperty(ecdh, BCRYPT_ECC_CURVE_NAME,
					    reinterpret_cast<PUCHAR>(const_cast<wchar_t *>(BCRYPT_ECC_CURVE_25519)),
					    sizeof(BCRYPT_ECC_CURVE_25519), 0));
	}
	sha_ = sha;
	hmac_ = hmac;
	aes_ = aes;
	ecdh_ = ecdh;
	ready_ = good;
}

BcryptCryptoBackend::~BcryptCryptoBackend() noexcept
{
	for (void *h : {sha_, hmac_, aes_, ecdh_})
		if (h)
			BCryptCloseAlgorithmProvider(h, 0);
}

Status BcryptCryptoBackend::Random(ByteSpan out) noexcept
{
	if (out.empty())
		return core::OkStatus();
	if (!out.data() || out.size() > 0xFFFFFFFFu)
		return Status::InvalidArgument();
	return ok(BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(out.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG))
		       ? core::OkStatus()
		       : Status::Unavailable();
}

Status BcryptCryptoBackend::X25519GenerateKeypair(ByteSpan privateKey32, ByteSpan publicKey32) noexcept
{
	if (privateKey32.size() != kKey || publicKey32.size() != kKey)
		return Status::InvalidArgument();
	Status s = Random(privateKey32);
	return s.ok() ? X25519PublicFromPrivate(ConstByteSpan(privateKey32), publicKey32) : s;
}

/* The public key is X25519(d, 9), the base point. */
Status BcryptCryptoBackend::X25519PublicFromPrivate(ConstByteSpan privateKey32, ByteSpan publicKey32) noexcept
{
	std::array<uint8_t, kKey> base{};
	base[0] = 9;
	return X25519Dh(privateKey32, ConstByteSpan(base), publicKey32);
}

Status BcryptCryptoBackend::X25519Dh(ConstByteSpan privateKey32, ConstByteSpan peerPublic32,
				     ByteSpan sharedSecret32) noexcept
{
	if (privateKey32.size() != kKey || peerPublic32.size() != kKey || sharedSecret32.size() != kKey ||
	    !privateKey32.data() || !peerPublic32.data() || !sharedSecret32.data())
		return Status::InvalidArgument();
	if (!ready_)
		return Status::Unavailable();

	Key priv, pub;
	Status s = import_x25519(ecdh_, true, privateKey32.data(), priv);
	if (s.ok())
		s = import_x25519(ecdh_, false, peerPublic32.data(), pub);
	if (!s.ok())
		return s;

	BCRYPT_SECRET_HANDLE secret = nullptr;
	if (!ok(BCryptSecretAgreement(priv.h, pub.h, &secret, 0)))
		return Status::InvalidArgument();
	Wiped<kKey> shared;
	ULONG n = 0;
	bool good = ok(BCryptDeriveKey(secret, BCRYPT_KDF_RAW_SECRET, nullptr, shared.b.data(), kKey, &n, 0)) && n == kKey;
	BCryptDestroySecret(secret);
	if (!good)
		return Status::Internal();
	/* BCRYPT_KDF_RAW_SECRET is little-endian; X25519 output is too, and CNG returns it reversed. */
	for (size_t i = 0; i < kKey / 2; i++)
		std::swap(shared.b[i], shared.b[kKey - 1 - i]);
	/* A low-order peer point gives all zeros; Noise treats that as a failed handshake. */
	if (is_zero(shared.b.data(), kKey))
		return Status::InvalidArgument();
	std::memcpy(sharedSecret32.data(), shared.b.data(), kKey);
	return core::OkStatus();
}

Status BcryptCryptoBackend::Sha256(ConstByteSpan data, ByteSpan digest32) noexcept
{
	return Sha256Concat(data, ConstByteSpan(), digest32);
}

Status BcryptCryptoBackend::Sha256Concat(ConstByteSpan prefix, ConstByteSpan suffix, ByteSpan digest32) noexcept
{
	if (digest32.size() != kDigest || !digest32.data())
		return Status::InvalidArgument();
	if (!ready_)
		return Status::Unavailable();
	BCRYPT_HASH_HANDLE h = nullptr;
	if (!ok(BCryptCreateHash(sha_, &h, nullptr, 0, nullptr, 0, 0)))
		return Status::Internal();
	bool good = true;
	for (ConstByteSpan part : {prefix, suffix})
		if (!part.empty())
			good = good && ok(BCryptHashData(h, const_cast<PUCHAR>(part.data()), static_cast<ULONG>(part.size()), 0));
	good = good && ok(BCryptFinishHash(h, digest32.data(), kDigest, 0));
	BCryptDestroyHash(h);
	return good ? core::OkStatus() : Status::Internal();
}

Status BcryptCryptoBackend::HmacSha256(ConstByteSpan key, core::Span<const ConstByteSpan> inputs,
				       ByteSpan digest32) noexcept
{
	if (digest32.size() != kDigest || !digest32.data() || (!key.data() && !key.empty()))
		return Status::InvalidArgument();
	if (!ready_)
		return Status::Unavailable();
	BCRYPT_HASH_HANDLE h = nullptr;
	static const uint8_t no_key = 0;
	if (!ok(BCryptCreateHash(hmac_, &h, nullptr, 0, const_cast<PUCHAR>(key.empty() ? &no_key : key.data()),
				 static_cast<ULONG>(key.size()), 0)))
		return Status::Internal();
	bool good = true;
	for (size_t i = 0; i < inputs.size(); i++)
		if (!inputs[i].empty())
			good = good && ok(BCryptHashData(h, const_cast<PUCHAR>(inputs[i].data()),
							 static_cast<ULONG>(inputs[i].size()), 0));
	good = good && ok(BCryptFinishHash(h, digest32.data(), kDigest, 0));
	BCryptDestroyHash(h);
	return good ? core::OkStatus() : Status::Internal();
}

/* RFC 5869 with the Noise limits: up to three 32-byte outputs, an empty salt meaning 32 zero bytes. */
Status BcryptCryptoBackend::HkdfSha256(ConstByteSpan salt, ConstByteSpan ikm, ConstByteSpan info,
				       core::Span<ByteSpan> outputs) noexcept
{
	if (outputs.empty() || outputs.size() > kMaxHkdfSha256Outputs)
		return Status::InvalidArgument();
	for (size_t i = 0; i < outputs.size(); i++)
		if (outputs[i].size() != kDigest || !outputs[i].data())
			return Status::InvalidArgument();

	Wiped<kDigest> zero_salt;
	Wiped<kDigest> prk;
	const std::array<ConstByteSpan, 1> extract = {{ikm}};
	Status s = HmacSha256(salt.empty() ? ConstByteSpan(zero_salt.b) : salt,
			      core::Span<const ConstByteSpan>(extract), ByteSpan(prk.b));
	Wiped<kDigest * kMaxHkdfSha256Outputs> okm;
	for (size_t i = 0; s.ok() && i < outputs.size(); i++) {
		const uint8_t counter = static_cast<uint8_t>(i + 1);
		const ConstByteSpan prev = i ? ConstByteSpan(okm.b.data() + (i - 1) * kDigest, kDigest) : ConstByteSpan();
		const std::array<ConstByteSpan, 3> expand = {{prev, info, ConstByteSpan(&counter, 1)}};
		s = HmacSha256(ConstByteSpan(prk.b), core::Span<const ConstByteSpan>(expand),
			       ByteSpan(okm.b.data() + i * kDigest, kDigest));
	}
	if (!s.ok())
		return s;
	for (size_t i = 0; i < outputs.size(); i++)
		std::memcpy(outputs[i].data(), okm.b.data() + i * kDigest, kDigest);
	return core::OkStatus();
}

namespace {

/*
 * One GCM call. `in` and `out` are copied through vectors because the core may hand overlapping buffers, and a failed
 * Open must not leave unauthenticated plaintext in the caller's buffer. Both byte counts exclude the tag.
 */
Status gcm(BCRYPT_ALG_HANDLE alg, bool seal, ConstByteSpan key32, ConstByteSpan nonce12, ConstByteSpan aad,
	   const uint8_t *in, size_t len, uint8_t *tag, uint8_t *out) noexcept
{
	Key key;
	if (!ok(BCryptGenerateSymmetricKey(alg, &key.h, nullptr, 0, const_cast<PUCHAR>(key32.data()),
					   static_cast<ULONG>(key32.size()), 0)))
		return Status::Internal();
	BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
	BCRYPT_INIT_AUTH_MODE_INFO(info);
	info.pbNonce = const_cast<PUCHAR>(nonce12.data());
	info.cbNonce = static_cast<ULONG>(nonce12.size());
	info.pbAuthData = aad.empty() ? nullptr : const_cast<PUCHAR>(aad.data());
	info.cbAuthData = static_cast<ULONG>(aad.size());
	info.pbTag = tag;
	info.cbTag = kTag;
	ULONG done = 0;
	/* CNG wants non-null buffers even for zero bytes. */
	uint8_t dummy = 0;
	PUCHAR pin = len ? const_cast<PUCHAR>(in) : &dummy;
	PUCHAR pout = len ? out : &dummy;
	NTSTATUS s = seal ? BCryptEncrypt(key.h, pin, static_cast<ULONG>(len), &info, nullptr, 0, pout,
					  static_cast<ULONG>(len), &done, 0)
			  : BCryptDecrypt(key.h, pin, static_cast<ULONG>(len), &info, nullptr, 0, pout,
					  static_cast<ULONG>(len), &done, 0);
	if (s == kAuthTagMismatch)
		return Status::Unauthenticated();
	return ok(s) && done == len ? core::OkStatus() : Status::Internal();
}

/* Plaintext copies on the heap are wiped before they are freed. */
void wipe(std::vector<uint8_t> &v) noexcept
{
	if (!v.empty())
		SecureZeroMemory(v.data(), v.size());
}

Status check_aes(ConstByteSpan key32, ConstByteSpan nonce12, ConstByteSpan aad) noexcept
{
	const auto bad = [](ConstByteSpan s) { return !s.data() && !s.empty(); };
	if (key32.size() != core::CryptoBackend::kAes256GcmKeySize || !key32.data() ||
	    nonce12.size() != core::CryptoBackend::kAes256GcmNonceSize || !nonce12.data() || bad(aad))
		return Status::InvalidArgument();
	return core::OkStatus();
}

} // namespace

Status BcryptCryptoBackend::Aes256GcmSeal(ConstByteSpan key32, ConstByteSpan nonce12, ConstByteSpan aad,
					  ConstByteSpan plaintext, ByteSpan ciphertextAndTagOut) noexcept
{
	Status s = check_aes(key32, nonce12, aad);
	if (!s.ok())
		return s;
	if ((!plaintext.data() && !plaintext.empty()) || ciphertextAndTagOut.size() != plaintext.size() + kTag ||
	    !ciphertextAndTagOut.data())
		return Status::InvalidArgument();
	if (!ready_)
		return Status::Unavailable();
	try {
		std::vector<uint8_t> in(plaintext.data(), plaintext.data() + plaintext.size());
		std::vector<uint8_t> out(plaintext.size() + kTag);
		s = gcm(aes_, true, key32, nonce12, aad, in.data(), in.size(), out.data() + in.size(), out.data());
		if (s.ok())
			std::memcpy(ciphertextAndTagOut.data(), out.data(), out.size());
		wipe(in);
		return s;
	} catch (...) {
		return Status::ResourceExhausted();
	}
}

Status BcryptCryptoBackend::Aes256GcmOpen(ConstByteSpan key32, ConstByteSpan nonce12, ConstByteSpan aad,
					  ConstByteSpan ciphertextAndTag, ByteSpan plaintextOut) noexcept
{
	Status s = check_aes(key32, nonce12, aad);
	if (!s.ok())
		return s;
	if (ciphertextAndTag.size() < kTag || !ciphertextAndTag.data() ||
	    plaintextOut.size() != ciphertextAndTag.size() - kTag || (!plaintextOut.data() && !plaintextOut.empty()))
		return Status::InvalidArgument();
	if (!ready_)
		return Status::Unavailable();
	const size_t len = plaintextOut.size();
	try {
		std::vector<uint8_t> in(ciphertextAndTag.data(), ciphertextAndTag.data() + ciphertextAndTag.size());
		std::vector<uint8_t> out(len);
		s = gcm(aes_, false, key32, nonce12, aad, in.data(), len, in.data() + len, out.data());
		if (s.ok() && len)
			std::memcpy(plaintextOut.data(), out.data(), len);
		wipe(out);
		return s;
	} catch (...) {
		return Status::ResourceExhausted();
	}
}

} // namespace muse::gadget::noise

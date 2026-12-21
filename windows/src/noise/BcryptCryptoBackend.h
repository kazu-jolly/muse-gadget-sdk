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

/* CryptoBackend for esp32/components/noise_core on Windows CNG (BCrypt). Internal to the library. */
#pragma once

#include <xplat/noise/core/CryptoBackend.h>

namespace muse::gadget::noise {

namespace core = musegadgets::noise::core;

class BcryptCryptoBackend final : public core::CryptoBackend {
public:
	BcryptCryptoBackend() noexcept;
	~BcryptCryptoBackend() noexcept override;
	BcryptCryptoBackend(const BcryptCryptoBackend &) = delete;
	BcryptCryptoBackend &operator=(const BcryptCryptoBackend &) = delete;

	core::Status Random(core::ByteSpan out) noexcept override;
	core::Status X25519GenerateKeypair(core::ByteSpan privateKey32, core::ByteSpan publicKey32) noexcept override;
	core::Status X25519PublicFromPrivate(core::ConstByteSpan privateKey32, core::ByteSpan publicKey32) noexcept override;
	core::Status X25519Dh(core::ConstByteSpan privateKey32, core::ConstByteSpan peerPublic32,
			      core::ByteSpan sharedSecret32) noexcept override;
	core::Status Sha256(core::ConstByteSpan data, core::ByteSpan digest32) noexcept override;
	core::Status Sha256Concat(core::ConstByteSpan prefix, core::ConstByteSpan suffix,
				  core::ByteSpan digest32) noexcept override;
	core::Status HmacSha256(core::ConstByteSpan key, core::Span<const core::ConstByteSpan> inputs,
				core::ByteSpan digest32) noexcept override;
	core::Status HkdfSha256(core::ConstByteSpan salt, core::ConstByteSpan ikm, core::ConstByteSpan info,
				core::Span<core::ByteSpan> outputs) noexcept override;
	core::Status Aes256GcmSeal(core::ConstByteSpan key32, core::ConstByteSpan nonce12, core::ConstByteSpan aad,
				   core::ConstByteSpan plaintext, core::ByteSpan ciphertextAndTagOut) noexcept override;
	core::Status Aes256GcmOpen(core::ConstByteSpan key32, core::ConstByteSpan nonce12, core::ConstByteSpan aad,
				   core::ConstByteSpan ciphertextAndTag, core::ByteSpan plaintextOut) noexcept override;

private:
	/* BCRYPT_ALG_HANDLE is a void *; kept out of this header so it needs no <windows.h>. */
	void *sha_ = nullptr;
	void *hmac_ = nullptr;
	void *aes_ = nullptr;
	void *ecdh_ = nullptr;
	bool ready_ = false;
};

} // namespace muse::gadget::noise

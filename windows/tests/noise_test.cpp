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

/*
 * The CNG crypto backend against published vectors (RFC 7748, RFC 4231, RFC 5869, NIST GCM), then the Noise core
 * on top of it: tampering, nonce reuse and exhaustion, low-order X25519 points and handshake calls out of order.
 */

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <xplat/noise/core/ClientSession.h>
#include <xplat/noise/core/InitiatorHandshake.h>
#include <xplat/noise/core/Transport.h>

#include "noise/BcryptCryptoBackend.h"

namespace core = musegadgets::noise::core;
using Bytes = std::vector<uint8_t>;

static int failures;

#define CHECK(c) \
	do { \
		if (!(c)) { \
			std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
			failures++; \
		} \
	} while (0)

static Bytes hex(const char *s)
{
	Bytes out;
	auto nib = [](char c) { return static_cast<uint8_t>(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10); };
	for (size_t i = 0; s[i] && s[i + 1]; i += 2)
		out.push_back(static_cast<uint8_t>(nib(s[i]) << 4 | nib(s[i + 1])));
	return out;
}

static core::ConstByteSpan cs(const Bytes &b)
{
	return core::ConstByteSpan(b.data(), b.size());
}

static core::ByteSpan bs(Bytes &b)
{
	return core::ByteSpan(b.data(), b.size());
}

static Bytes dh(core::CryptoBackend &be, const char *priv, const char *pub, bool *ok = nullptr)
{
	Bytes out(32), p = hex(priv), u = hex(pub);
	bool good = be.X25519Dh(cs(p), cs(u), bs(out)).ok();
	if (ok)
		*ok = good;
	return out;
}

static void test_x25519(core::CryptoBackend &be)
{
	// RFC 7748 5.2: one iteration from k = u = 9, whose scalar is unclamped. (The section's two single vectors use
	// u coordinates off the curve, which CNG refuses to import; a peer's real key is always on it.)
	CHECK(dh(be, "0900000000000000000000000000000000000000000000000000000000000000",
		 "0900000000000000000000000000000000000000000000000000000000000000") ==
	      hex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"));

	// RFC 7748 6.1: both public keys from the private ones, and the shared secret both ways.
	const char *a = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
	const char *b = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
	Bytes ap(32), bp(32), ak = hex(a), bk = hex(b);
	CHECK(be.X25519PublicFromPrivate(cs(ak), bs(ap)).ok());
	CHECK(be.X25519PublicFromPrivate(cs(bk), bs(bp)).ok());
	CHECK(ap == hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
	CHECK(bp == hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
	const Bytes shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
	Bytes s1(32), s2(32);
	CHECK(be.X25519Dh(cs(ak), cs(bp), bs(s1)).ok() && s1 == shared);
	CHECK(be.X25519Dh(cs(bk), cs(ap), bs(s2)).ok() && s2 == shared);

	// A generated pair is a valid pair.
	Bytes gp(32), gq(32), chk(32);
	CHECK(be.X25519GenerateKeypair(bs(gp), bs(gq)).ok());
	CHECK(be.X25519PublicFromPrivate(cs(gp), bs(chk)).ok() && chk == gq);
}

static void test_low_order_points(core::CryptoBackend &be)
{
	const char *priv = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
	// The small-order points of Curve25519 and their non-canonical encodings (the list noise_xx.py rejects).
	const char *points[] = {
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	};
	for (const char *p : points) {
		bool ok = true;
		dh(be, priv, p, &ok);
		if (ok)
			std::printf("low-order point accepted: %s\n", p);
		CHECK(!ok);
	}
}

static void test_hash_and_aead(core::CryptoBackend &be)
{
	Bytes d(32), abc = {'a', 'b', 'c'};
	CHECK(be.Sha256(cs(abc), bs(d)).ok());
	CHECK(d == hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
	Bytes a = {'a'}, bc = {'b', 'c'};
	CHECK(be.Sha256Concat(cs(a), cs(bc), bs(d)).ok());
	CHECK(d == hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

	// RFC 4231 test case 1.
	Bytes key(20, 0x0b), msg = {'H', 'i', ' ', 'T', 'h', 'e', 'r', 'e'};
	core::ConstByteSpan parts[1] = {cs(msg)};
	CHECK(be.HmacSha256(cs(key), core::Span<const core::ConstByteSpan>(parts, 1), bs(d)).ok());
	CHECK(d == hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));

	// RFC 5869 test case 1: the first output block is T(1), the second T(2).
	Bytes ikm(22, 0x0b), salt = hex("000102030405060708090a0b0c"), info = hex("f0f1f2f3f4f5f6f7f8f9");
	Bytes o1(32), o2(32);
	core::ByteSpan outs[2] = {bs(o1), bs(o2)};
	CHECK(be.HkdfSha256(cs(salt), cs(ikm), cs(info), core::Span<core::ByteSpan>(outs, 2)).ok());
	CHECK(o1 == hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"));
	CHECK(o2[0] == 0x34 && o2[1] == 0x00 && o2[2] == 0x72 && o2[3] == 0x08 && o2[4] == 0xd5);

	// NIST GCM test cases 13 and 14: AES-256, zero key and nonce.
	Bytes k(32, 0), n(12, 0), zero16(16, 0), ct(32), pt(16);
	CHECK(be.Aes256GcmSeal(cs(k), cs(n), core::ConstByteSpan(), cs(zero16), bs(ct)).ok());
	CHECK(ct == hex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"));
	CHECK(be.Aes256GcmOpen(cs(k), cs(n), core::ConstByteSpan(), cs(ct), bs(pt)).ok() && pt == zero16);
	Bytes empty_ct(16);
	CHECK(be.Aes256GcmSeal(cs(k), cs(n), core::ConstByteSpan(), core::ConstByteSpan(), bs(empty_ct)).ok());
	CHECK(empty_ct == hex("530f8afbc74536b9a963b4f1c4cb738b"));

	// Associated data is bound, a flipped tag byte fails, and a failed open writes no plaintext.
	Bytes ad = {1, 2, 3}, ct2(32), out(16, 0xEE);
	CHECK(be.Aes256GcmSeal(cs(k), cs(n), cs(ad), cs(zero16), bs(ct2)).ok());
	CHECK(be.Aes256GcmOpen(cs(k), cs(n), cs(ad), cs(ct2), bs(out)).ok());
	Bytes other = {1, 2, 4};
	out.assign(16, 0xEE);
	CHECK(be.Aes256GcmOpen(cs(k), cs(n), cs(other), cs(ct2), bs(out)).IsUnauthenticated());
	CHECK(out == Bytes(16, 0xEE));
	ct2[31] ^= 1;
	CHECK(be.Aes256GcmOpen(cs(k), cs(n), cs(ad), cs(ct2), bs(out)).IsUnauthenticated());
}

static void test_transport(core::CryptoBackend &be)
{
	const Bytes k1(32, 0x11), k2(32, 0x22);
	core::Transport a(be, cs(k1), cs(k2)), b(be, cs(k2), cs(k1));
	const Bytes msg = {'m', 'u', 's', 'e'};
	Bytes ct(msg.size() + 16), pt(msg.size());

	CHECK(a.Seal(cs(msg), bs(ct)).ok());
	Bytes first = ct;
	CHECK(b.Open(cs(ct), bs(pt)).ok() && pt == msg);
	// The same ciphertext again is a replay: the receiver's nonce moved on, so it fails and the direction is dead.
	CHECK(!b.Open(cs(first), bs(pt)).ok());
	CHECK(b.isReceivePoisoned());
	CHECK(!b.Open(cs(first), bs(pt)).ok());

	// Two seals never repeat a ciphertext (the nonce counts up).
	core::Transport c(be, cs(k1), cs(k2));
	Bytes ct_a(ct.size()), ct_b(ct.size());
	CHECK(c.Seal(cs(msg), bs(ct_a)).ok() && c.Seal(cs(msg), bs(ct_b)).ok());
	CHECK(ct_a != ct_b && c.sendNonce() == 2);

	// A flipped bit anywhere, or a truncated frame, is rejected.
	core::Transport d(be, cs(k1), cs(k2)), e(be, cs(k2), cs(k1));
	CHECK(d.Seal(cs(msg), bs(ct)).ok());
	ct[0] ^= 0x80;
	CHECK(!e.Open(cs(ct), bs(pt)).ok());
	core::Transport f(be, cs(k1), cs(k2)), g(be, cs(k2), cs(k1));
	CHECK(f.Seal(cs(msg), bs(ct)).ok());
	CHECK(!g.Open(core::ConstByteSpan(ct.data(), 15), bs(pt)).ok());

	// The send counter stops at 2^64-1: the last nonce is never used, and sealing then fails for good.
	core::Transport h(be, cs(k1), cs(k2));
	h.setSendNonceForTesting(UINT64_MAX - 1);
	CHECK(h.Seal(cs(msg), bs(ct)).ok());
	CHECK(h.Seal(cs(msg), bs(ct)).status().IsOutOfRange());
	CHECK(!h.Seal(cs(msg), bs(ct)).ok());
	core::Transport i(be, cs(k2), cs(k1));
	i.setRecvNonceForTesting(UINT64_MAX);
	CHECK(!i.Open(cs(ct), bs(pt)).ok() && i.isReceivePoisoned());
}

static void test_handshake_misuse(core::CryptoBackend &be)
{
	Bytes buf(512);
	Bytes none;

	// Calls out of order are refused, and a refused call does not move the handshake on.
	{
		core::InitiatorHandshake h(be);
		size_t extra = 0;
		Bytes msg2(core::InitiatorHandshake::kMinMessage2Size, 0x42);
		CHECK(!h.ReadMessage2(cs(msg2), bs(none), extra).ok());
	}
	{
		core::InitiatorHandshake h(be);
		CHECK(!h.WriteMessage3(core::ConstByteSpan(), bs(buf)).ok());
	}
	{
		core::InitiatorHandshake h(be);
		CHECK(h.WriteMessage1(bs(buf)).ok());
		CHECK(!h.WriteMessage1(bs(buf)).ok());
	}
	{
		core::InitiatorHandshake h(be);
		Bytes k1(32), k2(32);
		CHECK(!h.Finalize(bs(k1), bs(k2)).ok());
	}

	// A responder ephemeral key of low order (here all zeros) fails message 2.
	{
		core::InitiatorHandshake h(be);
		CHECK(h.WriteMessage1(bs(buf)).ok());
		size_t extra = 0;
		Bytes msg2(core::InitiatorHandshake::kMinMessage2Size, 0);
		CHECK(!h.ReadMessage2(cs(msg2), bs(none), extra).ok());
		// ...and the handshake is dead afterwards.
		CHECK(!h.WriteMessage3(core::ConstByteSpan(), bs(buf)).ok());
	}

	// A message 2 with a valid key but garbage ciphertext fails authentication.
	{
		core::InitiatorHandshake h(be);
		CHECK(h.WriteMessage1(bs(buf)).ok());
		size_t extra = 0;
		Bytes msg2(core::InitiatorHandshake::kMinMessage2Size, 0x5A);
		const Bytes ok_point = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
		std::memcpy(msg2.data(), ok_point.data(), 32);
		CHECK(!h.ReadMessage2(cs(msg2), bs(none), extra).ok());
	}

	// A session refuses data before it is established.
	{
		core::ClientSession s(be);
		Bytes frame(64), scratch(64);
		core::HeaderView headers[1];
		auto r = s.ProcessInboundWebSocketPayload(cs(frame), bs(scratch), bs(scratch),
							 core::Span<core::HeaderView>(headers, 1));
		CHECK(r.frame_status == core::InboundFrameStatus::Violation);
		CHECK(!s.isEstablished());
	}
}

int main()
{
	muse::gadget::noise::BcryptCryptoBackend be;
	test_x25519(be);
	test_low_order_points(be);
	test_hash_and_aead(be);
	test_transport(be);
	test_handshake_misuse(be);
	if (failures == 0)
		std::printf("noise_test: ok\n");
	return failures ? 1 : 0;
}

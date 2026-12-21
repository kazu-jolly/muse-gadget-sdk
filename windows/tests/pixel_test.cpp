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

// The pack renderer over a pack built in this file: golden hashes per state, determinism, transparency, rejection of
// bad packs. (The built-in character has its own test, builtin_pixel_test.cpp, only built when it is enabled.)

#include <cstdio>
#include <cstring>
#include <set>
#include <vector>

#include "pixel_test_util.h"

static int failures;

#define CHECK(c) \
	do { \
		if (!(c)) { \
			std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
			failures++; \
		} \
	} while (0)

using namespace pixel_test;

static std::uint32_t Crc32(const std::uint8_t* p, std::size_t n)
{
	std::uint32_t crc = ~0u;
	while (n--) {
		crc ^= *p++;
		for (int i = 0; i < 8; ++i)
			crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
	}
	return ~crc;
}

static void Put(std::vector<std::uint8_t>& v, std::size_t at, std::uint32_t x, int bytes)
{
	for (int i = 0; i < bytes; ++i)
		v[at + i] = static_cast<std::uint8_t>(x >> (8 * i));
}

static void Append(std::vector<std::uint8_t>& v, std::uint32_t x, int bytes)
{
	v.resize(v.size() + bytes);
	Put(v, v.size() - bytes, x, bytes);
}

// One 32x32 frame: a disc (alpha 255, rim 128) in a palette colour, a transparent corner.
static std::vector<std::uint8_t> Frame565(std::uint16_t color, std::uint16_t eye)
{
	std::vector<std::uint8_t> f;
	Append(f, color, 2);
	Append(f, eye, 2);
	std::vector<std::uint8_t> alpha;
	for (int y = 0; y < 32; ++y) {
		for (int x = 0; x < 32; ++x) {
			const int d = (x - 16) * (x - 16) + (y - 17) * (y - 17);
			f.push_back(((x - 11) * (x - 11) + (y - 13) * (y - 13) < 5) ? 1 : 0);
			alpha.push_back(d < 12 * 12 ? 255 : d < 14 * 14 ? 128 : 0);
		}
	}
	f.insert(f.end(), alpha.begin(), alpha.end());
	return f;
}

// A v2 pack with all of the actions but tap/working: two frames each, a different colour per action.
static std::vector<std::uint8_t> BuildPack()
{
	static const int ids[] = {0, 1, 2, 4, 5, 7, 8, 9};
	std::vector<std::uint8_t> v(64, 0);
	std::memcpy(v.data(), "MSPIX02\0", 8);
	Put(v, 12, 32, 2);
	Put(v, 14, 32, 2);
	Put(v, 16, sizeof ids / sizeof ids[0], 2);
	Put(v, 20, 15, 4);
	for (int id : ids) {
		Append(v, id, 2);
		Append(v, id == 0 ? 1 : 0, 2); // idle loops
		Append(v, 2, 2);
		Append(v, 0, 2);
		for (int f = 0; f < 2; ++f) {
			const auto payload = Frame565(static_cast<std::uint16_t>(0x0841u * (id * 3 + 3) + 0x2000u),
						      f ? 0xffff : 0x0000);
			Append(v, 200, 2);
			Append(v, 2, 2);
			Append(v, static_cast<std::uint32_t>(payload.size()), 4);
			Append(v, Crc32(payload.data(), payload.size()), 4);
			v.insert(v.end(), payload.begin(), payload.end());
		}
	}
	Put(v, 8, static_cast<std::uint32_t>(v.size()), 4);
	Put(v, 56, Crc32(v.data() + 64, v.size() - 64), 4);
	Put(v, 60, Crc32(v.data(), 60), 4);
	return v;
}

// SHA-256 of the 64x64 premultiplied frame after 1 s at 30 fps, level 0.6 (Speaking and Listening only use it).
// To refresh after an intended change: run pixel_test, copy the "got" lines, and look at them with MUSE_PIXEL_DUMP_DIR.
static const char* const kGolden[] = {
	"boot", "83d54b5fadca08810cd2a175183fd4322d905c918c90534d7c990acf4387d533", "idle", "304497f7fc9aac8f1b842b1d7bcf98f9fe7db6cd9f39bcec0c2f727aa53f6612", "listening", "ad300f0fba32a8f5b349734db070ba64f71ac505eee068c05dc996ef4ec36fdb", "thinking", "ee953b377a6459a4137dd212884064335b9c1ac18a5aaed2364de74aecf3fd3f",
	"speaking", "ac0077222830276600a2a042dbdfc5068436af902221b9d8e0cd5178c55f4445", "happy", "f7591a11c49f8fb4ce2a41ad54fab9821454e58a5cda8f7bde69ee0d152462d7", "error", "7c22f0ada225061b02d496ad18b61aa1c5c86bbf83bee6b5a84ff5f85ec2bda9", "off", "38ec4647874ba70c7b965728d0fa079f3f8b8aaaa6d66c7aeb638cb2afcc30e9",
};

int main()
{
	const auto pack = BuildPack();
	CHECK(muse::gadget::CreatePackRenderer(pack.data(), pack.size()) != nullptr);

	// Bad input is refused: nothing, garbage, a flipped payload bit (CRC), a truncated pack.
	CHECK(muse::gadget::CreatePackRenderer(nullptr, 0) == nullptr);
	const std::uint8_t junk[80] = {1, 2, 3};
	CHECK(muse::gadget::CreatePackRenderer(junk, sizeof junk) == nullptr);
	auto bad = pack;
	bad[200] ^= 1;
	CHECK(muse::gadget::CreatePackRenderer(bad.data(), bad.size()) == nullptr);
	CHECK(muse::gadget::CreatePackRenderer(pack.data(), pack.size() - 1) == nullptr);

	std::set<std::string> seen;
	for (std::size_t i = 0; i < std::size(kStates); ++i) {
		const AvatarState s = kStates[i];
		auto a = muse::gadget::CreatePackRenderer(pack.data(), pack.size());
		auto b = muse::gadget::CreatePackRenderer(pack.data(), pack.size());
		CHECK(a && b);
		const Frame fa = RenderCase(*a, s, 5.0, 0.6f);
		const Frame fb = RenderCase(*b, s, 5.0, 0.6f);
		const std::string hash = Hash(fa);
		const std::string name = std::string(muse::gadget::to_string(s));
		Dump(("pack_" + name).c_str(), fa);

		CHECK(fa == fb);                          // deterministic
		CHECK(!Empty(fa));                        // something is drawn
		CHECK((fa[0] >> 24) == 0);                // the corner stays transparent
		for (std::uint32_t p : fa) {              // premultiplied: no channel above alpha
			const unsigned al = p >> 24;
			CHECK(((p >> 16) & 255) <= al && ((p >> 8) & 255) <= al && (p & 255) <= al);
		}
		CHECK(seen.insert(hash).second);          // each state looks different

		CHECK(name == kGolden[2 * i]);
		if (hash != kGolden[2 * i + 1]) {
			std::printf("FAIL golden %s: got \"%s\"\n", name.c_str(), hash.c_str());
			failures++;
		}
	}
	std::printf(failures ? "pixel_test FAILED\n" : "pixel_test ok\n");
	return failures ? 1 : 0;
}

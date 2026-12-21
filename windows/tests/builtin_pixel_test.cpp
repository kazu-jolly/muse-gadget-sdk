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

// The built-in character (Meta's, built in place from esp32/avatar/muse_pixel.c) through the SDK's renderer API. Only
// built when MUSE_GADGET_ENABLE_BUILTIN_PIXEL is ON. Its C code keeps global state, so each golden case runs in its
// own process: `builtin_pixel_test <state>` renders that state from a fresh start and checks the hash; with no
// argument it renders all eight in one process and checks they are non-empty and pairwise different.

#include <cstdio>
#include <cstring>
#include <set>

#include "muse_gadget/builtin_pixel.h"
#include "pixel_test_util.h"

using namespace pixel_test;

static const struct {
	const char* name;
	const char* hash;
} kGolden[] = {
	{"boot", "cdf21fe2fb973ebd870ff09e63ea40412acdf7919956121606e2794de084e156"},   {"idle", "be7ae8b878ae174fc47e575592e2ef0fee9c5330d88476e6597bb64707cb6a9f"},   {"listening", "1850106c31621b765e130d020f5a73af1dceb2355b3d691126f9c9bfae8ee339"}, {"thinking", "986c11012a394fcc5203d22946bef4a658c560aea0603494a565dfc288e8be95"},
	{"speaking", "19dfe34a638a85890e61aceb6ef9f2a65cead7007d5070f11e44816c54ffa20e"}, {"happy", "8c659892542c490508732a19572e0454716572cdb31f80fcf7cdd560079d71b0"}, {"error", "1b623d39f06a7e3ece42954b77715b11fc43d31c0e50b03c6ea11a1b8959c560"},     {"off", "736630aa78396753b276e521bb673d5bbfeb9bf7b6d29121ddc249661f7633f7"},
};

// SHA-256 of the frame after 1 s at 30 fps ending at t = 5 s, level 0.6.
static int Golden(const char* which)
{
	for (std::size_t i = 0; i < std::size(kStates); ++i) {
		if (std::strcmp(which, muse::gadget::to_string(kStates[i]).data()) != 0)
			continue;
		auto r = muse::gadget::CreateBuiltinRenderer();
		if (!r) {
			std::printf("FAIL: no renderer\n");
			return 1;
		}
		const Frame f = RenderCase(*r, kStates[i], 5.0, 0.6f);
		Dump((std::string("builtin_") + which).c_str(), f);
		const std::string hash = Hash(f);
		if (Empty(f) || hash != kGolden[i].hash) {
			std::printf("FAIL golden %s: empty=%d got \"%s\"\n", which, Empty(f), hash.c_str());
			return 1;
		}
		return 0;
	}
	std::printf("unknown state %s\n", which);
	return 1;
}

int main(int argc, char** argv)
{
	if (argc > 1)
		return Golden(argv[1]);

	int failures = 0;
	auto r = muse::gadget::CreateBuiltinRenderer();
	if (!r || muse::gadget::CreateBuiltinRenderer()) { // one instance at a time
		std::printf("FAIL: single-instance rule\n");
		return 1;
	}
	std::set<std::string> seen;
	for (AvatarState s : kStates) {
		const Frame f = RenderCase(*r, s, 5.0, 0.6f);
		Dump((std::string("builtin_all_") + std::string(muse::gadget::to_string(s))).c_str(), f);
		if (Empty(f) || !seen.insert(Hash(f)).second) {
			std::printf("FAIL: %s is empty or equals another state\n", muse::gadget::to_string(s).data());
			failures++;
		}
		for (std::uint32_t p : f) {
			const unsigned a = p >> 24;
			if (((p >> 16) & 255) > a || ((p >> 8) & 255) > a || (p & 255) > a) {
				std::printf("FAIL: %s not premultiplied\n", muse::gadget::to_string(s).data());
				failures++;
				break;
			}
		}
	}
	r.reset();
	if (!muse::gadget::CreateBuiltinRenderer()) { // released again
		std::printf("FAIL: not released\n");
		failures++;
	}
	std::printf(failures ? "builtin_pixel_test FAILED\n" : "builtin_pixel_test ok\n");
	return failures ? 1 : 0;
}

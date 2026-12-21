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

#include <cstdio>
#include <cstring>

#include "muse_gadget/gadget.h"
#include "platform.h"

static int failures;

#define CHECK(c) \
	do { \
		if (!(c)) { \
			std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
			failures++; \
		} \
	} while (0)

int main()
{
	using muse::gadget::AvatarState;

	CHECK(!muse::gadget::version().empty());
	CHECK(muse::gadget::to_string(AvatarState::Boot) == "boot");
	CHECK(muse::gadget::to_string(AvatarState::Off) == "off");
	CHECK(muse::gadget::to_string(static_cast<AvatarState>(99)) == "unknown");

	// The RNG fills a buffer longer than one call's cap, and two draws differ.
	static unsigned char a[0x10100], b[sizeof a];
	CHECK(muse_win32_random(nullptr, a, sizeof a) == 0);
	CHECK(muse_win32_random(nullptr, b, sizeof b) == 0);
	CHECK(std::memcmp(a, b, sizeof a) != 0);

	if (failures == 0)
		std::printf("gadget_test: ok\n");
	return failures ? 1 : 0;
}

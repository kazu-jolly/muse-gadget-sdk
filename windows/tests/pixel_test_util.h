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

// Shared by pixel_test and builtin_pixel_test: render a fixed case, hash it, optionally dump it for eyeballing.

#ifndef MUSE_GADGET_PIXEL_TEST_UTIL_H_
#define MUSE_GADGET_PIXEL_TEST_UTIL_H_

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>

#include "muse_gadget/pixel_renderer.h"

namespace pixel_test {

using muse::gadget::AvatarState;
using Frame = std::array<std::uint32_t, 64 * 64>;

inline const AvatarState kStates[] = {AvatarState::Boot,     AvatarState::Idle,  AvatarState::Listening,
				      AvatarState::Thinking, AvatarState::Speaking, AvatarState::Happy,
				      AvatarState::Error,    AvatarState::Off};

/// A frame as a viewer would play it: one second of 30 fps ending at `t_end`, so blinking and playback clocks are
/// in their usual state. The state is entered at the start of the second.
inline Frame RenderCase(muse::gadget::PixelRenderer& r, AvatarState state, double t_end, float level)
{
	Frame f{};
	for (int i = 0; i <= 30; ++i)
		r.Render(state, t_end - 1.0 + i / 30.0, level, f.data());
	return f;
}

/// SHA-256 of the frame's bytes (each pixel little-endian), as lowercase hex.
inline std::string Hash(const Frame& f)
{
	unsigned char digest[32];
	if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<std::uint32_t*>(f.data())),
		       static_cast<ULONG>(f.size() * 4), digest, sizeof digest) != 0)
		return "bcrypt-failed";
	std::string hex;
	for (unsigned char b : digest) {
		char two[3];
		std::snprintf(two, sizeof two, "%02x", b);
		hex += two;
	}
	return hex;
}

inline bool Empty(const Frame& f)
{
	for (std::uint32_t p : f)
		if (p >> 24)
			return false;
	return true;
}

/// With MUSE_PIXEL_DUMP_DIR set, writes <dir>/<name>.ppm (4x, over a grey checkerboard) to look at.
inline void Dump(const char* name, const Frame& f)
{
	const char* dir = std::getenv("MUSE_PIXEL_DUMP_DIR");
	if (!dir)
		return;
	const std::string path = std::string(dir) + "/" + name + ".ppm";
	std::FILE* out = std::fopen(path.c_str(), "wb");
	if (!out)
		return;
	std::fprintf(out, "P6\n256 256\n255\n");
	for (int y = 0; y < 256; ++y) {
		for (int x = 0; x < 256; ++x) {
			const std::uint32_t p = f[(y / 4) * 64 + x / 4];
			const unsigned a = p >> 24;
			const unsigned bg = ((x / 16 + y / 16) & 1) ? 90 : 140;
			const unsigned char px[3] = {
				static_cast<unsigned char>(((p >> 16) & 255) + bg * (255 - a) / 255),
				static_cast<unsigned char>(((p >> 8) & 255) + bg * (255 - a) / 255),
				static_cast<unsigned char>((p & 255) + bg * (255 - a) / 255)};
			std::fwrite(px, 1, 3, out);
		}
	}
	std::fclose(out);
}

} // namespace pixel_test

#endif

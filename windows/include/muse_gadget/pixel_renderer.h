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

#ifndef MUSE_GADGET_PIXEL_RENDERER_H_
#define MUSE_GADGET_PIXEL_RENDERER_H_

#include <cstddef>
#include <cstdint>
#include <memory>

#include "muse_gadget/gadget.h"

namespace muse::gadget {

/// Draws the avatar as a 64x64 pixel-art frame. Implementations are stateful (blinking, playback clocks), so one
/// instance serves one avatar and is not thread-safe.
class PixelRenderer {
public:
	static constexpr int kWidth = 64;
	static constexpr int kHeight = 64;

	virtual ~PixelRenderer() = default;

	/// Renders one frame into `argb`, kWidth * kHeight pixels, row-major, top row first. Each pixel is 0xAARRGGBB with
	/// PREMULTIPLIED alpha (the layout of a 32-bit DIB for UpdateLayeredWindow; transparent is 0). Call with
	/// non-decreasing `t_seconds` (any epoch); `speak_level` is the live audio level, 0..1 (used while Listening
	/// and Speaking).
	virtual void Render(AvatarState state, double t_seconds, float speak_level, std::uint32_t* argb) = 0;
};

/// A renderer for a user's pixel-avatar pack (`protocols/PIXEL_AVATAR.md`, v1 or v2 data). Returns null when the
/// bytes are not a valid pack. The bytes are copied. States the pack has no action for show its idle image; the
/// SDK adds the same generic breathing, bob and state tint as the ESP32 firmware.
std::unique_ptr<PixelRenderer> CreatePackRenderer(const std::uint8_t* pack, std::size_t size);

} // namespace muse::gadget

#endif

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

// Renders a pixel-avatar pack with the ESP32's own parser, playback clock and placement
// (esp32/components/muse/muse_pixel_art.c, Apache-2.0, built in place). Only the final blit is ours: it keeps the
// pack's alpha instead of flattening onto a background colour.

#include <utility>
#include <vector>

extern "C" {
#include "muse_pixel_art.h"
}

#include "muse_gadget/pixel_renderer.h"
#include "pixel/pixel_common.h"

namespace muse::gadget {
namespace {

using detail::Millis;

class PackRenderer final : public PixelRenderer {
public:
	explicit PackRenderer(std::vector<std::uint8_t> bytes) : bytes_(std::move(bytes)) {}

	bool Parse() { return muse_pixel_pack_parse(bytes_.data(), bytes_.size(), &pack_); }

	void Render(AvatarState state, double t, float level, std::uint32_t* argb) override
	{
		const std::uint32_t now_ms = Millis(t);
		const std::uint32_t in_state_ms = Millis(clock_.Update(state, t));

		muse_pixel_pose_t pose{};
		pose.time_ms = now_ms;
		pose.mode = ModeOf(state);
		pose.happy = state == AvatarState::Happy ? 1000 : 0;
		pose.level = static_cast<std::uint16_t>(level <= 0 ? 0 : level >= 1 ? 1000 : level * 1000);
		pose.reply_has_audio = state == AvatarState::Speaking;
		pose.mode_ms = in_state_ms;
		pose.reaction_ms = in_state_ms;
		pose.reaction_seq = clock_.changes();
		muse_pixel_playback_update(&pack_, 1, &pose, now_ms, &playback_);
		pose.action = playback_.action;
		pose.frame = playback_.frame;

		muse_pixel_geometry_t g;
		muse_pixel_frame_view_t frame;
		for (int i = 0; i < kWidth * kHeight; ++i)
			argb[i] = 0;
		if (!muse_pixel_geometry(&pack_, kWidth, &pose, &g))
			return;
		if (!muse_pixel_pack_frame(&pack_, pose.action, pose.frame, &frame) &&
		    !muse_pixel_pack_frame(&pack_, MUSE_PIXEL_ACTION_IDLE, 0, &frame))
			return;

		const unsigned tr = detail::Red565(g.tint), tg = detail::Green565(g.tint), tb = detail::Blue565(g.tint);
		const unsigned ta = g.tint_amount > 255 ? 255 : g.tint_amount;
		for (int y = g.top; y < g.top + g.height && y < kHeight; ++y) {
			for (int x = g.left; x < g.left + g.width && x < kWidth; ++x) {
				const unsigned sx = static_cast<unsigned>(x - g.left) * pack_.width / static_cast<unsigned>(g.width);
				const unsigned sy = static_cast<unsigned>(y - g.top) * pack_.height / static_cast<unsigned>(g.height);
				const std::size_t at = static_cast<std::size_t>(sy) * pack_.width + sx;
				const unsigned a = frame.alpha[at];
				const unsigned index = frame.indices[at];
				if (!a || index >= frame.colors)
					continue;
				const unsigned c = frame.palette[2 * index] | frame.palette[2 * index + 1] << 8;
				const unsigned r = (detail::Red565(c) * (255 - ta) + tr * ta + 127) / 255;
				const unsigned gr = (detail::Green565(c) * (255 - ta) + tg * ta + 127) / 255;
				const unsigned b = (detail::Blue565(c) * (255 - ta) + tb * ta + 127) / 255;
				argb[y * kWidth + x] = detail::Premultiply(r, gr, b, a);
			}
		}
	}

private:
	// muse_mode_t: Boot 0, Idle 1, Listening 2, Thinking 3, Speaking 4, Error 5, Off 6. Happy is idle plus the happy value.
	static std::uint8_t ModeOf(AvatarState s)
	{
		switch (s) {
		case AvatarState::Boot: return 0;
		case AvatarState::Listening: return 2;
		case AvatarState::Thinking: return 3;
		case AvatarState::Speaking: return 4;
		case AvatarState::Error: return 5;
		case AvatarState::Off: return 6;
		default: return 1;
		}
	}

	std::vector<std::uint8_t> bytes_;
	muse_pixel_pack_t pack_{};
	muse_pixel_playback_t playback_{};
	detail::StateClock clock_;
};

} // namespace

std::unique_ptr<PixelRenderer> CreatePackRenderer(const std::uint8_t* pack, std::size_t size)
{
	if (!pack || !size)
		return nullptr;
	auto r = std::make_unique<PackRenderer>(std::vector<std::uint8_t>(pack, pack + size));
	return r->Parse() ? std::move(r) : nullptr;
}

} // namespace muse::gadget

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

// Adapter over the ESP32's procedural character (esp32/avatar/muse_pixel.c, "Copyright (c) Meta Platforms" only, not
// Apache-2.0), compiled in place by the opt-in muse_gadget_builtin_pixel target.

#include <atomic>

extern "C" {
#include "muse_pixel.h"
}

#include "muse_gadget/builtin_pixel.h"
#include "pixel/pixel_common.h"

namespace muse::gadget {
namespace {

std::atomic<bool> g_in_use{false}; // muse_pixel.c keeps its state in globals

class BuiltinRenderer final : public PixelRenderer {
public:
	~BuiltinRenderer() override { g_in_use = false; }

	void Render(AvatarState state, double t, float level, std::uint32_t* argb) override
	{
		const double in_state = clock_.Update(state, t);
		muse_pose_t pose{};
		pose.mode = ModeOf(state);
		pose.t = static_cast<float>(t);
		pose.mode_t = static_cast<float>(in_state);
		pose.level = level < 0 ? 0 : level > 1 ? 1 : level;
		pose.happy = state == AvatarState::Happy ? 1.0f : 0.0f;
		muse_pixel_render(&pose);

		// Cells equal to the (black) background are transparent; every other colour is opaque.
		for (int y = 0; y < kHeight; ++y) {
			for (int x = 0; x < kWidth; ++x) {
				const unsigned c = muse_pixel_cell_rgb565(x, y);
				argb[y * kWidth + x] =
					c ? detail::Premultiply(detail::Red565(c), detail::Green565(c), detail::Blue565(c), 255) : 0;
			}
		}
	}

private:
	static muse_mode_t ModeOf(AvatarState s)
	{
		switch (s) {
		case AvatarState::Boot: return MUSE_MODE_BOOT;
		case AvatarState::Listening: return MUSE_MODE_LISTENING;
		case AvatarState::Thinking: return MUSE_MODE_THINKING;
		case AvatarState::Speaking: return MUSE_MODE_SPEAKING;
		case AvatarState::Error: return MUSE_MODE_ERROR;
		case AvatarState::Off: return MUSE_MODE_OFF;
		default: return MUSE_MODE_IDLE; // Idle, and Happy (idle plus pose.happy, as the firmware does)
		}
	}

	detail::StateClock clock_;
};

} // namespace

std::unique_ptr<PixelRenderer> CreateBuiltinRenderer()
{
	if (g_in_use.exchange(true))
		return nullptr;
	return std::make_unique<BuiltinRenderer>();
}

} // namespace muse::gadget

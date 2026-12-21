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

#ifndef MUSE_GADGET_PIXEL_COMMON_H_
#define MUSE_GADGET_PIXEL_COMMON_H_

#include <cstdint>

#include "muse_gadget/gadget.h"

namespace muse::gadget::detail {

/// Seconds the avatar has been in its current state. A state change, or time running backwards, restarts it.
class StateClock {
public:
	double Update(AvatarState state, double t)
	{
		if (!started_ || state != state_ || t < last_t_) {
			started_ = true;
			state_ = state;
			since_ = t;
			++changes_;
		}
		last_t_ = t;
		return t - since_;
	}
	/// How many times the state restarted (a new Happy reaction is a new sequence number).
	std::uint32_t changes() const { return changes_; }

private:
	bool started_ = false;
	AvatarState state_ = AvatarState::Idle;
	double since_ = 0, last_t_ = 0;
	std::uint32_t changes_ = 0;
};

inline std::uint32_t Millis(double seconds)
{
	return seconds <= 0 ? 0 : static_cast<std::uint32_t>(seconds * 1000.0);
}

/// 0xAARRGGBB, premultiplied, from straight 8-bit channels.
inline std::uint32_t Premultiply(unsigned r, unsigned g, unsigned b, unsigned a)
{
	r = (r * a + 127) / 255;
	g = (g * a + 127) / 255;
	b = (b * a + 127) / 255;
	return a << 24 | r << 16 | g << 8 | b;
}

/// RGB565 channel to 8 bits (replicating the top bits, so 0x1f is 255).
inline unsigned Red565(unsigned c) { return ((c >> 11) & 31u) << 3 | ((c >> 11) & 31u) >> 2; }
inline unsigned Green565(unsigned c) { return ((c >> 5) & 63u) << 2 | ((c >> 5) & 63u) >> 4; }
inline unsigned Blue565(unsigned c) { return (c & 31u) << 3 | (c & 31u) >> 2; }

} // namespace muse::gadget::detail

#endif

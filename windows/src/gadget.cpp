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

#include "muse_gadget/gadget.h"

namespace muse::gadget {

std::string_view version() noexcept
{
	return MUSE_GADGET_WIN32_VERSION;
}

std::string_view to_string(AvatarState state) noexcept
{
	switch (state) {
	case AvatarState::Boot: return "boot";
	case AvatarState::Idle: return "idle";
	case AvatarState::Listening: return "listening";
	case AvatarState::Thinking: return "thinking";
	case AvatarState::Speaking: return "speaking";
	case AvatarState::Happy: return "happy";
	case AvatarState::Error: return "error";
	case AvatarState::Off: return "off";
	}
	return "unknown";
}

} // namespace muse::gadget

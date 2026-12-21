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

#ifndef MUSE_GADGET_GADGET_H_
#define MUSE_GADGET_GADGET_H_

#include <string_view>

namespace muse::gadget {

/// The SDK version, "major.minor.patch".
std::string_view version() noexcept;

/// What the avatar shows. Same states as the other Muse gadget SDKs.
enum class AvatarState {
	Boot,
	Idle,
	Listening,
	Thinking,
	Speaking,
	Happy,
	Error,
	Off,
};

/// A lowercase name for a state ("idle"), or "unknown" for a value outside the enum.
std::string_view to_string(AvatarState state) noexcept;

} // namespace muse::gadget

#endif

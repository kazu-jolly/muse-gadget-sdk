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

#include "muse_gadget/gadget.h"
#include "muse_gadget/session.h"

int main()
{
	std::printf("muse_gadget_win32 %.*s\n", static_cast<int>(muse::gadget::version().size()),
		    muse::gadget::version().data());
	return muse::gadget::to_string(muse::gadget::AvatarState::Idle) == "idle" &&
		       muse::gadget::to_string(muse::gadget::LinkState::Online) == "online" ? 0 : 1;
}

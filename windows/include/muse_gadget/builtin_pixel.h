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

#ifndef MUSE_GADGET_BUILTIN_PIXEL_H_
#define MUSE_GADGET_BUILTIN_PIXEL_H_

#include <memory>

#include "muse_gadget/pixel_renderer.h"

namespace muse::gadget {

#ifdef MUSE_GADGET_HAS_BUILTIN_PIXEL
/// The ESP32 firmware's procedural character, compiled in place. Declared only when the library was built with
/// MUSE_GADGET_ENABLE_BUILTIN_PIXEL=ON and you link muse::gadget_win32_builtin_pixel. That character is Meta's and
/// is NOT covered by Apache-2.0: for local use only, do not redistribute it. The C code keeps global state, so only
/// one instance exists at a time: a second call returns null until the first is destroyed. Transparent cells are the
/// ones the character leaves as background; its aura is drawn as opaque dark pixels.
std::unique_ptr<PixelRenderer> CreateBuiltinRenderer();
#endif

} // namespace muse::gadget

#endif

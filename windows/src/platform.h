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

/* The platform callbacks mg_link_setup needs on Windows. Internal to the library. */
#ifndef MUSE_GADGET_PLATFORM_H_
#define MUSE_GADGET_PLATFORM_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Fits mgls_config_t.random: fills out[0..len) from the system CSPRNG. 0 on success, -1 on failure. */
int muse_win32_random(void *ctx, uint8_t *out, size_t len);

#ifdef __cplusplus
}
#endif

#endif

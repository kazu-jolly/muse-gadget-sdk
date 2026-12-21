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

/* Test-only: force-included into xplat's test_unit.c, which uses the BSD arc4random_buf. */
#ifndef MUSE_WIN32_TEST_COMPAT_H_
#define MUSE_WIN32_TEST_COMPAT_H_

#include <stdlib.h>
#include "platform.h"

static void arc4random_buf(void *buf, size_t n)
{
	if (muse_win32_random(NULL, (uint8_t *)buf, n) != 0)
		abort();
}

#endif

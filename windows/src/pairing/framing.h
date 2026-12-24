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

/* Chunked framing for setup messages larger than one BLE packet, as linux/src/musegadget/ble_framing.py: 0xFE, chunk
 * index, total chunks, then a fragment. A write or notification that doesn't start with 0xFE is a whole message.
 * Internal. */
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace muse::gadget::setup {

using Bytes = std::vector<uint8_t>;

constexpr uint8_t kChunkMagic = 0xFE;
constexpr size_t kHeaderBytes = 3;
constexpr size_t kMaxPacketBytes = 160; /* the most a notification carries, whatever the MTU (ble_framing.py) */
constexpr size_t kMaxChunks = 255;
constexpr size_t kMaxMessageBytes = 8192;
constexpr int kDefaultAttMtu = 23;
constexpr int kChunkStaggerMs = 50; /* between the notifications of one message */

/* data split into framed packets that each fit one notification at mtu: min(mtu - 3, MG_MAX_ATT_VALUE, 160) bytes.
 * Empty when it would take more than 255 chunks. */
std::vector<Bytes> EncodeChunks(const Bytes &data, int mtu = kDefaultAttMtu);

/* Reassembles chunked writes, strictly in order. Index 0, or a change in the total, starts a new message; an
 * out-of-order chunk or an oversize message drops what was collected. */
class ChunkAssembler {
public:
	explicit ChunkAssembler(size_t max_bytes = kMaxMessageBytes) : max_(max_bytes) {}

	void Reset();

	/* One write; a whole message once one is complete. */
	std::optional<Bytes> Feed(const Bytes &packet);

private:
	size_t max_;
	Bytes buf_;
	size_t total_ = 0;
	size_t next_ = 0;
};

} // namespace muse::gadget::setup

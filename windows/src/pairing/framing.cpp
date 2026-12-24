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

#include "pairing/framing.h"

#include <algorithm>

#include "mgcommands.h"

namespace muse::gadget::setup {

std::vector<Bytes> EncodeChunks(const Bytes &data, int mtu)
{
	const size_t notify_max =
		std::min({mtu > 3 ? static_cast<size_t>(mtu - 3) : size_t{20}, size_t{MG_MAX_ATT_VALUE}, kMaxPacketBytes});
	const size_t usable = notify_max - kHeaderBytes;
	const size_t total = data.empty() ? 1 : (data.size() + usable - 1) / usable;
	if (total > kMaxChunks)
		return {};
	std::vector<Bytes> packets;
	for (size_t i = 0; i < total; i++) {
		const size_t start = i * usable, end = std::min(data.size(), start + usable);
		Bytes p = {kChunkMagic, static_cast<uint8_t>(i), static_cast<uint8_t>(total)};
		p.insert(p.end(), data.begin() + static_cast<ptrdiff_t>(start), data.begin() + static_cast<ptrdiff_t>(end));
		packets.push_back(std::move(p));
	}
	return packets;
}

void ChunkAssembler::Reset()
{
	buf_.clear();
	total_ = next_ = 0;
}

std::optional<Bytes> ChunkAssembler::Feed(const Bytes &packet)
{
	if (packet.size() < kHeaderBytes || packet[0] != kChunkMagic)
		return packet;
	const size_t index = packet[1], total = packet[2];
	if (total == 0) {
		Reset();
		return std::nullopt;
	}
	if (index == 0 || total != total_) {
		Reset();
		total_ = total;
	}
	if (index != next_ || index >= total_ || buf_.size() + packet.size() - kHeaderBytes > max_) {
		Reset();
		return std::nullopt;
	}
	buf_.insert(buf_.end(), packet.begin() + kHeaderBytes, packet.end());
	next_ = index + 1;
	if (next_ < total_)
		return std::nullopt;
	Bytes message = std::move(buf_);
	Reset();
	return message;
}

} // namespace muse::gadget::setup

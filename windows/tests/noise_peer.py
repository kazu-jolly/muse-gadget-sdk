# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""The Muse VM's side of a Noise session, played by the Linux SDK's own code, for noise_interop_test.

Speaks to the C++ test over stdin/stdout. Each message is a 4-byte little-endian length and then that many bytes,
and is one websocket payload of the real protocol. Run it with the Linux package installed:

    uv run --no-project --isolated --with <repo>/linux python -I noise_peer.py

The keys are fixed so both sides' handshake is deterministic. The initiator keys here must match noise_interop.cpp.
"""

import hashlib
import struct
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

from musegadget.noise import noise_xx
from musegadget.noise.envelope import (
    ApplicationRequest,
    ApplicationResponse,
    Header,
    ServiceFrame,
    ServiceType,
    decode_service_frame,
    decode_service_request,
)
from musegadget.noise.framing import NoiseFrameDecoder, encode_noise_frames
from musegadget.noise.noise_xx import NoiseXXResponder
from musegadget.noise.transport import encode_response_envelope

# The fixed keys of both sides. The C++ gadget injects the initiator's pair (noise_interop.cpp).
RESPONDER_EPHEMERAL = bytes(range(0x60, 0x80))
RESPONDER_STATIC = bytes(range(0x40, 0x60))
INITIATOR_EPHEMERAL = bytes(range(0x10, 0x30))
INITIATOR_STATIC = bytes(range(0x20, 0x40))
HELLO = b"muse-vm-hello"


def public_of(private: bytes) -> bytes:
    key = x25519.X25519PrivateKey.from_private_bytes(private)
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def read_exact(n: int) -> bytes:
    data = sys.stdin.buffer.read(n)
    if len(data) != n:
        raise EOFError
    return data


def read_msg() -> bytes:
    (n,) = struct.unpack("<I", read_exact(4))
    return read_exact(n)


def write_msg(data: bytes) -> None:
    sys.stdout.buffer.write(struct.pack("<I", len(data)) + data)
    sys.stdout.buffer.flush()


def pattern(n: int) -> bytes:
    return bytes(i % 251 for i in range(n))


def respond(send, stream_id: int, request: ApplicationRequest, service: ServiceType) -> list:
    """The reply to one request: the response, as encrypted websocket payloads."""
    path = request.path
    status, body = 200, b""
    if path == "/echo":
        # A digest and the length of what arrived, so the client checks the whole body without Python sending it back.
        body = hashlib.sha256(request.body).digest() + struct.pack(">I", len(request.body))
    elif path.startswith("/blob/"):
        body = pattern(int(path[len("/blob/"):]))
    elif path == "/empty":
        status = 204
    else:
        status = 404
    headers = [Header("x-path", path), Header("x-service", str(int(service))), Header("x-verb", request.verb)]
    frame = ServiceFrame.response(
        stream_id, ApplicationResponse(status=status, headers=headers, body=body, end_body=True)
    )
    return [send.encrypt_with_ad(b"", f) for f in encode_noise_frames(encode_response_envelope(frame))]


def main() -> int:
    queue = [RESPONDER_EPHEMERAL, RESPONDER_STATIC]

    def fixed_keypair():
        private = queue.pop(0)
        return noise_xx._X25519KeyPair(x25519.X25519PrivateKey.from_private_bytes(private), public_of(private))

    noise_xx._generate_x25519_key_pair = fixed_keypair

    responder = NoiseXXResponder(payload=HELLO)
    responder.initialize()
    msg1 = read_msg()
    msg2 = responder.read_message1_and_write_message2(msg1)
    write_msg(msg2)
    msg3 = read_msg()
    responder.read_message3(msg3)

    # Known answer: the Linux initiator, given the same fixed keys and the same message 2, must write exactly the
    # bytes the C++ gadget wrote. Equal hashes also show both sides derived the same keys.
    queue.extend([INITIATOR_EPHEMERAL, INITIATOR_STATIC])
    shadow = noise_xx.NoiseXXInitiator()
    shadow.initialize()
    assert shadow.write_message1() == msg1, "message 1 differs from the Linux initiator's"
    assert shadow.read_message2(msg2) == HELLO
    assert shadow.write_message3() == msg3, "message 3 differs from the Linux initiator's"
    assert shadow.handshake_hash() == responder.handshake_hash()
    send, recv = responder.split()

    decoder = NoiseFrameDecoder()
    while True:
        try:
            wire = read_msg()
        except EOFError:
            return 0
        assembled = decoder.decode(recv.decrypt_with_ad(b"", wire))
        if assembled is None:
            continue
        envelope = decode_service_request(assembled)
        frame = decode_service_frame(envelope.payload)
        assert frame.kind == "request" and isinstance(frame.value, ApplicationRequest), frame.kind
        assert frame.value.end_body
        payloads = respond(send, frame.stream_id, frame.value, envelope.service)
        if frame.value.path == "/tamper":
            # A flipped bit in the tag of the first payload.
            payloads[0] = payloads[0][:-1] + bytes([payloads[0][-1] ^ 1])
        for payload in payloads:
            write_msg(payload)


if __name__ == "__main__":
    sys.exit(main())

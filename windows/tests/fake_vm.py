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

"""A fake Muse VM for session_test.cpp: the Linux SDK's own FakeVm (linux/tests/test_link_client.py) behind a real
loopback WebSocket server, driving one scripted scenario against the Windows gadget.

    uv run --no-project --isolated --with <repo>/linux --with pytest python -I fake_vm.py <repo>/linux/tests full|auth

It prints "PORT <n>" on stdout once it listens. The exit code is 0 when the gadget did everything the scenario
expects, and a traceback on stderr says what it did not. No real credentials: the bearer is a made-up string.

full: connection 1 registers; the VM invokes mascot.say (also with a 150 KB argument), an unknown command, system.run
      (never advertised) and a handler that throws; the gadget sends a user message; the VM drops the connection.
      Connection 2 (the reconnect) registers again, and the VM unpairs the device.
auth: every upgrade is refused with 401, and the gadget must come back for a second try.
"""

import asyncio
import json
import sys
import types

BEARER = "test-bearer-0123456789"
VM_TARGET = "/v1/noise?vm_id=vm%201%26x"
BIG = 150000


async def item(vm, queue):
    """The next thing the gadget sent: ("msg", dict) on the control stream, or ("req", service, frame)."""
    while not queue:
        service, frame = await vm.next_request()
        if frame.kind == "body_chunk":
            queue.extend(("msg", m) for m in vm.messages.feed(frame.value.data))
        else:
            queue.append(("req", service, frame))
    return queue.pop(0)


async def register(vm, ws, expect_commands):
    service, request = await vm.next_request()
    assert request.kind == "request" and not request.value.end_body, request
    assert (request.value.verb, request.value.path) == ("POST", "/api/gadget/control")
    assert int(service) == 6, service  # the Gadget API
    vm.stream_id = request.stream_id
    from musegadget.noise import ApplicationResponse, ServiceFrame

    await vm.send_frame(ServiceFrame.response(vm.stream_id, ApplicationResponse(status=200)))
    queue = []
    kind, message = await item(vm, queue)
    assert kind == "msg" and message["method"] == "link.register" and message["type"] == "req", message
    params = message["params"]
    assert params["node_id"] == "gadget-abcdef" and params["display_name"] == "Test PC"
    assert (params["platform"], params["device_family"]) == ("windows", "gadget")
    assert params["model_id"] == "muse-gadget-windows" and params["metadata"] == {"model_name": "Windows gadget"}
    assert params["is_wakeup_supported"] is False
    # Only what the app registered: never system.run, file.read or file.write.
    assert sorted(params["commands_v2"]) == sorted(expect_commands), params["commands_v2"]
    say = params["commands_v2"]["mascot.say"]
    assert say["required"]["text"] == {"type": "string", "description": "What to say."}
    assert say["optional"] == {} and say["timeout_ms"] == 35000
    await vm.send_message({"type": "res", "id": message["id"], "ok": True})
    return queue


async def full(vm_class, port_event):
    from musegadget.noise import ApplicationResponse, ServiceFrame
    from websockets.asyncio.server import serve

    connections = []
    done = asyncio.get_running_loop().create_future()

    async def handler(ws):
        try:
            number = len(connections) + 1
            connections.append(ws)
            headers = ws.request.headers
            assert ws.request.path == VM_TARGET, ws.request.path
            assert headers["Authorization"] == "Bearer " + BEARER
            assert headers["User-Agent"].startswith("musegadget-windows/"), headers["User-Agent"]
            assert "Sec-WebSocket-Extensions" not in headers and ws.protocol.extensions == []
            vm = vm_class(ws)
            await vm.handshake()
            queue = await register(vm, ws, ["mascot.fail", "mascot.say"])
            if number == 1:
                await scenario_one(vm, queue)
                await ws.close()
            else:
                await vm.send_message({"type": "evt", "event": "link.unpaired"})
                await ws.wait_closed()
                done.set_result(number)
        except BaseException as exc:
            if not done.done():
                done.set_exception(exc)
            raise

    async def scenario_one(vm, queue):
        big = "x" * BIG
        await vm.send_message({"method": "link.invoke", "id": "inv-1", "command": "mascot.say",
                               "params": {"text": "hello", "n": 3}, "timeout_ms": 5000})
        await vm.send_message({"method": "link.invoke", "id": 2, "command": "mascot.say", "params": {"text": big}})
        await vm.send_message({"method": "link.invoke", "id": "inv-3", "command": "nothing.here", "params": {}})
        await vm.send_message({"method": "link.invoke", "id": "inv-4", "command": "system.run",
                               "params": {"command": "echo hi"}})
        await vm.send_message({"method": "link.invoke", "id": "inv-5", "command": "mascot.fail", "params": {}})
        results, chat = {}, None
        while len(results) < 5 or chat is None:
            entry = await item(vm, queue)
            if entry[0] == "msg":
                assert entry[1]["method"] == "link.result", entry
                results[entry[1]["id"]] = entry[1]
            else:
                chat = entry
        say = {"method": "link.result", "id": "inv-1", "ok": True,
               "payload": {"echo": {"text": "hello", "n": 3}}}
        assert results["inv-1"] == say, results["inv-1"]
        assert results[2] == {"method": "link.result", "id": 2, "ok": True, "payload": {"echo": {"text": big}}}
        assert results["inv-3"] == {"method": "link.result", "id": "inv-3", "ok": False, "error": "unknown command"}
        assert results["inv-4"] == {"method": "link.result", "id": "inv-4", "ok": False, "error": "unknown command"}
        assert results["inv-5"] == {"method": "link.result", "id": "inv-5", "ok": False, "error": "command failed"}

        _, service, request = chat
        assert int(service) == 0, service  # the daemon
        assert (request.kind, request.value.verb, request.value.path) == ("request", "POST", "/chat/stream")
        assert request.value.end_body
        sent = {h.key.lower(): h.value for h in request.value.headers}
        assert sent["content-type"] == "application/json" and sent["x-app-id"] == "musegadget"
        assert len(sent["x-request-id"]) == 36, sent
        assert json.loads(request.value.body) == {"message": "hello from the mascot", "output_modality": "text",
                                                  "device_id": "gadget-abcdef"}
        await vm.send_frame(ServiceFrame.response(
            request.stream_id, ApplicationResponse(status=200, body=b'{"accepted":true}', end_body=True)))
        # Give the gadget time to read the answer before the connection drops.
        await asyncio.sleep(0.3)

    async with serve(handler, "127.0.0.1", 0, compression="deflate", max_size=1 << 20) as server:
        print("PORT", server.sockets[0].getsockname()[1], flush=True)
        number = await asyncio.wait_for(done, 60)
        assert number == 2 and len(connections) == 2


async def auth():
    from websockets.asyncio.server import serve
    from websockets.http11 import Response

    attempts = asyncio.get_running_loop().create_future()
    seen = []

    def refuse(connection, request):
        assert request.headers["Authorization"] == "Bearer " + BEARER
        seen.append(request.path)
        if len(seen) == 2 and not attempts.done():
            attempts.set_result(None)
        return connection.respond(401, "unauthorized\n")

    async with serve(lambda ws: None, "127.0.0.1", 0, process_request=refuse) as server:
        print("PORT", server.sockets[0].getsockname()[1], flush=True)
        await asyncio.wait_for(attempts, 30)  # a second try, after the backoff


def main() -> int:
    sys.path.insert(0, sys.argv[1])  # linux/tests, for FakeVm
    # The Linux package imports POSIX-only modules at load (fcntl for its state-dir locks); the VM side never uses them.
    for name in ("fcntl", "pwd", "grp"):
        sys.modules.setdefault(name, types.ModuleType(name))
    from test_link_client import FakeVm

    mode = sys.argv[2]
    if mode == "full":
        asyncio.run(full(FakeVm, None))
    else:
        asyncio.run(auth())
    return 0


if __name__ == "__main__":
    sys.exit(main())

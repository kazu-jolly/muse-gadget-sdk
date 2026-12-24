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

"""Windows BLE setup end to end, offline: xplat/mg_link_setup/tests/phone.py (an independent phone written with
`cryptography`) against tests/setup_sim.cpp (the Windows SetupController, PairingSession and DPAPI store behind an
in-memory transport). phone.py speaks confirm_press; the Windows client, like the Linux one, uses confirm_app, so
the policy and the transcript's confirm_timeout_seconds are switched here and the press is left out.

usage: setup_e2e.py <setup_sim.exe> <xplat/mg_link_setup/tests> <scratch dir>
"""

import hashlib
import os
import shutil
import subprocess
import sys

SIM, PHONE_DIR, SCRATCH = sys.argv[1:4]
sys.path.insert(0, PHONE_DIR)
import phone as ph  # noqa: E402

_press_transcript = ph.transcript
ph.POLICY = "confirm_app"
ph.transcript = lambda ready, mpub, mnonce: _press_transcript(ready, mpub, mnonce).replace(
    b"confirm_timeout_seconds=60", b"confirm_timeout_seconds=0")

# Fake credentials, shaped like the real ones.
SDK = "mgst_" + "Q" * 42 + "w"
ACCESS = "hatch_access:" + "a1" * 40
REFRESH = "hatch_refresh:" + "r2" * 60
SECRETS = (SDK, ACCESS, REFRESH)
failures = []


def check(cond, what):
    if not cond:
        failures.append(what)
        print("FAIL", what)


def fingerprint(s):
    return f"{len(s)} chars, sha256 {hashlib.sha256(s.encode()).hexdigest()[:8]}"


class AppPhone(ph.Phone):
    def pair_app(self):
        """hello -> pairing_ready -> client_finished -> pairing_confirmed (confirm_app: no press)."""
        self.write(self.hello())
        self.accept_ready(self.recv())
        self.write(self.seal({"action": "pairing_client_finished"}))
        return self.status()

    def statuses(self, n):
        return [self.status()["status"] for _ in range(n)]


def fresh_dir(name):
    d = os.path.join(SCRATCH, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    return d


def no_secret_logged(sim, case):
    text = "\n".join(sim.lines)
    for s in SECRETS:
        check(s not in text, f"{case}: a secret appears in the sim's output")
        check(s.encode().hex() not in text, f"{case}: a secret went out in the clear")
        check(s[:16] not in "\n".join(sim.logs), f"{case}: part of a secret in a log line")


def full_setup(mtu):
    case = f"setup at MTU {mtu}"
    d = fresh_dir(f"mtu{mtu}")
    sim = ph.Sim(SIM, "--dir", d, "--sdk", SDK)
    p = AppPhone(sim, mtu=mtu)
    p.connect()
    info = p.get_device_info()
    check(info["model"] == "hatch_link" and info["pairing_protocol"] == 5, f"{case}: device_info {info}")
    check(info["pairing_policy"] == "confirm_app" and info["pairing_auth"] == "none", f"{case}: policy {info}")
    check(info["node_id"].startswith("gadget-") and info["device_id"] == "hatch-link:" + info["mac"], case)
    check(info["network_ready"] is True and info["build_sha"] == "", f"{case}: {info}")
    st = p.pair_app()
    check(st == {"type": "status", "status": "pairing_confirmed", "sdk_token": SDK}, f"{case}: {st}")
    first = p.provision(ACCESS, REFRESH, {"ssid": "home", "password": "pw", "username": "someone",
                                          "api_url_v2": "https://api.muse.ai", "noise_host": "hatch.metaaivm.com",
                                          "preferred_vm_id": "vm-123"})
    rest = p.statuses(2)
    check([first["status"]] + rest == ["wifi_connecting", "wifi_connected", "auth_ok"], f"{case}: {first} {rest}")
    check("provisioned" in sim.events, f"{case}: no completion")
    sim.close()
    check(not sim.problems, f"{case}: {sim.problems}")
    no_secret_logged(sim, case)

    out = subprocess.run([SIM, "--show", d], capture_output=True, text=True, check=False).stdout.split("\n")
    shown = dict(line.split(" ", 1) for line in out if " " in line)
    check(shown.get("node") == info["node_id"] == shown.get("identity"), f"{case}: stored node {shown}")
    check(shown.get("access") == fingerprint(ACCESS), f"{case}: stored access token {shown}")
    check(shown.get("refresh") == fingerprint(REFRESH), f"{case}: stored refresh token {shown}")
    check(shown.get("username") == "someone" and shown.get("vm") == "vm-123", f"{case}: {shown}")
    with open(os.path.join(d, "pairing.dat"), "rb") as f:
        blob = f.read()
    check(ACCESS.encode() not in blob and REFRESH.encode() not in blob, f"{case}: pairing.dat holds a token in clear")


def refusals():
    case = "refusals"
    d = fresh_dir("refusals")
    sim = ph.Sim(SIM, "--dir", d, "--sdk", SDK)
    p = AppPhone(sim, mtu=247)
    p.connect()
    p.write({"action": "provision_v2", "access_token": ACCESS})
    check(p.recv() == "error_encryption_required", f"{case}: plaintext provision_v2")
    p.write({"action": "pairing_client_hello", "version": 4})
    check(p.recv() == "error_pairing_invalid_hello", f"{case}: hello v4")

    st = p.pair_app()
    check(st["status"] == "pairing_confirmed", f"{case}: {st}")
    p.write(p.seal({"action": "provision_v2", "access_token": ACCESS, "refresh_token": REFRESH,
                    "token_type": "device", "ssid": "x", "password": "", "api_url_v2": "https://evil.example"}))
    check(p.status()["status"] == "error_invalid_host", f"{case}: foreign API host")
    p.write(p.seal({"action": "provision_v2", "access_token": ACCESS, "token_type": "device"}))
    check(p.status()["status"] == "error_missing_credentials", f"{case}: no refresh token")
    first = p.provision("bad", REFRESH, {"ssid": "x", "password": ""})
    check([first["status"]] + p.statuses(2) == ["wifi_connecting", "wifi_connected", "auth_failed"],
          f"{case}: refused device token")
    check(sim.disconnects == 1, f"{case}: no disconnect after auth_failed")

    p2 = AppPhone(sim, mtu=247)
    p2.write(p2.hello())
    p2.accept_ready(p2.recv())
    p2.write(p2.seal({"action": "pairing_client_finished"}, counter=1))  # skipped counter
    check(p2.recv() is None and sim.disconnects == 2, f"{case}: a bad record is dropped with a disconnect")
    sim.close()
    check(not sim.problems, f"{case}: {sim.problems}")
    no_secret_logged(sim, case)
    check(subprocess.run([SIM, "--show", d], capture_output=True, check=False).returncode == 1,
          f"{case}: something was stored")


def offline():
    case = "offline"
    sim = ph.Sim(SIM, "--dir", fresh_dir("offline"), "--offline")
    p = AppPhone(sim, mtu=185)
    p.connect()
    check(p.get_device_info()["network_ready"] is False, f"{case}: network_ready")
    st = p.pair_app()
    check(st == {"type": "status", "status": "pairing_confirmed"}, f"{case}: no SDK token: {st}")
    first = p.provision(ACCESS, REFRESH, {"ssid": "x", "password": ""})
    check([first["status"], p.status()["status"]] == ["wifi_connecting", "wifi_failed"], f"{case}: {first}")
    sim.close()
    check(not sim.problems, f"{case}: {sim.problems}")


for mtu in (23, 185, 247, 517):
    full_setup(mtu)
refusals()
offline()
print("setup_e2e:", "FAILED" if failures else "ok", f"({len(failures)} failures)")
sys.exit(1 if failures else 0)

#!/usr/bin/env python3
"""Build small captures with invented traffic and check which Suricata rules fire.

    sudo python3 detections/tests/run_suricata.py        needs Suricata; no network, no real capture

Addresses are documentation ranges. Nothing is sent: the packets are only written to files.
"""
import json
import random
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

RULES = Path(__file__).resolve().parents[1] / "suricata" / "local.rules"
PC, SERVER = bytes([10, 0, 0, 5]), bytes([203, 0, 113, 9])
random.seed(4)


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


def write_pcap(path, flows):
    """flows: [(server port, [(0 = PC speaks / 1 = server speaks, bytes), ...]), ...]"""
    clock = 1798000000.0
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for number, (port, messages) in enumerate(flows):
            seq = [1000, 5000]

            def packet(side, flags, data=b""):
                nonlocal clock
                src, dst = (PC, SERVER) if side == 0 else (SERVER, PC)
                ports = (40000 + number, port) if side == 0 else (port, 40000 + number)
                tcp = struct.pack("!HHIIBBHHH", *ports, seq[side], seq[1 - side] if flags & 16 else 0, 80, flags, 64000, 0, 0)
                tcp = tcp[:16] + struct.pack("!H", checksum(src + dst + struct.pack("!BBH", 0, 6, len(tcp) + len(data)) + tcp + data)) + tcp[18:]
                ip = struct.pack("!BBHHHBBH4s4s", 69, 0, 20 + len(tcp) + len(data), 1, 0, 64, 6, 0, src, dst)
                ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
                raw = ip + tcp + data
                clock += 0.05
                out.write(struct.pack("<IIII", int(clock), int(clock % 1 * 1e6), len(raw), len(raw)) + raw)
                seq[side] += len(data) + (1 if flags & 3 else 0)

            packet(0, 2), packet(1, 18), packet(0, 16)
            for side, message in messages:
                for i in range(0, len(message), 1200):
                    packet(side, 24, message[i:i + 1200])
                packet(1 - side, 16)
            packet(0, 17), packet(1, 17), packet(0, 16)


def noise(n):
    return bytes(random.randrange(256) for _ in range(n))


def request(uri, method="GET", body=b""):
    return [(0, f"{method} {uri} HTTP/1.1\r\nHost: c2.example\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body),
            (1, b"HTTP/1.1 204 No Content\r\n\r\n")]


TOKEN = "ab12" * 16
UNKNOWN = [(0, noise(300)), (1, noise(3000)), (0, noise(200)), (1, noise(2000))]
CLIENT_HELLO = bytes.fromhex("0303") + noise(32) + b"\0" + bytes.fromhex("0002130101000000")
TLS = [(0, b"\x16\x03\x01" + struct.pack("!H", len(CLIENT_HELLO) + 4) + b"\x01\0" + struct.pack("!H", len(CLIENT_HELLO)) + CLIENT_HELLO)]
LUMMA = b"timestamp=1&system=x"
CASES = [
    ("Unknown protocol on 443", [(443, UNKNOWN)], {1004201: 1}),
    ("Unknown protocol on 443, server speaks first", [(443, [(1, noise(400)), *UNKNOWN])], {1004201: 1}),
    ("Plain HTTP on 443", [(443, request("/x"))], {1004202: 1}),
    ("SSH on 443", [(443, [(1, b"SSH-2.0-OpenSSH_9.6\r\n"), (0, b"SSH-2.0-Go\r\n"), (0, noise(300)), (1, noise(300))])], {1004203: 1}),
    ("Normal: TLS on 443", [(443, TLS)], {}),
    ("Normal: HTTP on 80", [(80, request("/index.html"))], {}),
    ("Backdoor path", [(80, request(f"/k/b3m&{TOKEN}"))], {1004101: 1}),
    ("Backdoor path in capitals", [(80, request(f"/K/B3M&{TOKEN.upper()}"))], {1004101: 1}),
    ("Backdoor path, 30 requests: one alert", [(80, request(f"/k/b3m&{TOKEN}"))] * 30, {1004101: 1}),
    ("Normal: 63-character token", [(80, request(f"/k/b3m&{TOKEN[:-1]}"))], {}),
    ("Lumma fingerprint upload", [(80, request("/api/set_agent?id=1&agent=Chrome&act=log", "POST", LUMMA))], {1004001: 1}),
    ("Lumma upload, parameters in another order", [(80, request("/api/set_agent?act=log&id=1&agent=Chrome", "POST", LUMMA))], {1004001: 1}),
    ("Normal: same path with GET", [(80, request("/api/set_agent?id=1&agent=Chrome&act=log"))], {}),
]


def main():
    failed = 0
    for name, flows, want in CASES:
        with tempfile.TemporaryDirectory() as tmp:
            write_pcap(f"{tmp}/test.pcap", flows)
            run = subprocess.run(["suricata", "-r", f"{tmp}/test.pcap", "-S", str(RULES), "-l", tmp, "-c", "/etc/suricata/suricata.yaml"],
                                 capture_output=True, text=True)
            if run.returncode or "error parsing signature" in run.stdout + run.stderr:
                sys.exit(run.stdout + run.stderr)
            events = [json.loads(line) for line in Path(tmp, "eve.json").read_text().splitlines()]
        got = dict(Counter(e["alert"]["signature_id"] for e in events if e["event_type"] == "alert"))
        failed += got != want
        print("PASS" if got == want else "FAIL", name, "->", got or "silent", "" if got == want else f"(want {want})")
    print(f"{len(CASES) - failed}/{len(CASES)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

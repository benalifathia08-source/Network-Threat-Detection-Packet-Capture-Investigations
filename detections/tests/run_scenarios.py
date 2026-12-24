#!/usr/bin/env python3
"""Attack variants and normal traffic for the Wazuh rules, replayed through the real rule engine.

    sudo python3 detections/tests/run_scenarios.py       on the Wazuh server, takes seconds

Each scenario lists how often each rule must fire. Every other case detection must stay silent.
Uses a separate wazuh-logtest session: no alert is stored. Addresses are documentation ranges.
"""
import json
import socket
import struct
import sys
from collections import Counter

SOCK = "/var/ossec/queue/sockets/logtest"
DETECTIONS = {"100801", "100803", "100804", "100806", "100821", "100822", "100824", "100840", "100842", "100844", "100845"}
POWERSHELL = "Mozilla/5.0 (Windows NT; Windows NT 10.0) WindowsPowerShell/5.1"


def http(n=1, src="10.0.0.5", host="c2.example", ua="Mozilla/5.0", status=204, **more):
    return [{"log": "http", "id.orig_h": src, "id.resp_h": "203.0.113.20", "method": "GET", "host": host, "uri": "/x",
             "status_code": status, "user_agent": ua, "request_body_len": 0, **more}] * n


def program(ua, host="files.example"):
    return http(ua=ua, host=host, status=200, uri="/a.exe", resp_mime_types=["application/x-dosexec"])


def dns(name, n=1, src="10.0.0.5", kind="A"):
    return [{"log": "dns", "id.orig_h": src, "query": name, "qtype_name": kind, "rcode_name": "NXDOMAIN"}] * n


def conn(sent, received, port=443, proto="tcp", dst="203.0.113.9", n=1):
    return [{"log": "conn", "id.orig_h": "10.0.0.5", "id.resp_h": dst, "id.resp_p": port, "proto": proto,
             "orig_bytes": sent, "resp_bytes": received}] * n


def lsa(src, n):
    return [{"log": "dce_rpc", "id.orig_h": src, "operation": "LsarLookupNames4"}] * n


def pcs(count):
    return [f"10.0.0.{i}" for i in range(10, 10 + count)]


SCENARIOS = [
    ("Beacon with empty replies", http(25), {"100821": 1}),
    ("Same beacon made with curl", http(25, ua="curl/8.21.0"), {"100821": 1}),
    ("Same beacon made with PowerShell", http(25, ua=POWERSHELL), {"100821": 1}),
    ("Beacons of two PCs at the same time", [e for pair in zip(http(25), http(25, src="10.0.0.6", host="c3.example")) for e in pair], {"100821": 2}),
    ("Normal: 25 PCs, one connectivity check each", [e for p in pcs(25) for e in http(src=p, host="check.example")], {}),
    ("Three dead domains on one PC", [e for t in zip(dns("a.example", 12), dns("b.example", 12), dns("c.example", 12)) for e in t], {"100824": 3}),
    ("Normal: 12 PCs ask once for a removed server", [e for p in pcs(12) for e in dns("old.example", src=p)], {}),
    ("Normal: 6 failures, asked as A and AAAA", dns("typo.example", 6) + dns("typo.example", 6, kind="AAAA"), {}),
    ("Normal: Windows asks for wpad 20 times", dns("wpad.corp.example", 20), {}),
    ("Group discovery from two PCs", lsa("10.0.0.5", 110) + lsa("10.0.0.6", 110), {"100803": 2}),
    ("Upload of 1.4 MB on port 443", conn(1420000, 2245), {"100801": 1}),
    ("Same upload on port 8443", conn(1420000, 2245, port=8443), {"100801": 1}),
    ("Same upload over UDP (QUIC)", conn(1420000, 2245, proto="udp"), {"100801": 1}),
    ("Upload of 2.5 MB with 300 KB back", conn(2500000, 300000), {"100804": 1}),
    ("Upload in 6 parts of 150 KB", conn(150000, 2245, n=6), {"100806": 1}),
    ("Normal: one 150 KB upload", conn(150000, 2245), {}),
    ("Normal: 5 MB download", conn(3000, 5000000), {}),
    ("Normal: upload to an inside server, IPv4 and IPv6", conn(1420000, 2245, dst="10.0.0.9") + conn(1420000, 2245, dst="fd00::9"), {}),
    ("Normal: sending a mail with a large attachment", conn(5000000, 4000, port=587), {}),
    ("Large plain-HTTP upload with PUT", http(method="PUT", request_body_len=4447024), {"100822": 1}),
    ("Program download with curl", program("curl/8.21.0"), {"100840": 1}),
    ("Program download with PowerShell", program(POWERSHELL), {"100840": 1}),
    ("Program download with certutil", program("CertUtil URL Agent"), {"100840": 1}),
    ("Program download with Python", program("python-requests/2.32"), {"100840": 1}),
    ("Program from a bare IP, browser user agent", program("Mozilla/5.0", "203.0.113.20:9000"), {"100844": 1}),
    ("Normal: Windows update from a cache addressed by IP", http(ua="Microsoft-Delivery-Optimization/10.1", host="203.0.113.20", status=200,
        uri="/c/msdownload/update/software/defu/x.exe?cacheHostOrigin=au.download.windowsupdate.com", resp_mime_types=["application/x-dosexec"]), {}),
    ("Fake update link from a bare IP", http(ua="Microsoft-Delivery-Optimization/10.1", host="203.0.113.20", status=200,
        uri="/c/msdownload/update/software/defu/x.exe?cacheHostOrigin=evilmicrosoft.com", resp_mime_types=["application/x-dosexec"]), {"100844": 1}),
    ("Program download with BITS", program("Microsoft BITS/7.8"), {"100845": 1}),
    ("Normal: Windows update with BITS", program("Microsoft BITS/7.8", "download.windowsupdate.com"), {}),
    ("Fake update host with BITS", program("Microsoft BITS/7.8", "evilmicrosoft.com"), {"100845": 1}),
    ("Normal: program download with a browser", program("Mozilla/5.0"), {}),
    ("DNS over HTTPS", [{"log": "ssl", "id.orig_h": "10.0.0.5", "id.resp_h": "203.0.113.53", "server_name": "dns.google"}], {"100842": 1}),
]


def call(command, parameters):
    body = json.dumps({"version": 1, "origin": {"name": "tests", "module": "tests"}, "command": command, "parameters": parameters}).encode()
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(SOCK)
        s.sendall(struct.pack("<I", len(body)) + body)
        size = struct.unpack("<I", s.recv(4, socket.MSG_WAITALL))[0]
        return json.loads(s.recv(size, socket.MSG_WAITALL))["data"]


class Session:
    """One test session: the engine remembers earlier events, as it does live."""

    def __init__(self):
        self.token = None

    def rule(self, event):
        log = event["log"]
        line = {"nsm": {"sensor": "zeek", "log": log}, **{k: v for k, v in event.items() if k != "log"}}
        data = call("log_processing", {"event": json.dumps(line), "log_format": "json", "location": f"/var/log/nsm/cases/test/zeek/{log}.log",
                                       **({"token": self.token} if self.token else {})})
        self.token = data["token"]
        return data["output"].get("rule", {})

    def close(self):
        if self.token:
            call("remove_session", {"token": self.token})


def main():
    failed = 0
    for name, events, want in SCENARIOS:
        session = Session()
        fired = Counter(session.rule(e).get("id") for e in events)
        session.close()
        got = {r: n for r, n in fired.items() if r in DETECTIONS}
        failed += got != want
        print("PASS" if got == want else "FAIL", name, "->", got or "silent", "" if got == want else f"(want {want})")
    print(f"{len(SCENARIOS) - failed}/{len(SCENARIOS)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

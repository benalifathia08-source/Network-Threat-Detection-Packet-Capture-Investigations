#!/usr/bin/env python3
"""Replay the Zeek logs of one analysis run through the Wazuh rules at the REAL speed of the capture.

    tar c -C /var/log/nsm/latest/case-2/zeek . | ssh <wazuh server> 'mkdir run && tar x -C run'
    sudo python3 detections/tests/replay_run.py run [--fast]

The counting rules use the clock. A replay faster than the attack can make a rule fire that would
stay silent in real life. That happened with rule 100824, so results are taken at real speed.
--fast sends everything at once, to compare. Prints one JSON object: how often each rule fired.
"""
import json
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_scenarios import DETECTIONS, Session

SHIPPED = {"conn", "dns", "http", "ssl", "files", "kerberos", "dce_rpc", "dhcp", "software", "notice"}


def load(folder):
    events = []
    for path in sorted(Path(folder).glob("*.log")):
        if path.stem not in SHIPPED:
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            e = json.loads(line)
            when = datetime.fromisoformat(e["ts"].replace("Z", "+00:00")).timestamp()
            if path.stem == "conn":
                when += e.get("duration") or 0   # Zeek writes a connection when it ends
            events.append((when, {"log": path.stem, **e}))
    return sorted(events, key=lambda x: x[0])


def main():
    fast = "--fast" in sys.argv
    events = load(sys.argv[1])
    session, fired, texts = Session(), Counter(), defaultdict(Counter)
    began, first, late = time.time(), events[0][0], 0
    for when, event in events:
        if not fast:
            wait = began + when - first - time.time()
            if wait > 0:
                time.sleep(wait)
            late = max(late, -wait)
        rule = session.rule(event)
        fired[rule.get("id")] += 1
        if rule.get("id") in DETECTIONS:
            texts[rule["id"]][rule["description"]] += 1
    session.close()
    print(json.dumps({"events": len(events), "minutes": round((events[-1][0] - first) / 60, 1), "speed": "fast" if fast else "real",
                      "max_delay_s": round(late, 1), "detections": {r: fired[r] for r in sorted(DETECTIONS) if fired[r]},
                      "alerts": texts, "all_rules": dict(fired)}, indent=1))


if __name__ == "__main__":
    main()

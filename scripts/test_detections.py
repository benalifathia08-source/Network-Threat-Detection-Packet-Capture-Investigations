#!/usr/bin/env python3
"""Detection tests on real captures: does every rule fire where it must, and stay silent elsewhere?

    python -I scripts/test_detections.py                      the captures in detections/tests/expected.json
    python -I scripts/test_detections.py --real               same, at the real speed of the attack (about 40 min)
    python -I scripts/test_detections.py unseen-1 unseen-2    other captures: prints what fired, no pass or fail

Run on the laptop, in the repo folder. Can be repeated at any time:
  - Suricata reads the stored captures again with the custom rules only (sandbox, tools VM);
  - the Zeek logs of the newest analysis run go through the installed Wazuh rules (wazuh-logtest).
The first version counted alerts in Wazuh's alert file of the day, so it failed on any later day.
"""
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SSH = r"C:\Windows\System32\OpenSSH\ssh.exe"
TOOLS, WAZUH = "fathia@192.168.145.20", "fathia@192.168.145.128"


def ssh(host, command, data=None):
    run = subprocess.run([SSH, "-o", "BatchMode=yes", "-o", "ServerAliveInterval=30", host, command], input=data or b"", capture_output=True)
    if run.returncode:
        sys.exit(f"{host}: {run.stderr.decode(errors='replace')}")
    return run.stdout


def main():
    args = [a for a in sys.argv[1:] if a != "--real"]
    speed = "" if "--real" in sys.argv else "--fast"
    spec = json.loads((ROOT / "detections/tests/expected.json").read_text(encoding="utf-8"))
    captures = args or spec["captures"]

    files = subprocess.run(["tar", "cf", "-", "detections", "tools-vm"], cwd=ROOT, capture_output=True, check=True).stdout
    for host in (TOOLS, WAZUH):
        ssh(host, "sudo rm -rf ~/ntd-test && mkdir -p ~/ntd-test && tar xf - -C ~/ntd-test", files)
    if ssh(WAZUH, "sudo cat /var/ossec/etc/rules/ntd_rules.xml") != (ROOT / "detections/wazuh/nsm_rules.xml").read_bytes():
        sys.exit("the Wazuh server runs other rules than this folder: bash scripts/deploy.sh wazuh")

    counts = {}
    for line in ssh(TOOLS, f"cd ~/ntd-test && sudo bash tools-vm/count_own_rules.sh detections/suricata/local.rules {' '.join(captures)}").splitlines():
        counts.update(json.loads(line))
    counts = {c: {f"suricata:{sid}": n for sid, n in fired.items()} for c, fired in counts.items()}

    def replay(capture):
        logs = ssh(TOOLS, f"tar chf - -C /var/log/nsm/latest/{capture}/zeek .")
        ssh(WAZUH, f"mkdir -p ~/ntd-test/{capture} && tar xf - -C ~/ntd-test/{capture}", logs)
        return json.loads(ssh(WAZUH, f"cd ~/ntd-test && sudo python3 -B detections/tests/replay_run.py {capture} {speed}"))

    with ThreadPoolExecutor(len(captures) if not speed else 3) as pool:
        for capture, result in zip(captures, pool.map(replay, captures)):
            counts[capture].update({f"wazuh:{rid}": n for rid, n in result["all_rules"].items()})
    for host in (TOOLS, WAZUH):
        ssh(host, "sudo rm -rf ~/ntd-test")

    print("| Rule | Detects | " + " | ".join(captures) + (" |" if args else " | Result |"))
    print("|---|---|" + "---|" * (len(captures) + (not args)))
    failed = 0
    for r in spec["rules"]:
        got = {c: counts[c].get(r["rule"], 0) for c in captures}
        ok = all(got[c] == r["fire"].get(c, 0) for c in captures)
        cells = [str(got[c]) + ("" if args or got[c] == r["fire"].get(c, 0) else f" (want {r['fire'].get(c, 0)})") for c in captures]
        failed += not ok
        print(f"| `{r['rule']}` | {r['name']} | " + " | ".join(cells) + (" |" if args else f" | {'PASS' if ok else 'FAIL'} |"))
    if args:
        return 0
    print(f"\n{len(spec['rules']) - failed}/{len(spec['rules'])} rules pass, {'real' if not speed else 'fast'} speed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

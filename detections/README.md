# Detections

Rules written from the three investigations. Every rule has a test, and a rule without a passing test is not finished.

## Layout

| Path | Contents |
|---|---|
| `suricata/local.rules` | Custom Suricata rules, SIDs **1004001–1004999** |
| `wazuh/nsm_rules.xml` | Custom Wazuh rules on Zeek and Suricata JSON, IDs **100800–100899** |
| `tests/wazuh_pipeline_fixtures.jsonl` + `tests/wazuh_pipeline_expected.txt` | Sample events for the pipeline rules (100860–100880) and the case 1 rules (100801, 100802), including look-alikes that must NOT match, and the rule each must match. Run on the Wazuh server: `sudo python3 ~/ntd/logtest.py ~/ntd/wazuh_pipeline_fixtures.jsonl --expect ~/ntd/wazuh_pipeline_expected.txt` (31/31 on 2026-12-24) |
| `tests/run_scenarios.py` | 32 attack variants and normal situations for the Wazuh rules, run on the Wazuh server |
| `tests/run_suricata.py` | 13 small invented captures for the Suricata rules |
| `tests/replay_run.py` | Replays the Zeek logs of one run through the Wazuh rules at the real speed of the capture |
| `tests/expected.json` | For each case rule: how often it must fire and that it stays silent on every other capture. Run from the laptop: `python -I scripts/test_detections.py` (prints the Markdown table used in the reports and README) |

ID blocks: 1004001–1004099 and 100800–100819 for case 1, 1004100–1004199 and 100820–100839 for case 2, 1004200–1004299 and 100840–100859 for case 3. 100860–100899 is for pipeline rules (for example "case processed").

## Rule conventions

- `msg` starts with `FTOU7 NTD` and names the behaviour, not just the family: `FTOU7 NTD Lumma-style C2 POST to /api with short random body`.
- Every Suricata rule has `classtype`, `sid`, `rev` and a `metadata: case <n>, created <date>, author ftou7` field.
- Prefer behaviour (URL pattern, user agent, TLS details, interval) over a single IP or domain. A rule on a single indicator is allowed only with a comment that says so and why.
- A header comment above each rule explains: what it detects, why, and what could cause a false alarm.

## Tests

For each rule:

1. **True positive:** run Suricata (or replay the Zeek JSON through `wazuh-logtest`) on the case capture. The rule must fire exactly the expected number of times.
2. **False positive:** run the same on the clean baseline capture made on the tools VM. The rule must not fire.
3. **Syntax:** `suricata -T` loads the rules with no errors; Wazuh accepts the XML (`wazuh-logtest` and a manager restart without errors).

The test script prints a table that goes into the README unchanged.

## Current rules

`python -I scripts/test_detections.py`, 2026-12-24: **17/17 pass** (11 case rules, 6 variant rules), exact counts, 0 hits on every other capture.

| Rule | Detects | Clean baseline | Case 1 | Case 2 | Case 3 | Result |
|---|---|---|---|---|---|---|
| Suricata 1004001 | Lumma-style browser fingerprint upload (`POST /api/set_agent?…act=log`) | 0 | **2** | 0 | 0 | PASS |
| Wazuh 100801 | Upload-heavy session to an outside host (≥ 200 KB out, < 100 KB back, any port except 80 and mail) | 0 | **3** | 0 | 0 | PASS |
| Wazuh 100803 | 100 LSA name lookups from one PC in 10 s (group discovery) | 0 | **7** | 0 | 0 | PASS |
| Suricata 1004101 | Backdoor C2 path: random path + `&` + 64-hex token | 0 | 0 | **10** | 0 | PASS |
| Wazuh 100822 | Plain-HTTP POST or PUT ≥ 1 MB to an outside host | 0 | 0 | **1** | 0 | PASS |
| Wazuh 100821 | One PC gets 20 empty (204) replies from one server in 5 min (beacon) | 0 | 0 | **2** | 0 | PASS |
| Wazuh 100824 | One PC fails 10 times on the same name in 15 min (dead fallback C2) | 0 | 0 | **3** | 0 | PASS |
| Suricata 1004201 | Unrecognised protocol on TCP 443 | 0 | 0 | 0 | **1** | PASS |
| Wazuh 100840 | Command-line tool or script downloads a Windows program | 0 | 0 | 0 | **1** | PASS |
| Wazuh 100841 | Command-line HTTP request (visibility) | 0 | 0 | 0 | **2** | PASS |
| Wazuh 100842 | DNS-over-HTTPS from a client | 0 | 0 | 0 | **1** | PASS |

Variant rules, not present in the three cases and tested with invented traffic: Wazuh 100804 (≥ 2 MB out, < 1 MB back), 100806 (upload in parts), 100844 (Windows program from a bare IP; 100846 is its exception for Windows Update caches), 100845 (Windows program through BITS); Suricata 1004202 (plain HTTP on 443), 1004203 (SSH on 443).

Pipeline and visibility rules (not case detections): 100860 (my Suricata SIDs at level 10), 100870–100876 (Zeek events searchable in Wazuh), 100880 (a Windows program seen in Zeek, T1105).

**Which rule wins in Wazuh:** each event ends with one rule, and sibling rules are tried from the highest level down. 100822 (large upload, level 8) therefore wins over 100820 (empty reply, level 3) for the 4.4 MB upload that was answered with a 204.

On five unseen infections, the frozen rules caught 3 with 1 false alarm: see the [README](../README.md#on-five-infections-the-rules-had-never-seen).

## Lessons (Wazuh)

- **Frequency rules don't count level-0 matches.** 100803 never fired while its parent 100802 was level 0; at level 1 it works. Level 1 stays below the alert log level, so nothing floods the dashboard.
- **Numbers can only be compared with regex.** 100801 uses PCRE2 patterns such as `^([2-9]\d{5}|\d{7,})$` (≥ 200,000) on Zeek's byte counts, and `negate="yes"` to exclude private address ranges.
- **The `ignore` timer is per rule, not per PC or name.** After 100824 fired for one dead domain, the others stayed silent for 5 minutes. The rules no longer use it.
- **A group count only sees rules written above it.** `if_matched_group` connects to rules already read, so 100821 stands at the end of the file.
- **Wazuh only warns about a broken rule** and skips it, then reports success. `install_rules.sh` reads the warnings and rolls back.
- **Use documentation addresses in test data.** The fixtures use 203.0.113.0/24 (RFC 5737), not the real attacker IPs, so the repository holds no live indicators.
- **Test data written through a Bash heredoc loses backslashes** (`\\pipe` became `\pipe`, invalid JSON). Write fixtures with Python.

#!/usr/bin/env bash
# count_own_rules.sh <rules file> <case-id>...
# Runs Suricata with ONLY the custom rules on stored captures, in the sandbox, and prints one JSON
# line per case: {"case-1": {"1004001": 2}}. Keeps nothing.
set -euo pipefail
source "$(cd "$(dirname "$0")" && pwd)/lib_sandbox.sh"
need_root
RULES=/usr/local/share/ntd/test.rules
install -D -m 0644 "${1:?usage: count_own_rules.sh <rules file> <case-id>...}" $RULES
shift
for CASE in "$@"; do
    check_case_id "$CASE"
    OUT=$(mktemp -d /var/log/nsm/.count-XXXXXX)
    chown nsm:nsm "$OUT"
    sandbox_run "$OUT" "$OUT" /usr/bin/suricata -c /etc/suricata/suricata.yaml -r "$(case_pcap "$CASE")" -k none \
        -S $RULES -l "$OUT" --set unix-command.enabled=no > "$OUT/console.txt" 2>&1 || { cat "$OUT/console.txt" >&2; exit 1; }
    jq -s -c --arg case "$CASE" '{($case): (map(select(.event_type=="alert").alert.signature_id | tostring) | group_by(.) | map({(.[0]): length}) | add // {})}' "$OUT/eve.json"
    rm -rf "$OUT"
done
rm -f $RULES

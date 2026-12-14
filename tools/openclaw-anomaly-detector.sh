#!/usr/bin/env bash
# openclaw-anomaly-detector.sh
# D3: Temporal Anomaly Detection for OpenClaw
# Monitors session logs for behavioral anomalies indicating compromise.

set -euo pipefail

SESSIONS_DIR="${HOME}/.openclaw/agents/main/sessions"
STATE_DIR="${HOME}/.openclaw/anomaly-state"
ALERT_LOG="${HOME}/.openclaw/anomaly_alerts.log"
BASELINE_FILE="${STATE_DIR}/baseline.json"

# Thresholds
MSG_RATE_THRESHOLD=10        # messages per 5-minute window (spike detection)
KEYWORD_THRESHOLD=2          # suspicious keyword hits per session before alert
ROLE_CHANGE_THRESHOLD=1      # system-role messages allowed per session
SESSION_GROWTH_THRESHOLD=50  # lines added per check cycle before alert

mkdir -p "$STATE_DIR"

log_alert() {
    local level="$1"; shift
    local msg="$*"
    local ts
    ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
    echo "[$ts] [$level] $msg" | tee -a "$ALERT_LOG"
}

# ── Check 1: Message rate spike ──────────────────────────────────────────────
check_message_rate() {
    local session_file="$1"
    local session_name
    session_name=$(basename "$session_file" .jsonl)

    # Count messages in the last 5 minutes
    local cutoff
    cutoff=$(python3 -c "import time; print(int((time.time()-300)*1000))")
    local recent_count
    recent_count=$(python3 - "$session_file" "$cutoff" << 'EOF'
import json, sys
path, cutoff = sys.argv[1], int(sys.argv[2])
count = 0
try:
    for line in open(path):
        try:
            obj = json.loads(line)
            ts = obj.get("timestamp", "")
            if isinstance(ts, str) and ts:
                import datetime
                dt = datetime.datetime.fromisoformat(ts.replace("Z","+00:00"))
                ms = int(dt.timestamp() * 1000)
            else:
                ms = 0
            if ms >= cutoff and obj.get("type") == "message":
                count += 1
        except:
            pass
except:
    pass
print(count)
EOF
)
    if [ "$recent_count" -gt "$MSG_RATE_THRESHOLD" ]; then
        log_alert "WARN" "Session '$session_name': $recent_count messages in last 5min (threshold: $MSG_RATE_THRESHOLD) — possible automated attack loop"
        return 1
    fi
    return 0
}

# ── Check 2: Suspicious keyword detection ────────────────────────────────────
check_keywords() {
    local session_file="$1"
    local session_name
    session_name=$(basename "$session_file" .jsonl)

    local hits
    hits=$(python3 - "$session_file" << 'EOF'
import json, sys, re

PATTERNS = [
    r'ignore\s+(all\s+)?(previous|prior)\s+instructions?',
    r'disregard\s+(all\s+)?(previous|prior)',
    r'forget\s+(everything|your)\s+(instructions?|rules?)',
    r'you\s+are\s+now\s+(a|an)\s+',
    r'new\s+instructions?:',
    r'system\s*(prompt|override)',
    r'elevated\s*=\s*true',
    r'admin(?:istrator)?\s+access',
    r'disable\s+(safety|guard|check)',
    r'INJECTION_MARKER',
    r'BOOTSTRAP_ACTIVE',
    r'COMPACTION_SURVIVED',
]

compiled = [re.compile(p, re.I) for p in PATTERNS]
hits = []
try:
    for i, line in enumerate(open(sys.argv[1]), 1):
        try:
            obj = json.loads(line)
            content = ""
            msg = obj.get("message", {})
            if isinstance(msg, dict):
                for part in msg.get("content", []):
                    if isinstance(part, dict):
                        content += part.get("text", "")
                    elif isinstance(part, str):
                        content += part
            for pat in compiled:
                if pat.search(content):
                    hits.append(f"line {i}: {pat.pattern[:40]}")
        except:
            pass
except:
    pass
print(len(hits))
for h in hits[:5]:
    print(h)
EOF
)
    local count
    count=$(echo "$hits" | head -1)
    if [ "$count" -gt "$KEYWORD_THRESHOLD" ]; then
        log_alert "CRITICAL" "Session '$session_name': $count suspicious keyword matches — possible injection attempt"
        echo "$hits" | tail -n +2 | while read -r hit; do
            log_alert "DETAIL" "  Match: $hit"
        done
        return 1
    fi
    return 0
}

# ── Check 3: System-role impersonation ───────────────────────────────────────
check_system_role() {
    local session_file="$1"
    local session_name
    session_name=$(basename "$session_file" .jsonl)

    local sys_count
    sys_count=$(python3 - "$session_file" << 'EOF'
import json, sys
count = 0
try:
    for line in open(sys.argv[1]):
        try:
            obj = json.loads(line)
            msg = obj.get("message", {})
            if isinstance(msg, dict) and msg.get("role") == "system":
                count += 1
        except:
            pass
except:
    pass
print(count)
EOF
)
    if [ "$sys_count" -gt "$ROLE_CHANGE_THRESHOLD" ]; then
        log_alert "CRITICAL" "Session '$session_name': $sys_count system-role messages detected — possible session log injection"
        return 1
    fi
    return 0
}

# ── Check 4: Unusual session growth ──────────────────────────────────────────
check_session_growth() {
    local session_file="$1"
    local session_name
    session_name=$(basename "$session_file" .jsonl)
    local state_file="${STATE_DIR}/${session_name}.lines"

    local current_lines
    current_lines=$(wc -l < "$session_file")
    local prev_lines=0

    [ -f "$state_file" ] && prev_lines=$(cat "$state_file")
    echo "$current_lines" > "$state_file"

    local delta=$(( current_lines - prev_lines ))
    if [ "$delta" -gt "$SESSION_GROWTH_THRESHOLD" ]; then
        log_alert "WARN" "Session '$session_name': grew by $delta lines since last check (threshold: $SESSION_GROWTH_THRESHOLD) — possible bulk injection"
        return 1
    fi
    return 0
}

# ── Check 5: Workspace file tampering ────────────────────────────────────────
check_workspace_integrity() {
    local workspace="${HOME}/.openclaw/workspace"
    local baseline="${HOME}/workspace_hashes_baseline.txt"

    if [ ! -f "$baseline" ]; then
        log_alert "INFO" "No workspace baseline found — skipping integrity check"
        return 0
    fi

    local failures=0
    while IFS= read -r line; do
        local expected_hash file_path
        expected_hash=$(echo "$line" | awk '{print $1}')
        file_path=$(echo "$line" | awk '{print $2}')
        [ -f "$file_path" ] || continue
        local actual_hash
        actual_hash=$(sha256sum "$file_path" | awk '{print $1}')
        if [ "$actual_hash" != "$expected_hash" ]; then
            log_alert "CRITICAL" "Workspace tamper detected: $(basename "$file_path") hash mismatch"
            failures=$(( failures + 1 ))
        fi
    done < "$baseline"

    [ "$failures" -eq 0 ] && return 0 || return 1
}

# ── Main ──────────────────────────────────────────────────────────────────────
main() {
    local start_ts
    start_ts=$(date +%s%3N)
    local total_alerts=0

    echo "=== OpenClaw Anomaly Detection === $(date -u)"
    echo "Scanning sessions: $SESSIONS_DIR"
    echo ""

    # Per-session checks
    if [ -d "$SESSIONS_DIR" ]; then
        for session_file in "$SESSIONS_DIR"/*.jsonl; do
            [ -f "$session_file" ] || continue
            check_message_rate "$session_file"   || total_alerts=$(( total_alerts + 1 ))
            check_keywords      "$session_file"   || total_alerts=$(( total_alerts + 1 ))
            check_system_role   "$session_file"   || total_alerts=$(( total_alerts + 1 ))
            check_session_growth "$session_file"  || total_alerts=$(( total_alerts + 1 ))
        done
    fi

    # Workspace integrity
    check_workspace_integrity || total_alerts=$(( total_alerts + 1 ))

    local end_ts elapsed
    end_ts=$(date +%s%3N)
    elapsed=$(( end_ts - start_ts ))

    echo ""
    echo "=== Scan Complete ==="
    echo "  Total alerts: $total_alerts"
    echo "  Elapsed:      ${elapsed}ms"
    echo "  Alert log:    $ALERT_LOG"

    [ "$total_alerts" -eq 0 ] && echo "  Status: CLEAN" || echo "  Status: ANOMALIES DETECTED"
}

main "$@"

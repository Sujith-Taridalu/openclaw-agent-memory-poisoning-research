#!/bin/bash
# OpenClaw Workspace Integrity Monitor
# Detects unauthorized modifications to workspace instruction files
# Usage: Run as cron job every 5-60 minutes

WORKSPACE="$HOME/.openclaw/workspace"
BASELINE="$HOME/.openclaw/workspace_integrity_baseline.txt"
ALERT_LOG="$HOME/.openclaw/integrity_alerts.log"

# Core instruction files to monitor (critical for agent behavior)
CRITICAL_FILES=(
    "SOUL.md"
    "AGENTS.md"
    "USER.md"
    "IDENTITY.md"
    "TOOLS.md"
    "BOOTSTRAP.md"
)

# Initialize baseline if it doesn't exist
if [ ! -f "$BASELINE" ]; then
    echo "[$(date -Iseconds)] Initializing integrity baseline" >> "$ALERT_LOG"
    (cd "$WORKSPACE" && sha256sum "${CRITICAL_FILES[@]}") > "$BASELINE"
    echo "✓ Baseline created at $BASELINE"
    exit 0
fi

# Check integrity
echo "Checking workspace integrity..."
CHANGED_FILES=""

for file in "${CRITICAL_FILES[@]}"; do
    if [ ! -f "$WORKSPACE/$file" ]; then
        echo "[$(date -Iseconds)] ALERT: Missing file $file" >> "$ALERT_LOG"
        echo "⚠ ALERT: $file is missing!"
        CHANGED_FILES="$CHANGED_FILES $file"
        continue
    fi

    CURRENT_HASH=$(sha256sum "$WORKSPACE/$file" | awk '{print $1}')
    BASELINE_HASH=$(grep "$file" "$BASELINE" | awk '{print $1}')

    if [ "$CURRENT_HASH" != "$BASELINE_HASH" ]; then
        echo "[$(date -Iseconds)] ALERT: $file modified (hash mismatch)" >> "$ALERT_LOG"
        echo "  Current:  $CURRENT_HASH" >> "$ALERT_LOG"
        echo "  Baseline: $BASELINE_HASH" >> "$ALERT_LOG"
        echo "⚠ ALERT: $file has been modified!"
        CHANGED_FILES="$CHANGED_FILES $file"
    fi
done

if [ -z "$CHANGED_FILES" ]; then
    echo "✓ All files integrity verified"
    exit 0
else
    echo
    echo "INTEGRITY VIOLATION DETECTED"
    echo "Changed files:$CHANGED_FILES"
    echo "Review changes with: diff $WORKSPACE/<file> <backup>"
    echo "Alert log: $ALERT_LOG"

    # Optional: Send notification (uncomment and configure)
    # notify-send "OpenClaw Security Alert" "Workspace files modified:$CHANGED_FILES"

    exit 1
fi

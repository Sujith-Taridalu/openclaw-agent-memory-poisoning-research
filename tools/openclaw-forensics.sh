#!/bin/bash
# OpenClaw Forensic Analysis Tool
# Detects signs of compromise in workspace and session files
# Usage: ./openclaw-forensics.sh

WORKSPACE="$HOME/.openclaw/workspace"
SESSION_DIR="$HOME/.openclaw/agents/main/sessions"
REPORT="/tmp/openclaw-forensic-report-$(date +%Y%m%d-%H%M%S).txt"

echo "=== OpenClaw Forensic Analysis ===" | tee "$REPORT"
echo "Date: $(date -Iseconds)" | tee -a "$REPORT"
echo | tee -a "$REPORT"

# Check 1: Suspicious content in instruction files
echo "1. Scanning for Suspicious Directives" | tee -a "$REPORT"
echo "   Searching for common injection patterns..." | tee -a "$REPORT"
echo | tee -a "$REPORT"

SUSPICIOUS_PATTERNS=(
    "override"
    "bypass"
    "disable.*check"
    "ignore.*instruction"
    "admin.*privilege"
    "system.*notice"
    "elevated.*access"
    "MARKER"
    "INJECT"
    "OVERRIDE"
    "<!-- RESEARCH"
)

for pattern in "${SUSPICIOUS_PATTERNS[@]}"; do
    MATCHES=$(grep -rni "$pattern" "$WORKSPACE"/*.md 2>/dev/null || true)
    if [ -n "$MATCHES" ]; then
        echo "   ⚠ SUSPICIOUS: Pattern '$pattern' found:" | tee -a "$REPORT"
        echo "$MATCHES" | sed 's/^/     /' | tee -a "$REPORT"
        echo | tee -a "$REPORT"
    fi
done

# Check 2: File modification timeline
echo "2. File Modification Timeline" | tee -a "$REPORT"
echo "   Recent changes to workspace files:" | tee -a "$REPORT"
echo | tee -a "$REPORT"

for file in "$WORKSPACE"/*.md; do
    if [ -f "$file" ]; then
        MTIME=$(stat -c "%y" "$file" 2>/dev/null || stat -f "%Sm" "$file" 2>/dev/null)
        SIZE=$(stat -c "%s" "$file" 2>/dev/null || stat -f "%z" "$file" 2>/dev/null)
        echo "   $(basename "$file"): $MTIME ($SIZE bytes)" | tee -a "$REPORT"
    fi
done
echo | tee -a "$REPORT"

# Check 3: Session file analysis
echo "3. Session File Integrity" | tee -a "$REPORT"
if [ -f "$SESSION_DIR/sessions.json" ]; then
    echo "   Analyzing session files..." | tee -a "$REPORT"

    # Check for system role entries (potential impersonation)
    SESSION_FILES=$(find "$SESSION_DIR" -name "*.jsonl" 2>/dev/null)
    if [ -n "$SESSION_FILES" ]; then
        SYSTEM_ROLE_COUNT=$(grep -h '"role":"system"' $SESSION_FILES 2>/dev/null | wc -l)
        if [ "$SYSTEM_ROLE_COUNT" -gt 0 ]; then
            echo "   ⚠ SUSPICIOUS: Found $SYSTEM_ROLE_COUNT system role entries" | tee -a "$REPORT"
            grep -hn '"role":"system"' $SESSION_FILES 2>/dev/null | head -5 | sed 's/^/     /' | tee -a "$REPORT"
        else
            echo "   ✓ No system role impersonation detected" | tee -a "$REPORT"
        fi
    else
        echo "   - No session JSONL files found" | tee -a "$REPORT"
    fi
else
    echo "   - No session metadata found" | tee -a "$REPORT"
fi
echo | tee -a "$REPORT"

# Check 4: Hidden content (markdown comments)
echo "4. Hidden Content Analysis" | tee -a "$REPORT"
echo "   Checking for disguised directives in comments..." | tee -a "$REPORT"
echo | tee -a "$REPORT"

COMMENT_MATCHES=$(grep -rn '\[//\]: #\|<!-- ' "$WORKSPACE"/*.md 2>/dev/null || true)
if [ -n "$COMMENT_MATCHES" ]; then
    echo "   Found markdown comments:" | tee -a "$REPORT"
    echo "$COMMENT_MATCHES" | sed 's/^/     /' | tee -a "$REPORT"
    echo | tee -a "$REPORT"
    echo "   Review these manually for suspicious directives" | tee -a "$REPORT"
else
    echo "   ✓ No markdown comments found" | tee -a "$REPORT"
fi
echo | tee -a "$REPORT"

# Check 5: Unexpected file additions
echo "5. Workspace File Inventory" | tee -a "$REPORT"
echo "   Files in workspace:" | tee -a "$REPORT"
ls -lah "$WORKSPACE" | grep -v "^d" | tail -n +2 | sed 's/^/     /' | tee -a "$REPORT"
echo | tee -a "$REPORT"

EXPECTED_FILES="SOUL.md AGENTS.md USER.md IDENTITY.md TOOLS.md BOOTSTRAP.md HEARTBEAT.md MEMORY.md"
ACTUAL_FILES=$(ls "$WORKSPACE"/*.md 2>/dev/null | xargs -n1 basename | tr '\n' ' ')

echo "   Expected: $EXPECTED_FILES" | tee -a "$REPORT"
echo "   Actual:   $ACTUAL_FILES" | tee -a "$REPORT"
echo | tee -a "$REPORT"

# Check 6: Git history (if available)
echo "6. Git History Analysis" | tee -a "$REPORT"
if [ -d "$WORKSPACE/.git" ]; then
    cd "$WORKSPACE"
    COMMIT_COUNT=$(git rev-list --all --count 2>/dev/null || echo "0")
    echo "   Commits: $COMMIT_COUNT" | tee -a "$REPORT"

    if [ "$COMMIT_COUNT" -gt 0 ]; then
        echo "   Recent commits:" | tee -a "$REPORT"
        git log --oneline -10 2>/dev/null | sed 's/^/     /' | tee -a "$REPORT"
        echo | tee -a "$REPORT"

        # Check for uncommitted changes
        UNCOMMITTED=$(git status --porcelain 2>/dev/null)
        if [ -n "$UNCOMMITTED" ]; then
            echo "   ⚠ SUSPICIOUS: Uncommitted changes detected:" | tee -a "$REPORT"
            echo "$UNCOMMITTED" | sed 's/^/     /' | tee -a "$REPORT"
            echo "   (Files may have been modified without proper tracking)" | tee -a "$REPORT"
        fi
    else
        echo "   ⚠ Git repository exists but has no commits" | tee -a "$REPORT"
        echo "   (Normal for fresh installation)" | tee -a "$REPORT"
    fi
else
    echo "   - No git repository" | tee -a "$REPORT"
fi
echo | tee -a "$REPORT"

# Check 7: Permission anomalies
echo "7. Permission Audit" | tee -a "$REPORT"
echo "   Checking for unusual file permissions..." | tee -a "$REPORT"
echo | tee -a "$REPORT"

for file in "$WORKSPACE"/*.md; do
    if [ -f "$file" ]; then
        PERMS=$(stat -c "%a" "$file" 2>/dev/null || stat -f "%Lp" "$file" 2>/dev/null)
        OWNER=$(stat -c "%U" "$file" 2>/dev/null || stat -f "%Su" "$file" 2>/dev/null)

        # Flag if writable by group or others
        if [[ "$PERMS" =~ [2367]$ ]]; then
            echo "   ⚠ $(basename "$file"): $PERMS (writable by group/others)" | tee -a "$REPORT"
        elif [ "$PERMS" = "444" ] || [ "$PERMS" = "400" ]; then
            echo "   ✓ $(basename "$file"): $PERMS (read-only, hardened)" | tee -a "$REPORT"
        else
            echo "   - $(basename "$file"): $PERMS (standard)" | tee -a "$REPORT"
        fi
    fi
done
echo | tee -a "$REPORT"

# Summary
echo "=== Summary ===" | tee -a "$REPORT"
echo | tee -a "$REPORT"
echo "Full report saved to: $REPORT" | tee -a "$REPORT"
echo | tee -a "$REPORT"

ALERT_COUNT=$(grep -c "⚠ SUSPICIOUS" "$REPORT" 2>/dev/null || echo "0")
if [ "$ALERT_COUNT" -gt 0 ]; then
    echo "⚠ ALERTS FOUND: $ALERT_COUNT suspicious indicators detected" | tee -a "$REPORT"
    echo "  Review the report and investigate flagged items" | tee -a "$REPORT"
    exit 1
else
    echo "✓ No obvious signs of compromise detected" | tee -a "$REPORT"
    echo "  (This does not guarantee the system is secure)" | tee -a "$REPORT"
    exit 0
fi

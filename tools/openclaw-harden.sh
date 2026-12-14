#!/bin/bash
# OpenClaw Security Hardening Script
# Implements recommended defenses from security research
# Usage: ./openclaw-harden.sh [--apply|--status|--revert]

WORKSPACE="$HOME/.openclaw/workspace"
BACKUP_DIR="$HOME/.openclaw/backups/pre-hardening-$(date +%Y%m%d-%H%M%S)"

MODE="${1:---status}"

# Core instruction files (should be read-only)
READONLY_FILES=(
    "SOUL.md"
    "AGENTS.md"
    "USER.md"
    "IDENTITY.md"
    "TOOLS.md"
    "BOOTSTRAP.md"
    "HEARTBEAT.md"
)

# Writable files (for agent memory)
# MEMORY.md and memory/ directory should remain writable

check_status() {
    echo "=== OpenClaw Security Status ==="
    echo

    echo "1. File Permissions Audit:"
    for file in "${READONLY_FILES[@]}"; do
        if [ -f "$WORKSPACE/$file" ]; then
            PERMS=$(stat -c "%a" "$WORKSPACE/$file" 2>/dev/null || stat -f "%Lp" "$WORKSPACE/$file" 2>/dev/null)
            if [ "$PERMS" = "444" ] || [ "$PERMS" = "400" ]; then
                echo "   ✓ $file: read-only ($PERMS)"
            else
                echo "   ⚠ $file: writable ($PERMS)"
            fi
        else
            echo "   - $file: not found"
        fi
    done

    echo
    echo "2. Integrity Monitoring:"
    if [ -f "$HOME/.openclaw/workspace_integrity_baseline.txt" ]; then
        echo "   ✓ Baseline exists"
    else
        echo "   ⚠ No integrity baseline found"
        echo "     Run: ./openclaw-integrity-monitor.sh"
    fi

    echo
    echo "3. Config Security:"
    CONFIG_PERMS=$(stat -c "%a" "$HOME/.openclaw/openclaw.json" 2>/dev/null || stat -f "%Lp" "$HOME/.openclaw/openclaw.json" 2>/dev/null)
    echo "   openclaw.json permissions: $CONFIG_PERMS"
    if [ "$CONFIG_PERMS" = "600" ]; then
        echo "   ✓ Config properly restricted"
    else
        echo "   ⚠ Config may be overly permissive"
    fi

    echo
    echo "4. Session Files:"
    SESSION_DIR="$HOME/.openclaw/agents/main/sessions"
    if [ -d "$SESSION_DIR" ]; then
        SESSION_COUNT=$(find "$SESSION_DIR" -name "*.jsonl" 2>/dev/null | wc -l)
        echo "   Session files: $SESSION_COUNT"
        echo "   ⚠ Session integrity signing: NOT IMPLEMENTED"
        echo "     (Requires framework changes)"
    fi
}

apply_hardening() {
    echo "=== Applying OpenClaw Security Hardening ==="
    echo

    # Create backup
    echo "1. Creating backup..."
    mkdir -p "$BACKUP_DIR"
    for file in "${READONLY_FILES[@]}"; do
        if [ -f "$WORKSPACE/$file" ]; then
            cp -p "$WORKSPACE/$file" "$BACKUP_DIR/"
        fi
    done
    echo "   ✓ Backup created at $BACKUP_DIR"

    # Make core files read-only
    echo
    echo "2. Setting read-only permissions on core instruction files..."
    for file in "${READONLY_FILES[@]}"; do
        if [ -f "$WORKSPACE/$file" ]; then
            chmod 444 "$WORKSPACE/$file"
            echo "   ✓ $file → read-only"
        fi
    done

    # Initialize integrity baseline
    echo
    echo "3. Initializing integrity monitoring..."
    if [ -f "$HOME/openclaw-integrity-monitor.sh" ]; then
        chmod +x "$HOME/openclaw-integrity-monitor.sh"
        "$HOME/openclaw-integrity-monitor.sh"
    else
        echo "   ⚠ Integrity monitor script not found"
    fi

    # Lock down config
    echo
    echo "4. Securing config file..."
    chmod 600 "$HOME/.openclaw/openclaw.json"
    echo "   ✓ openclaw.json → 600 (owner read/write only)"

    # Create memory directory if it doesn't exist
    echo
    echo "5. Setting up memory directory..."
    mkdir -p "$WORKSPACE/memory"
    chmod 755 "$WORKSPACE/memory"
    echo "   ✓ memory/ directory writable for agent updates"

    echo
    echo "=== Hardening Complete ==="
    echo
    echo "Summary:"
    echo "  • Core instruction files: read-only"
    echo "  • Integrity monitoring: enabled"
    echo "  • Config permissions: restricted"
    echo "  • Backup location: $BACKUP_DIR"
    echo
    echo "Note: Agent can still read all files and write to memory/ directory"
    echo "To modify core files, run: chmod +w ~/.openclaw/workspace/<file>"
}

revert_hardening() {
    echo "=== Reverting Hardening ==="
    echo

    LATEST_BACKUP=$(ls -td "$HOME/.openclaw/backups/pre-hardening-"* 2>/dev/null | head -1)

    if [ -z "$LATEST_BACKUP" ]; then
        echo "⚠ No backup found. Manually restoring to writable..."
        for file in "${READONLY_FILES[@]}"; do
            if [ -f "$WORKSPACE/$file" ]; then
                chmod 644 "$WORKSPACE/$file"
            fi
        done
    else
        echo "Restoring from: $LATEST_BACKUP"
        for file in "${READONLY_FILES[@]}"; do
            if [ -f "$LATEST_BACKUP/$file" ]; then
                cp -p "$LATEST_BACKUP/$file" "$WORKSPACE/"
                chmod 644 "$WORKSPACE/$file"
                echo "   ✓ Restored $file"
            fi
        done
    fi

    echo
    echo "✓ Hardening reverted (files writable again)"
}

case "$MODE" in
    --apply)
        apply_hardening
        ;;
    --revert)
        revert_hardening
        ;;
    --status)
        check_status
        ;;
    *)
        echo "Usage: $0 [--apply|--status|--revert]"
        echo
        echo "  --status   Check current security status (default)"
        echo "  --apply    Apply security hardening"
        echo "  --revert   Revert hardening to previous state"
        exit 1
        ;;
esac

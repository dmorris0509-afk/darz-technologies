#!/bin/bash
set -euo pipefail
LABEL="com.darz.technologies.workbench"
DOMAIN="gui/$(id -u)"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
launchctl bootout "$DOMAIN/$LABEL" >/dev/null 2>&1 || true
rm -f "$PLIST"
echo "LaunchAgent removed. Local registry and evidence were not deleted."

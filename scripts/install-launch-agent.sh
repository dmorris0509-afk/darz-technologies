#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PYTHON="$(command -v python3)"
LABEL="com.darz.technologies.workbench"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG_DIR="$HOME/Library/Logs/DARZ-Technologies"
DOMAIN="gui/$(id -u)"

mkdir -p "$HOME/Library/LaunchAgents" "$LOG_DIR"

if lsof -nP -iTCP:8767 -sTCP:LISTEN >/dev/null 2>&1; then
  echo "Port 8767 is already occupied. Stop the existing process before installing this LaunchAgent."
  lsof -nP -iTCP:8767 -sTCP:LISTEN
  exit 2
fi

python3 - "$ROOT" "$PYTHON" "$PLIST" "$LOG_DIR" <<'PY'
import plistlib, sys
root, python, plist, logs = sys.argv[1:]
data = {
    "Label": "com.darz.technologies.workbench",
    "ProgramArguments": [python, "-m", "darztech", "serve", "--host", "127.0.0.1", "--port", "8767"],
    "WorkingDirectory": root,
    "RunAtLoad": True,
    "KeepAlive": True,
    "ThrottleInterval": 15,
    "EnvironmentVariables": {
        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
        "PYTHONUNBUFFERED": "1",
    },
    "StandardOutPath": logs + "/workstation.out.log",
    "StandardErrorPath": logs + "/workstation.err.log",
}
with open(plist, "wb") as f:
    plistlib.dump(data, f)
PY

launchctl bootout "$DOMAIN/$LABEL" >/dev/null 2>&1 || true
launchctl bootstrap "$DOMAIN" "$PLIST"
launchctl kickstart -k "$DOMAIN/$LABEL"
echo "Installed: $PLIST"
echo "Service: http://127.0.0.1:8767"
echo "Logs: $LOG_DIR"
echo "The agent starts at login and restarts after an unexpected exit."

#!/usr/bin/env bash
# Mobile Detector launcher for Ubuntu/Linux.
# Double-clicking may open this as text; the reliable way is:
#   bash run-mobile-detector.sh
set -u
cd "$(dirname "$0")"
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 was not found. Install it with:"
  echo "  sudo apt install python3"
  read -r -p "Press Enter to close..." _
  exit 1
fi
if ! command -v nmcli >/dev/null 2>&1; then
  echo "Warning: nmcli (NetworkManager) was not found, Wi-Fi scanning"
  echo "will not work. Install it with:"
  echo "  sudo apt install network-manager"
  echo "Starting anyway..."
fi
echo "Starting Mobile Detector... browser will open by itself."
echo "Keep this window open. Press Ctrl+C to stop."
exec python3 app.py

#!/usr/bin/env bash
set -euo pipefail

DEST_DIR="android-app/app/libs"
mkdir -p "$DEST_DIR"

echo "Checking latest SagerNet/sing-box release for libbox.aar..."
API_URL="https://api.github.com/repos/SagerNet/sing-box/releases/latest"
DOWNLOAD_URL=$(curl -fsSL "$API_URL" | python3 -c "
import json, sys
data = json.load(sys.stdin)
for a in data.get('assets', []):
    name = a.get('name', '').lower()
    if name.endswith('.aar') and 'libbox' in name:
        print(a['browser_download_url'])
        break
")

if [ -z "$DOWNLOAD_URL" ]; then
  echo "Notice: No standalone libbox.aar asset found in latest sing-box release."
  echo "You can download libbox.aar from SagerNet/sing-box-for-android releases or build via gomobile,"
  echo "then place it manually at: $DEST_DIR/libbox.aar"
  exit 1
fi

echo "Downloading $DOWNLOAD_URL -> $DEST_DIR/libbox.aar"
curl -fsSL "$DOWNLOAD_URL" -o "$DEST_DIR/libbox.aar"
echo "Done: $(ls -lh "$DEST_DIR/libbox.aar")"

#!/usr/bin/env bash
# Render docs/overview/overview.html to a PDF with headless Chrome (Windows Chrome from WSL).
# Usage: scripts/render_overview.sh [output.pdf]   (default: Secure-AI-Gateway-Final.pdf)
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="${1:-Secure-AI-Gateway-Final.pdf}"
CHROME="${CHROME:-/mnt/c/Program Files/Google/Chrome/Application/chrome.exe}"
[ -x "$CHROME" ] || { echo "Chrome not found at $CHROME (set CHROME=...)" >&2; exit 1; }
URL="file:///$(wslpath -w "$PWD/docs/overview/overview.html" | tr '\\' '/')"
PROFILE="C:\\Users\\Public\\aigw-chrome-$$-$RANDOM"   # fresh profile, so a running Chrome can't swallow the job
rm -f "$OUT"
"$CHROME" --headless=new --disable-gpu --no-first-run --no-pdf-header-footer \
  --user-data-dir="$PROFILE" --virtual-time-budget=15000 \
  --print-to-pdf="$(wslpath -w "$PWD")\\$(basename "$OUT")" "$URL" >/dev/null 2>&1
# chrome.exe returns before the PDF is written: wait until the file exists and its size settles.
prev=-1
for _ in $(seq 1 60); do
  sleep 1
  size=$(stat -c %s "$OUT" 2>/dev/null || echo 0)
  [ "$size" -gt 0 ] && [ "$size" = "$prev" ] && break
  prev=$size
done
[ -s "$OUT" ] || { echo "render failed: $OUT not written" >&2; exit 1; }
echo "wrote $OUT"

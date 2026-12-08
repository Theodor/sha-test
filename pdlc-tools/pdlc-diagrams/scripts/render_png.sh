#!/usr/bin/env bash
# Render an SVG or HTML diagram to PNG at 2x with headless Chrome.
# usage: render_png.sh <in.svg|in.html> <out.png> [css-width] [css-height]
#   SVG: the size is read from the <svg> element when not given.
#   HTML: the height is measured by Chrome when not given.
#   Browser: $CHROME, else the first of google-chrome, chromium, chromium-browser on PATH.
# 2x comes from zooming the page. If Chrome hangs (exit 124), check the process limit of
# the service or session it runs in: a limit of 1024 tasks once starved headless Chrome.
set -euo pipefail
CHROME=${CHROME:-$(command -v google-chrome || command -v chromium || command -v chromium-browser || true)}
[ -n "$CHROME" ] || { echo "no Chrome or Chromium found: set CHROME, or open the SVG/HTML in a browser" >&2; exit 2; }
in=$(realpath "$1"); out=$(realpath -m "$2")
w=${3:-}; h=${4:-}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [[ "$in" == *.svg ]]; then
  [ -n "$w" ] || w=$(grep -o -m1 'width="[0-9]*"' "$in" | grep -o '[0-9]*')
  [ -n "$h" ] || h=$(grep -o -m1 'height="[0-9]*"' "$in" | grep -o '[0-9]*')
  printf '<!doctype html><html><body style="margin:0"><img src="file://%s" width="%d" height="%d"></body></html>\n' \
    "$in" $((w * 2)) $((h * 2)) > "$tmp/page.html"
else
  w=${w:-1310}
  if [ -z "$h" ]; then  # first pass: let Chrome measure the content height
    sed 's|</body>|<script>document.body.setAttribute("data-h",document.documentElement.scrollHeight)</script></body>|' "$in" > "$tmp/measure.html"
    h=$(timeout 60 "$CHROME" --headless=new --no-sandbox --disable-gpu --user-data-dir="$tmp/profile0" \
          --window-size="$w,800" --dump-dom "file://$tmp/measure.html" 2>/dev/null | grep -o 'data-h="[0-9]*"' | grep -o '[0-9]*' || true)
    h=$(( ${h:-1660} + 40 ))
  fi
  sed 's|</head>|<style>html{zoom:2}</style></head>|' "$in" > "$tmp/page.html"
fi
timeout 90 "$CHROME" --headless=new --no-sandbox --disable-gpu --hide-scrollbars \
  --allow-file-access-from-files --user-data-dir="$tmp/profile" \
  --window-size="$((w * 2)),$((h * 2))" --screenshot="$out" "file://$tmp/page.html" >/dev/null 2>&1
ls -la "$out"

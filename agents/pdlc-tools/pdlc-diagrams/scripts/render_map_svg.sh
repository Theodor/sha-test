#!/usr/bin/env bash
# Export the HTML map as a single vector page using Chrome and Poppler.
# Usage: render_map_svg.sh map.html out.svg [css-width]
set -euo pipefail

browser=${CHROME:-$(command -v google-chrome || command -v chromium || command -v chromium-browser || true)}
if [[ -z "$browser" ]] || ! command -v pdftocairo >/dev/null || ! command -v pdfinfo >/dev/null; then
  echo "render_map_svg: Chrome or Chromium and Poppler tools (pdftocairo and pdfinfo) are required" >&2
  exit 2
fi
input=$(realpath "$1")
output=$(realpath -m "$2")
width=${3:-1310}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
chrome=("$browser" --headless=new --no-sandbox --disable-gpu)

sed 's|</body>|<script>document.body.setAttribute("data-height", document.documentElement.scrollHeight)</script></body>|' \
  "$input" > "$scratch/measure.html"
height=$(timeout 60 "${chrome[@]}" --user-data-dir="$scratch/measure-profile" \
  --window-size="$width,600" --dump-dom "file://$scratch/measure.html" 2>/dev/null \
  | sed -n 's/.*<body data-height="\([0-9][0-9]*\)".*/\1/p')
if [[ ! "$height" =~ ^[0-9]+$ ]]; then
  echo "render_map_svg: could not measure map height" >&2
  exit 1
fi

height=$((height + 8))
sed "s|</head>|<style>@page{size:${width}px ${height}px;margin:0}html{print-color-adjust:exact}</style></head>|" \
  "$input" > "$scratch/print.html"
timeout 90 "${chrome[@]}" --user-data-dir="$scratch/print-profile" --no-pdf-header-footer \
  --print-to-pdf="$scratch/map.pdf" "file://$scratch/print.html" >/dev/null 2>&1
if ! pdfinfo "$scratch/map.pdf" | grep -Eq '^Pages:[[:space:]]+1$'; then
  echo "render_map_svg: expected the map to fit on one page" >&2
  exit 1
fi
pdftocairo -svg "$scratch/map.pdf" "$output"

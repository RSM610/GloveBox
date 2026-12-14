#!/bin/sh
# export.sh - export the codelab to docs/glovebox/ with claat and add the
# Glovebox theme (codelab/theme.css, loaded after Google's stylesheet).
# Run from anywhere; needs claat on PATH (github.com/googlecodelabs/tools).
#
# SPDX-License-Identifier: Apache-2.0
set -eu
cd "$(dirname "$0")/.."

command -v claat > /dev/null 2>&1 || { echo "export.sh: claat not found on PATH" >&2; exit 2; }

claat export -ga "" -o docs codelab/glovebox.md
rmdir docs/glovebox/img 2> /dev/null || true
cp codelab/theme.css docs/glovebox/theme.css
cp codelab/fx.css codelab/fx.js docs/glovebox/

# The tape replay and the real-output players read the saved demo run.
rm -rf docs/glovebox/replay
mkdir -p docs/glovebox/replay/frames
cp evidence/demo-run/transcript.txt evidence/demo-run/gbverify-audit.txt \
   evidence/demo-run/gbverify-tampered.txt docs/glovebox/replay/
cp evidence/demo-run/frames/*.txt docs/glovebox/replay/frames/
cp evidence/release-image/checks.txt docs/glovebox/replay/release-checks.txt

page=docs/glovebox/index.html
sed -e 's#\(<link rel="stylesheet" href="https://storage.googleapis.com/claat-public/codelab-elements.css">\)#\1\n  <link rel="stylesheet" href="theme.css">\n  <link rel="stylesheet" href="fx.css">#' \
    -e 's#<meta name="theme-color" content="[^"]*">#<meta name="theme-color" content="\#0a0e13">#' \
    -e 's#\(<script src="https://storage.googleapis.com/claat-public/codelab-elements.js"></script>\)#\1\n  <script src="fx.js"></script>#' \
    "$page" > "$page.tmp"
mv "$page.tmp" "$page"
grep -q 'href="theme.css"' "$page" || { echo "export.sh: could not add theme.css to $page" >&2; exit 1; }
grep -q 'href="fx.css"' "$page" || { echo "export.sh: could not add fx.css to $page" >&2; exit 1; }
grep -q 'src="fx.js"' "$page" || { echo "export.sh: could not add fx.js to $page" >&2; exit 1; }
echo "export.sh: docs/glovebox/ written, theme and tape effects added"

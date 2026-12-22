#!/usr/bin/env bash
# Writes gui/sample.html, the report of the invented pump station that the page shows.
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
folder="$(mktemp -d)"
OTAUD_REPORTS="$folder" bash "$here/stand_in.sh" -t 203.0.113.45 > "$folder/run.txt"
mv "$folder"/*.html "$here/../gui/sample.html"
rm -r "$folder"

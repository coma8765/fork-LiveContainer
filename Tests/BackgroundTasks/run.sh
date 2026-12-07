#!/bin/bash
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && pwd)"
output="$(mktemp -d)"
trap 'rm -rf "$output"' EXIT
xcrun clang -fobjc-arc -fmodules -framework Foundation -I "$repo/LiveContainer/BackgroundTasks" \
 "$repo/LiveContainer/BackgroundTasks/LCBackgroundRegistry.m" "$repo/Tests/BackgroundTasks/main.m" -o "$output/check"
"$output/check"

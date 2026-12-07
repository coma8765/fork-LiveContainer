#!/bin/bash
set -euo pipefail
repo="$(cd "$(dirname "$0")/../.." && pwd)"
# Pass a booted simulator UUID; this installs only the test harness, not LiveContainer.
device="${1:?Pass a booted iOS Simulator UUID}"
output="$(mktemp -d)"
trap 'rm -rf "$output"' EXIT
app="$output/LCBackgroundTests.app"
mkdir -p "$app"
cat > "$app/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>org.livecontainer.BackgroundTests</string><key>CFBundleExecutable</key><string>LCBackgroundTests</string><key>CFBundlePackageType</key><string>APPL</string><key>CFBundleVersion</key><string>1</string><key>CFBundleShortVersionString</key><string>1</string><key>LSRequiresIPhoneOS</key><true/><key>MinimumOSVersion</key><string>17.0</string><key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array></dict></plist>
PLIST
sdk="$(xcrun --sdk iphonesimulator --show-sdk-path)"
arch="$(uname -m)"
xcrun --sdk iphonesimulator clang -target "$arch-apple-ios17.0-simulator" -isysroot "$sdk" -fobjc-arc -fmodules \
 -framework UIKit -framework Foundation -framework Security -framework BackgroundTasks -framework UserNotifications \
 "$repo/LiveContainer/BackgroundTasks/LCBackgroundRegistry.m" "$repo/Tests/BackgroundTasks/SimulatorHarness.m" -o "$app/LCBackgroundTests"
codesign --force --sign - "$app"
xcrun simctl install "$device" "$app"
xcrun simctl launch --terminate-running-process "$device" org.livecontainer.BackgroundTests
printf 'Harness running; after 65 seconds inspect Documents/result.txt in its data container.\n'

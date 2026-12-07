#!/bin/bash
set -euo pipefail

[[ "$PLATFORM_NAME" == iphonesimulator ]] || exit 0
staging="$TARGET_TEMP_DIR/protected-guest-fixture"
app="$staging/Payload/ProtectedGuest.app"
mkdir -p "$app" "$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH"
xcrun --sdk iphonesimulator clang -target arm64-apple-ios16.0-simulator \
    -isysroot "$SDKROOT" -fobjc-arc -fmodules -fmodules-cache-path="$TARGET_TEMP_DIR/FixtureModules" \
    -framework UIKit -framework Foundation -framework Security \
    -Wl,-headerpad,0x400 -o "$app/ProtectedGuest" "$SRCROOT/LCProtectionTestFixtures/ProtectedGuest.m"
cat > "$app/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>ProtectedGuest</string>
<key>CFBundleIdentifier</key><string>org.livecontainer.test.protected-guest</string>
<key>CFBundleName</key><string>ProtectedGuest</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleShortVersionString</key><string>1.0</string>
</dict></plist>
PLIST
cd "$staging"
/usr/bin/zip -q -r "$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH/ProtectedGuest.ipa" Payload

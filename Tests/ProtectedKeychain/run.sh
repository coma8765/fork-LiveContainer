#!/bin/bash
# Pass a booted simulator UDID to build and run against the iOS Simulator SDK.
set -eu
cd "$(dirname "$0")/../.."
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
mkdir -p "$build/LiveContainerShared"
/usr/bin/openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=LC-Keychain-Test \
    -keyout "$build/fixture.pem" -outform DER -out "$build/fixture.cer" 2>/dev/null
/usr/bin/openssl rsa -in "$build/fixture.pem" -outform DER -out "$build/fixture.key" 2>/dev/null
sdk=macosx
target="$(uname -m)-apple-macos13.0"
if [[ $# -gt 0 ]]; then
    sdk=iphonesimulator
    target="$(uname -m)-apple-ios15.0-simulator"
fi
sdk_path=$(xcrun --sdk "$sdk" --show-sdk-path)
xcrun --sdk "$sdk" swiftc -swift-version 6 -target "$target" -sdk "$sdk_path" -module-cache-path "$build/modules" \
    -module-name LiveContainerShared -emit-objc-header-path "$build/LiveContainerShared/LiveContainerShared-Swift.h" \
    -emit-object -parse-as-library LiveContainer/Tweaks/LCSealedKeychainStore.swift -o "$build/Store.o"
for unit in LiveContainer/Tweaks/LCProtectedKeychain.m Tests/ProtectedKeychain/ProtectedKeychainTests.m; do
    object=$(basename "$unit" .m)
    xcrun --sdk "$sdk" clang -target "$target" -isysroot "$sdk_path" -I"$build" -fobjc-arc -fmodules \
        -fmodules-cache-path="$build/modules" -Wno-incomplete-implementation -c "$unit" -o "$build/$object.o"
done
xcrun --sdk "$sdk" swiftc -target "$target" -sdk "$sdk_path" "$build"/*.o -framework Foundation -framework Security -o "$build/test-keychain"
if [[ $# -gt 0 ]]; then
    xcrun simctl spawn "$1" "$build/test-keychain"
else
    "$build/test-keychain"
fi

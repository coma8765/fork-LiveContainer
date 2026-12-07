#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// The host and LiveProcess reconstruct the same layout from the trusted host home.
NS_INLINE NSURL *LCProtectionRootURL(NSString *hostHome) {
    return [[NSURL fileURLWithPath:hostHome isDirectory:YES] URLByAppendingPathComponent:@"Library/Application Support/LCProtected" isDirectory:YES];
}
NS_INLINE NSURL *LCProtectedDataDirectory(NSURL *root) {
    return [root URLByAppendingPathComponent:@"Data" isDirectory:YES];
}
NS_INLINE NSURL *LCProtectedBindingDirectory(NSURL *root) {
    return [root URLByAppendingPathComponent:@"Bindings" isDirectory:YES];
}
NS_INLINE NSURL *LCProtectedPendingDirectory(NSURL *root) {
    return [root URLByAppendingPathComponent:@"Pending" isDirectory:YES];
}
NS_INLINE NSURL *LCProtectedStagingDirectory(NSURL *root) {
    return [root URLByAppendingPathComponent:@"Staging" isDirectory:YES];
}
NS_INLINE NSURL *LCProtectedApplicationsDirectory(NSURL *root) {
    return [root URLByAppendingPathComponent:@"Applications" isDirectory:YES];
}
NS_INLINE NSURL *LCProtectedHomeURL(NSURL *root, NSString *uuid) {
    return [LCProtectedDataDirectory(root) URLByAppendingPathComponent:uuid isDirectory:YES];
}
NS_INLINE NSURL *LCProtectedBundleURL(NSURL *root, NSString *uuid) {
    return [LCProtectedApplicationsDirectory(root) URLByAppendingPathComponent:[uuid stringByAppendingPathExtension:@"app"] isDirectory:YES];
}
NS_INLINE NSURL *LCProtectedBindingURL(NSURL *root, NSString *uuid) {
    return [LCProtectedBindingDirectory(root) URLByAppendingPathComponent:[uuid stringByAppendingPathExtension:@"plist"]];
}
NS_INLINE NSURL *LCProtectedPendingURL(NSURL *root, NSString *uuid) {
    return [LCProtectedPendingDirectory(root) URLByAppendingPathComponent:[uuid stringByAppendingPathExtension:@"plist"]];
}
NS_INLINE NSURL *LCProtectedSystemDirectory(NSURL *home) {
    return [home URLByAppendingPathComponent:@"SystemData" isDirectory:YES];
}
NS_INLINE NSURL *LCProtectedMarkerURL(NSURL *home) {
    return [LCProtectedSystemDirectory(home) URLByAppendingPathComponent:@"LCProtection.plist"];
}
NS_INLINE NSURL *LCProtectedKeychainURL(NSURL *systemDirectory) {
    return [systemDirectory URLByAppendingPathComponent:@"LCKeychain.lckc"];
}
NS_INLINE NSURL *LCProtectedKeychainLockURL(NSURL *systemDirectory) {
    return [systemDirectory URLByAppendingPathComponent:@"LCKeychain.lock"];
}
NS_INLINE NSURL *LCProtectedKeychainTemporaryURL(NSURL *systemDirectory) {
    return [LCProtectedKeychainURL(systemDirectory) URLByAppendingPathExtension:@"tmp"];
}

NS_ASSUME_NONNULL_END

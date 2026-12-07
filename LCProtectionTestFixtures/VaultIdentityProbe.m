// Run by verify-vault-identities.py in isolated simulator installations.
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>
#import "../LiveContainer/LCProtectionVault.h"
#import "../LiveContainer/Tweaks/LCProtectedKeychain.h"

@interface AppSceneViewController : NSObject
+ (BOOL)prepareLaunchGrantsForApp:(NSString *)app container:(NSString *)uuid userInfo:(NSMutableDictionary *)info scoped:(BOOL *)scoped error:(NSError **)error;
@end

static NSData *digest(NSData *value) {
    unsigned char bytes[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(value.bytes, (CC_LONG)value.length, bytes);
    return [NSData dataWithBytes:bytes length:sizeof(bytes)];
}

static BOOL run(NSString *phase, NSString *uuid, NSError **error) {
    NSString *app = @"IdentityFixture.app";
    NSFileManager *fm = NSFileManager.defaultManager;
    NSURL *documents = [fm URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].firstObject;
    NSURL *support = [fm URLsForDirectory:NSApplicationSupportDirectory inDomains:NSUserDomainMask].firstObject;
    NSURL *bindings = [support URLByAppendingPathComponent:@"LCProtected/Bindings"];
    NSURL *binding = [bindings URLByAppendingPathComponent:[uuid stringByAppendingPathExtension:@"plist"]];
    if ([phase isEqual:@"cleanup"]) {
        if ([fm fileExistsAtPath:binding.path] && ![fm removeItemAtURL:binding error:error]) return NO;
        return [LCProtectionVault deleteTokenForContainer:uuid error:error];
    }
    if ([phase isEqual:@"enroll"]) {
        if (![LCProtectionVault enrollNewContainer:uuid forApp:app group:0 error:error]) return NO;
        if (![fm createDirectoryAtURL:bindings withIntermediateDirectories:YES attributes:nil error:error] ||
            ![@{@"app": app} writeToURL:binding atomically:YES]) return NO;
        NSData *token = [LCProtectionVault launchTokenForContainer:uuid forApp:app error:error];
        if (token.length != 32) return NO;
        if (![digest(token) writeToURL:[documents URLByAppendingPathComponent:@"enrollment.digest"] options:NSDataWritingAtomic error:error]) return NO;
        NSMutableDictionary *entitlements = [[NSDictionary dictionaryWithContentsOfURL:[NSBundle.mainBundle URLForResource:@"Signing" withExtension:@"plist"]] mutableCopy];
        [LCProtectionVault removeVaultAccessFromCloneEntitlements:entitlements];
        return [entitlements writeToURL:[documents URLByAppendingPathComponent:@"secondary-signing.plist"] atomically:YES];
    }
    if ([phase isEqual:@"missing-entitlement"]) {
        return !LCProtectionVault.isAvailable && LCProtectionVault.requiresScopedLaunches &&
               [LCProtectionVault isProtectedContainer:uuid] && ![LCProtectionVault launchTokenForContainer:uuid forApp:app error:nil];
    }
    if ([phase isEqual:@"reset"]) {
        // This fixture belongs to a separate, disposable simulated signing team.
        NSDictionary *deviceKey = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrAccessGroup: @"LCFIX00001.com.kdt.livecontainer.shared",
            (__bridge id)kSecAttrAccount: uuid, (__bridge id)kSecAttrService: LCProtectedDeviceKeyService
        };
        NSMutableDictionary *ordinary = deviceKey.mutableCopy;
        ordinary[(__bridge id)kSecAttrService] = @"LCIdentityFixture.ordinary";
        for (NSDictionary *query in @[ordinary, deviceKey]) {
            NSMutableDictionary *add = query.mutableCopy;
            add[(__bridge id)kSecValueData] = [@"fixture" dataUsingEncoding:NSUTF8StringEncoding];
            if (SecItemAdd((__bridge CFDictionaryRef)add, NULL) != errSecSuccess) return NO;
        }
        return [LCProtectionVault clearGuestKeychainWithError:error] &&
               SecItemCopyMatching((__bridge CFDictionaryRef)ordinary, NULL) == errSecItemNotFound &&
               SecItemCopyMatching((__bridge CFDictionaryRef)deviceKey, NULL) == errSecSuccess &&
               [LCProtectionVault launchTokenForContainer:uuid forApp:app error:error].length == 32;
    }
    if ([phase isEqual:@"update"]) {
        NSData *original = [NSData dataWithContentsOfURL:[documents URLByAppendingPathComponent:@"enrollment.digest"]];
        NSData *reopened = [LCProtectionVault launchTokenForContainer:uuid forApp:app error:error];
        return [NSBundle.mainBundle.infoDictionary[@"CFBundleVersion"] isEqual:@"3"] &&
               reopened.length == 32 && [digest(reopened) isEqualToData:original] &&
               [fm removeItemAtURL:binding error:error] &&
               [LCProtectionVault deleteTokenForContainer:uuid error:error];
    }
    if (![phase isEqual:@"secondary"] || LCProtectionVault.isAvailable || [LCProtectionVault isProtectedContainer:uuid] ||
        [LCProtectionVault launchTokenForContainer:uuid forApp:app error:nil]) return NO;

    // Query the fixture's known account, just as a caller with its identifier can.
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrAccessGroup: @"LCFIX00001.com.kdt.livecontainer.vault",
        (__bridge id)kSecAttrAccount: uuid, (__bridge id)kSecAttrService: @"com.kdt.livecontainer.vault.token"
    };
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, NULL);
    if (status != errSecMissingEntitlement && status != errSecItemNotFound) return NO;

    // Give the secondary an ordinary private app with the same logical owner name.
    // Inspect the grants produced by the exact host launch builder.
    setenv("LC_HOME_PATH", NSHomeDirectory().fileSystemRepresentation, 1);
    NSURL *localApp = [[documents URLByAppendingPathComponent:@"Applications"] URLByAppendingPathComponent:app];
    if (![fm createDirectoryAtURL:localApp withIntermediateDirectories:YES attributes:nil error:error]) return NO;
    if (![@{@"CFBundleIdentifier": @"org.livecontainer.fixture"} writeToURL:[localApp URLByAppendingPathComponent:@"Info.plist"] atomically:YES]) return NO;
    NSMutableDictionary *info = [@{@"bookmarks": [NSMutableArray array]} mutableCopy];
    BOOL scoped = NO;
    if (![AppSceneViewController prepareLaunchGrantsForApp:app container:uuid userInfo:info scoped:&scoped error:error] ||
        info[@"lcProtection"] || [info[@"bookmarks"] count] != 1) return NO;
    BOOL stale = NO;
    NSURL *granted = [NSURL URLByResolvingBookmarkData:[info[@"bookmarks"] firstObject] options:0 relativeToURL:nil bookmarkDataIsStale:&stale error:error];
    return !stale && [granted.URLByResolvingSymlinksInPath.path isEqual:localApp.URLByResolvingSymlinksInPath.path];
}

int main(int argc, char *argv[]) {
    @autoreleasepool {
        if (argc != 3) return 2;
        NSError *error = nil;
        BOOL ok = run(@(argv[1]), @(argv[2]), &error);
        if (!ok) fprintf(stderr, "Vault fixture failed (%s): %s\n", argv[1], error.localizedDescription.UTF8String ?: "unexpected result");
        else printf("Vault fixture passed (%s)\n", argv[1]);
        return ok ? 0 : 1;
    }
}

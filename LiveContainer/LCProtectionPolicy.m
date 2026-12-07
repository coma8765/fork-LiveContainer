#import "LCProtectionPolicy.h"
#import "LCProtectionPaths.h"
#import "FoundationPrivate.h"
#include <sys/stat.h>
@import Security;
#if TARGET_OS_SIMULATOR
#import <mach-o/dyld.h>
#import <mach-o/getsect.h>
#endif

NSString *const LCProtectionVaultService = @"com.kdt.livecontainer.vault.token";
NSString *const LCProtectionVaultGroupName = @"com.kdt.livecontainer.vault";

BOOL LCProtectionIsPrimaryHost(void) {
    NSDictionary *info = NSBundle.mainBundle.infoDictionary;
    NSString *scheme = [[info[@"CFBundleURLTypes"] firstObject][@"CFBundleURLSchemes"] firstObject];
    return [info[@"CFBundlePackageType"] isEqual:@"APPL"] &&
           [scheme isEqual:@"livecontainer"] && !info[@"PrimaryLiveContainerTeamId"];
}

static NSString *VaultGroup(void) {
    static NSString *group;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        if (!LCProtectionIsPrimaryHost()) return;
        void *task = SecTaskCreateFromSelf(NULL);
        NSArray *groups = nil;
        if (task) {
            groups = CFBridgingRelease(SecTaskCopyValueForEntitlement(task, CFSTR("keychain-access-groups"), NULL));
            CFRelease(task);
        }
#if TARGET_OS_SIMULATOR
        // Xcode embeds simulated entitlements in the executable on ad-hoc builds.
        if (!groups) {
            unsigned long size = 0;
            const struct mach_header_64 *header = (const void *)_dyld_get_image_header(0);
            const uint8_t *section = getsectiondata(header, "__TEXT", "__entitlements", &size);
            if (section && size) {
                NSData *data = [NSData dataWithBytes:section length:size];
                NSDictionary *entitlements = [NSPropertyListSerialization propertyListWithData:data options:0 format:nil error:nil];
                groups = entitlements[@"keychain-access-groups"];
            }
        }
#endif
        if (![groups isKindOfClass:NSArray.class]) return;
        for (NSString *candidate in groups) {
            if ([candidate isKindOfClass:NSString.class] &&
                ([candidate hasSuffix:[@"." stringByAppendingString:LCProtectionVaultGroupName]] || [candidate isEqual:LCProtectionVaultGroupName])) {
                group = candidate;
                break;
            }
        }
    });
    return group;
}

NSMutableDictionary *LCProtectionVaultQuery(NSString *uuid) {
    NSString *group = VaultGroup();
    if (!group) return nil;
    NSMutableDictionary *query = [@{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrAccessGroup: group,
        (__bridge id)kSecAttrService: LCProtectionVaultService,
        (__bridge id)kSecAttrSynchronizable: @NO
    } mutableCopy];
    if (uuid) query[(__bridge id)kSecAttrAccount] = uuid;
    return query;
}

bool LCProtectionRequiresScopedLaunchesUncached(bool *cacheable) {
    if (cacheable) *cacheable = true;
    if (!LCProtectionIsPrimaryHost()) return false;

    NSURL *root = LCProtectionRootURL(NSHomeDirectory());
    for (NSURL *directory in @[LCProtectedDataDirectory(root), LCProtectedBindingDirectory(root), LCProtectedPendingDirectory(root)]) {
        struct stat info;
        int result = lstat(directory.fileSystemRepresentation, &info);
        if (result < 0 && errno == ENOENT) continue;
        NSArray *entries = nil;
        if (result == 0 && S_ISDIR(info.st_mode)) {
            entries = [NSFileManager.defaultManager contentsOfDirectoryAtURL:directory includingPropertiesForKeys:nil options:0 error:nil];
        }
        if (!entries) {
            if (cacheable) *cacheable = false;
            return true;
        }
        if (entries.count) return true;
    }

    NSMutableDictionary *query = LCProtectionVaultQuery(nil);
    if (!query) return false;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, NULL);
    if (status == errSecSuccess) return true;
    if (status == errSecItemNotFound || status == errSecMissingEntitlement) return false;
    if (cacheable) *cacheable = false;
    return true;
}

#import "LCProtectionVault.h"
#import "LCSharedUtils.h"
#import "LCProtectionPaths.h"
#import "Tweaks/LCProtectedKeychain.h"
#import <Security/Security.h>
#import <sys/stat.h>
#import "LCProtectionPolicy.h"
#import <UIKit/UIKit.h>

static BOOL PathMayExist(NSURL *url) {
    struct stat status;
    return lstat(url.fileSystemRepresentation, &status) == 0 || errno != ENOENT;
}

static BOOL SetVaultError(NSError **error, OSStatus status, NSString *message) {
    if (error) {
        *error = [NSError errorWithDomain:NSOSStatusErrorDomain code:status userInfo:@{NSLocalizedDescriptionKey: message}];
    }
    return NO;
}

@implementation LCProtectionVault

static NSNumber *cachedAvailability;
static NSNumber *cachedScopedLaunches;

+ (void)initialize {
    if (self != LCProtectionVault.class) return;
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    for (NSNotificationName name in @[UIApplicationDidBecomeActiveNotification, UIApplicationProtectedDataDidBecomeAvailable,
                                      UIApplicationProtectedDataWillBecomeUnavailable]) {
        [center addObserver:self selector:@selector(invalidateForNotification:) name:name object:nil];
    }
}

+ (void)invalidateForNotification:(NSNotification *)notification {
    [self invalidateCachedPolicy];
}

+ (void)invalidateCachedPolicy {
    @synchronized (self) {
        cachedAvailability = nil;
        cachedScopedLaunches = nil;
    }
}

+ (void)removeVaultAccessFromCloneEntitlements:(NSMutableDictionary *)entitlements {
    NSArray *groups = entitlements[@"keychain-access-groups"];
    if (!groups) return;
    entitlements[@"keychain-access-groups"] = [groups filteredArrayUsingPredicate:[NSPredicate predicateWithBlock:^BOOL(NSString *group, NSDictionary *bindings) {
        return ![group isEqual:LCProtectionVaultGroupName] && ![group hasSuffix:[@"." stringByAppendingString:LCProtectionVaultGroupName]] &&
               ![group containsString:@"*"];
    }]];
}

+ (BOOL)isAvailable {
    @synchronized (self) {
        if (cachedAvailability) return cachedAvailability.boolValue;
        NSMutableDictionary *query = LCProtectionVaultQuery(nil);
        OSStatus status = query ? SecItemCopyMatching((__bridge CFDictionaryRef)query, NULL) : errSecMissingEntitlement;
        BOOL available = status == errSecSuccess || status == errSecItemNotFound;
        if (available || status == errSecMissingEntitlement) cachedAvailability = @(available);
        return available;
    }
}

+ (BOOL)requiresScopedLaunches {
    @synchronized (self) {
        if (cachedScopedLaunches) return cachedScopedLaunches.boolValue;
        return [self requiresScopedLaunchesForAuthorization];
    }
}

+ (BOOL)requiresScopedLaunchesForAuthorization {
    @synchronized (self) {
        bool stable = false;
        BOOL required = LCProtectionRequiresScopedLaunchesUncached(&stable);
        cachedScopedLaunches = stable ? @(required) : nil;
        return required;
    }
}

+ (BOOL)isProtectedContainer:(NSString *)container {
    if (!LCProtectionIsPrimaryHost()) return NO;
    NSString *uuid = [[NSUUID alloc] initWithUUIDString:container].UUIDString;
    if (!uuid) return NO;
    // A keychain reset or signing change must never downgrade an existing container.
    NSURL *root = LCProtectionRootURL(NSHomeDirectory());
    if (PathMayExist(LCProtectedHomeURL(root, uuid)) || PathMayExist(LCProtectedBindingURL(root, uuid)) ||
        PathMayExist(LCProtectedPendingURL(root, uuid))) return YES;
    NSMutableDictionary *query = LCProtectionVaultQuery(uuid);
    if (!query) return NO;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, NULL);
    return status != errSecItemNotFound && status != errSecMissingEntitlement;
}

+ (BOOL)enrollNewContainer:(NSString *)container forApp:(NSString *)app group:(NSInteger)groupID error:(NSError **)error {
    NSString *uuid = [[NSUUID alloc] initWithUUIDString:container].UUIDString;
    if (!uuid || ![uuid isEqual:container] || !app.length || ![app.lastPathComponent isEqual:app] ||
        [app isEqual:@"."] || [app isEqual:@".."] || groupID < 0 || groupID >= 128) {
        return SetVaultError(error, errSecParam, @"Choose a new managed private container.");
    }
    NSMutableDictionary *item = LCProtectionVaultQuery(uuid);
    if (!item) return SetVaultError(error, errSecMissingEntitlement, @"Protected containers require the primary LiveContainer vault entitlement.");
    NSString *team = LCSharedUtils.teamIdentifier;
    if (!team.length) return SetVaultError(error, errSecMissingEntitlement, @"The container's device-key group is unavailable.");
    NSString *deviceGroup = [team stringByAppendingString:@".com.kdt.livecontainer.shared"];
    if (groupID) deviceGroup = [deviceGroup stringByAppendingFormat:@".%ld", (long)groupID];
    if ([LCSharedUtils hasLoadedHostGuestCode]) {
        return SetVaultError(error, errSecInteractionNotAllowed, @"Restart LiveContainer with host tweaks disabled before protecting a container.");
    }

    NSURL *documents = [NSFileManager.defaultManager URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].firstObject;
    NSURL *ordinaryData = [documents URLByAppendingPathComponent:@"Data/Application" isDirectory:YES];
    NSURL *root = LCProtectionRootURL(NSHomeDirectory());
    if (PathMayExist(LCProtectedBindingURL(root, uuid)) || PathMayExist([ordinaryData URLByAppendingPathComponent:uuid]) ||
        PathMayExist(LCProtectedHomeURL(root, uuid))) {
        return SetVaultError(error, errSecDuplicateItem, @"Protection is available only when creating a new container.");
    }

    uint8_t token[32];
    OSStatus status = SecRandomCopyBytes(kSecRandomDefault, sizeof(token), token);
    if (status == errSecSuccess) {
        uint32_t version = htonl(1);
        item[(__bridge id)kSecAttrGeneric] = [NSData dataWithBytes:&version length:sizeof(version)];
        item[(__bridge id)kSecAttrLabel] = app;
        item[(__bridge id)kSecAttrComment] = deviceGroup;
        item[(__bridge id)kSecAttrAccessible] = (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
        item[(__bridge id)kSecValueData] = [NSData dataWithBytesNoCopy:token length:sizeof(token) freeWhenDone:NO];
        status = SecItemAdd((__bridge CFDictionaryRef)item, NULL);
        [item removeObjectForKey:(__bridge id)kSecValueData];
    }
    memset_s(token, sizeof(token), 0, sizeof(token));
    if (status != errSecSuccess) return SetVaultError(error, status, @"Could not create the protected container's vault entry.");
    [self invalidateCachedPolicy];
    return YES;
}

+ (NSData *)launchTokenForContainer:(NSString *)container forApp:(NSString *)app error:(NSError **)error {
    NSString *uuid = [[NSUUID alloc] initWithUUIDString:container].UUIDString;
    NSMutableDictionary *query = uuid ? LCProtectionVaultQuery(uuid) : nil;
    if (!query) {
        SetVaultError(error, errSecMissingEntitlement, @"The primary LiveContainer vault is unavailable.");
        return nil;
    }
    if (PathMayExist(LCProtectedPendingURL(LCProtectionRootURL(NSHomeDirectory()), uuid))) {
        SetVaultError(error, errSecInteractionNotAllowed, @"The protected container has a pending storage operation.");
        return nil;
    }
    query[(__bridge id)kSecReturnAttributes] = @YES;
    query[(__bridge id)kSecReturnData] = @YES;
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    NSDictionary *item = CFBridgingRelease(result);
    NSData *token = item[(__bridge id)kSecValueData];
    uint32_t version = htonl(1);
    if (status != errSecSuccess || ![item[(__bridge id)kSecAttrLabel] isEqual:app] ||
        ![item[(__bridge id)kSecAttrGeneric] isEqual:[NSData dataWithBytes:&version length:sizeof(version)]] || token.length != 32) {
        SetVaultError(error, status == errSecSuccess ? errSecAuthFailed : status, @"The vault could not unlock this container for the selected app.");
        return nil;
    }
    return token;
}

+ (BOOL)deleteTokenForContainer:(NSString *)container error:(NSError **)error {
    NSString *uuid = [[NSUUID alloc] initWithUUIDString:container].UUIDString;
    NSMutableDictionary *query = uuid ? LCProtectionVaultQuery(uuid) : nil;
    if (!query) return SetVaultError(error, errSecMissingEntitlement, @"The primary LiveContainer vault is unavailable.");
    NSURL *root = LCProtectionRootURL(NSHomeDirectory());
    if (PathMayExist(LCProtectedBindingURL(root, uuid)) || PathMayExist(LCProtectedHomeURL(root, uuid))) {
        return SetVaultError(error, errSecParam, @"Remove the protected container's files before deleting its key.");
    }
    query[(__bridge id)kSecReturnAttributes] = @YES;
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    NSDictionary *item = CFBridgingRelease(result);
    if (status == errSecItemNotFound) {
        [self invalidateCachedPolicy];
        return YES;
    }
    if (status != errSecSuccess) return SetVaultError(error, status, @"Could not read the protected container's vault entry.");
    NSString *deviceGroup = item[(__bridge id)kSecAttrComment];
    if (!deviceGroup.length) return SetVaultError(error, errSecDecode, @"The vault is missing the container's device-key group.");
    for (NSString *service in @[LCProtectedDeviceKeyService, LCProtectedUnlockedMarkerService]) {
        NSDictionary *deviceItem = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: service,
            (__bridge id)kSecAttrAccount: uuid,
            (__bridge id)kSecAttrAccessGroup: deviceGroup
        };
        status = SecItemDelete((__bridge CFDictionaryRef)deviceItem);
        if (status != errSecSuccess && status != errSecItemNotFound) return SetVaultError(error, status, @"Could not remove a protected device key.");
    }
    [query removeObjectForKey:(__bridge id)kSecReturnAttributes];
    status = SecItemDelete((__bridge CFDictionaryRef)query);
    if (status == errSecSuccess || status == errSecItemNotFound) {
        [self invalidateCachedPolicy];
        return YES;
    }
    return SetVaultError(error, status, @"Could not delete the protected container's vault entry.");
}

+ (BOOL)clearGuestKeychainWithError:(NSError **)error {
    // The original reset deletes entire classes. Vault tokens and device keys
    // share the generic-password class, so remove other passwords by exact ref.
    NSDictionary *passwords = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrSynchronizable: (__bridge id)kSecAttrSynchronizableAny,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll,
        (__bridge id)kSecReturnPersistentRef: @YES,
        (__bridge id)kSecReturnAttributes: @YES
    };
    CFTypeRef matches = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)passwords, &matches);
    NSArray *items = CFBridgingRelease(matches);
    if (status != errSecSuccess && status != errSecItemNotFound) return SetVaultError(error, status, @"Could not enumerate keychain passwords.");
    for (NSDictionary *item in items) {
        NSString *service = item[(__bridge id)kSecAttrService];
        if ([service isEqual:LCProtectionVaultService] || [service isEqual:LCProtectedDeviceKeyService] || [service isEqual:LCProtectedUnlockedMarkerService]) continue;
        NSData *ref = item[(__bridge id)kSecValuePersistentRef];
        if (!ref.length) return SetVaultError(error, errSecDecode, @"A password is missing its keychain reference.");
        NSDictionary *deletion = @{(__bridge id)kSecValuePersistentRef: ref};
        status = SecItemDelete((__bridge CFDictionaryRef)deletion);
        if (status != errSecSuccess && status != errSecItemNotFound) return SetVaultError(error, status, @"Could not remove a keychain password.");
    }
    for (id type in @[(__bridge id)kSecClassInternetPassword, (__bridge id)kSecClassCertificate, (__bridge id)kSecClassKey, (__bridge id)kSecClassIdentity]) {
        NSDictionary *deletion = @{(__bridge id)kSecClass: type, (__bridge id)kSecAttrSynchronizable: (__bridge id)kSecAttrSynchronizableAny};
        status = SecItemDelete((__bridge CFDictionaryRef)deletion);
        if (status != errSecSuccess && status != errSecItemNotFound) return SetVaultError(error, status, @"Could not remove the keychain items.");
    }
    return YES;
}
@end

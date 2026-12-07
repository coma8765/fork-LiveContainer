#import <XCTest/XCTest.h>
#import "../LiveContainer/LCProtectionVault.h"
#import "../LiveContainer/LCProtectionPaths.h"
#import <UIKit/UIKit.h>
#import "../LiveContainer/LCSharedUtils.h"
#import "../LiveContainer/Tweaks/LCProtectedKeychain.h"

@interface LCProtectionVaultTests : XCTestCase
@end

@implementation LCProtectionVaultTests

- (void)testContainerOwnershipAndLifecycle {
    XCTAssertTrue(LCProtectionVault.isAvailable);
    NSString *uuid = NSUUID.UUID.UUIDString;
    NSString *app = @"VaultFixture.app";
    NSError *error;
    XCTAssertTrue([LCProtectionVault enrollNewContainer:uuid forApp:app group:17 error:&error], @"%@", error);
    [self addTeardownBlock:^{
        NSError *cleanupError;
        XCTAssertTrue([LCProtectionVault deleteTokenForContainer:uuid error:&cleanupError], @"%@", cleanupError);
    }];
    XCTAssertTrue(LCProtectionVault.requiresScopedLaunches);
    XCTAssertTrue([LCProtectionVault isProtectedContainer:uuid]);
    NSData *token = [LCProtectionVault launchTokenForContainer:uuid forApp:app error:&error];
    XCTAssertEqual(token.length, 32);
    XCTAssertFalse([LCProtectionVault enrollNewContainer:uuid forApp:app group:17 error:&error]);
    XCTAssertNotNil(error);
    XCTAssertNil([LCProtectionVault launchTokenForContainer:uuid forApp:@"OtherFixture.app" error:&error]);
    XCTAssertTrue([token isEqualToData:[LCProtectionVault launchTokenForContainer:uuid forApp:app error:&error]]);

    NSString *deviceGroup = [LCSharedUtils.teamIdentifier stringByAppendingString:@".com.kdt.livecontainer.shared.17"];
    NSDictionary *deviceKey = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: LCProtectedDeviceKeyService,
        (__bridge id)kSecAttrAccount: uuid, (__bridge id)kSecAttrAccessGroup: deviceGroup
    };
    NSMutableDictionary *item = deviceKey.mutableCopy;
    item[(__bridge id)kSecValueData] = [@"fixture" dataUsingEncoding:NSUTF8StringEncoding];
    XCTAssertEqual(SecItemAdd((__bridge CFDictionaryRef)item, NULL), errSecSuccess);
    XCTAssertTrue([LCProtectionVault deleteTokenForContainer:uuid error:&error], @"%@", error);
    XCTAssertFalse([LCProtectionVault isProtectedContainer:uuid]);
    XCTAssertNil([LCProtectionVault launchTokenForContainer:uuid forApp:app error:&error]);
    XCTAssertEqual(SecItemCopyMatching((__bridge CFDictionaryRef)deviceKey, NULL), errSecItemNotFound);
}

- (void)testMissingVaultTokenKeepsContainerProtected {
    NSString *uuid = NSUUID.UUID.UUIDString;
    NSURL *support = [NSFileManager.defaultManager URLsForDirectory:NSApplicationSupportDirectory inDomains:NSUserDomainMask].firstObject;
    NSURL *home = [[support URLByAppendingPathComponent:@"LCProtected/Data"] URLByAppendingPathComponent:uuid];
    NSError *error;
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtURL:home withIntermediateDirectories:YES attributes:nil error:&error]);
    [self addTeardownBlock:^{ [NSFileManager.defaultManager removeItemAtURL:home error:nil]; }];
    XCTAssertTrue([LCProtectionVault requiresScopedLaunchesForAuthorization]);
    XCTAssertTrue([LCProtectionVault isProtectedContainer:uuid]);
    XCTAssertNil([LCProtectionVault launchTokenForContainer:uuid forApp:@"Missing.app" error:&error]);
    XCTAssertFalse([LCProtectionVault enrollNewContainer:uuid forApp:@"Missing.app" group:0 error:&error]);
    XCTAssertFalse([LCProtectionVault deleteTokenForContainer:uuid error:&error]);
    NSURL *bindings = [support URLByAppendingPathComponent:@"LCProtected/Bindings"];
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtURL:bindings withIntermediateDirectories:YES attributes:nil error:&error]);
    NSURL *binding = [bindings URLByAppendingPathComponent:[uuid stringByAppendingPathExtension:@"plist"]];
    XCTAssertTrue([@{@"app": @"Missing.app"} writeToURL:binding atomically:YES]);
    [self addTeardownBlock:^{ [NSFileManager.defaultManager removeItemAtURL:binding error:nil]; }];
    XCTAssertTrue([NSFileManager.defaultManager removeItemAtURL:home error:&error]);
    XCTAssertTrue(LCProtectionVault.requiresScopedLaunches);
    XCTAssertTrue([LCProtectionVault isProtectedContainer:uuid]);
    XCTAssertFalse([LCProtectionVault enrollNewContainer:uuid forApp:@"Missing.app" group:0 error:&error]);
}

- (void)testAuthorizationAndLifecycleRefreshPresentationCache {
    XCTSkipIf([LCProtectionVault requiresScopedLaunchesForAuthorization], @"This test requires a host without existing protected containers.");
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *uuid = NSUUID.UUID.UUIDString;
    NSURL *root = LCProtectionRootURL(NSHomeDirectory());
    NSURL *pending = LCProtectedPendingURL(root, uuid);
    NSError *error;
    XCTAssertTrue([fm createDirectoryAtURL:LCProtectedPendingDirectory(root) withIntermediateDirectories:YES attributes:nil error:&error]);
    [self addTeardownBlock:^{
        [fm removeItemAtURL:pending error:nil];
        [LCProtectionVault invalidateCachedPolicy];
    }];

    // Simulate an external change after rendering Settings. A subsequent
    // render may reuse its snapshot; the authorization boundary must rescan.
    XCTAssertFalse(LCProtectionVault.requiresScopedLaunches);
    XCTAssertTrue([@{@"app": @"Pending.app"} writeToURL:pending atomically:YES]);
    XCTAssertFalse(LCProtectionVault.requiresScopedLaunches);
    XCTAssertTrue([LCProtectionVault isProtectedContainer:uuid]);
    XCTAssertTrue([LCProtectionVault requiresScopedLaunchesForAuthorization]);
    XCTAssertTrue(LCProtectionVault.requiresScopedLaunches);
    XCTAssertTrue([fm removeItemAtURL:pending error:&error]);
    [NSNotificationCenter.defaultCenter postNotificationName:UIApplicationDidBecomeActiveNotification object:nil];
    XCTAssertFalse(LCProtectionVault.requiresScopedLaunches);
}

- (void)testSecondaryPackagingRetainsOnlyExplicitNonVaultGroups {
    NSString *shared = @"TEAM.com.kdt.livecontainer.shared";
    NSString *custom = @"TEAM.another.explicit.group";
    NSMutableDictionary *entitlements = [@{@"keychain-access-groups": @[
        shared, custom, @"TEAM.com.kdt.livecontainer.vault", @"TEAM.*"
    ]} mutableCopy];
    [LCProtectionVault removeVaultAccessFromCloneEntitlements:entitlements];
    XCTAssertEqualObjects(entitlements[@"keychain-access-groups"], (@[shared, custom]));
}

@end

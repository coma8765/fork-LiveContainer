#import <XCTest/XCTest.h>
#import "../LiveContainer/LCProtectionVault.h"
#import "../LiveContainer/LCSharedUtils.h"
#import "../LiveContainer/Tweaks/LCProtectedKeychain.h"

@interface LCKeychainDifferentialTests : XCTestCase
@end

@implementation LCKeychainDifferentialTests

- (void)compareRawKeysInGroup:(NSString *)group {
    for (NSNumber *explicitClass in @[@NO, @YES]) {
        NSData *tag = [NSUUID.UUID.UUIDString dataUsingEncoding:NSUTF8StringEncoding];
        NSMutableDictionary *query = [@{(__bridge id)kSecClass:(__bridge id)kSecClassKey,
            (__bridge id)kSecAttrAccessGroup:group, (__bridge id)kSecAttrApplicationTag:tag} mutableCopy];
        if (explicitClass.boolValue) query[(__bridge id)kSecAttrKeyClass] = (__bridge id)kSecAttrKeyClassSymmetric;
        [self addTeardownBlock:^{ SecItemDelete((__bridge CFDictionaryRef)query); }];
        NSMutableDictionary *adding = query.mutableCopy;
        NSMutableData *bytes = [NSMutableData dataWithLength:64];
        XCTAssertEqual(SecRandomCopyBytes(kSecRandomDefault, bytes.length, bytes.mutableBytes), errSecSuccess);
        adding[(__bridge id)kSecValueData] = bytes;
        OSStatus status = SecItemAdd((__bridge CFDictionaryRef)adding, NULL);
        XCTAssertEqual(status, errSecSuccess);
        XCTAssertEqual(LCProtectedItemAdd((__bridge CFDictionaryRef)adding, NULL), status);
        XCTAssertEqual(LCProtectedItemAdd((__bridge CFDictionaryRef)adding, NULL), SecItemAdd((__bridge CFDictionaryRef)adding, NULL));
        NSMutableDictionary *lookup = query.mutableCopy;
        lookup[(__bridge id)kSecReturnData] = @YES;
        CFTypeRef native = NULL, sealed = NULL;
        status = SecItemCopyMatching((__bridge CFDictionaryRef)lookup, &native);
        XCTAssertEqual(status, errSecSuccess);
        XCTAssertEqual(LCProtectedItemCopyMatching((__bridge CFDictionaryRef)lookup, &sealed), status);
        id expected = CFBridgingRelease(native);
        XCTAssertEqualObjects(expected, bytes);
        XCTAssertEqualObjects(CFBridgingRelease(sealed), expected);
        XCTAssertEqual(LCProtectedItemDelete((__bridge CFDictionaryRef)query), SecItemDelete((__bridge CFDictionaryRef)query));
    }
}

- (void)compareGeneratedKeysInGroup:(NSString *)group {
    // Top-level attributes apply to both keys unless overridden for one half.
    NSDictionary *ephemeral = @{(__bridge id)kSecAttrIsPermanent:@NO};
    for (NSDictionary *overrides in @[@{}, @{(__bridge id)kSecPublicKeyAttrs:ephemeral},
                                      @{(__bridge id)kSecPrivateKeyAttrs:ephemeral}]) {
        NSData *tag = [NSUUID.UUID.UUIDString dataUsingEncoding:NSUTF8StringEncoding];
        NSMutableDictionary *params = [@{(__bridge id)kSecAttrKeyType:(__bridge id)kSecAttrKeyTypeECSECPrimeRandom,
            (__bridge id)kSecAttrKeySizeInBits:@256, (__bridge id)kSecAttrIsPermanent:@YES,
            (__bridge id)kSecAttrAccessGroup:group, (__bridge id)kSecAttrApplicationTag:tag} mutableCopy];
        [params addEntriesFromDictionary:overrides];
        NSDictionary *query = @{(__bridge id)kSecClass:(__bridge id)kSecClassKey, (__bridge id)kSecAttrApplicationTag:tag,
            (__bridge id)kSecAttrAccessGroup:group};
        [self addTeardownBlock:^{ SecItemDelete((__bridge CFDictionaryRef)query); }];
        id native = CFBridgingRelease(SecKeyCreateRandomKey((__bridge CFDictionaryRef)params, NULL));
        id sealed = CFBridgingRelease(LCProtectedKeyCreateRandomKey((__bridge CFDictionaryRef)params, NULL));
        XCTAssertNotNil(native);
        XCTAssertNotNil(sealed);
        for (id keyClass in @[(__bridge id)kSecAttrKeyClassPublic, (__bridge id)kSecAttrKeyClassPrivate]) {
            NSMutableDictionary *lookup = query.mutableCopy;
            lookup[(__bridge id)kSecAttrKeyClass] = keyClass;
            lookup[(__bridge id)kSecReturnRef] = @YES;
            CFTypeRef sysRef = NULL, appRef = NULL;
            OSStatus baseline = SecItemCopyMatching((__bridge CFDictionaryRef)lookup, &sysRef);
            OSStatus actual = LCProtectedItemCopyMatching((__bridge CFDictionaryRef)lookup, &appRef);
            XCTAssertEqual(actual, baseline, @"overrides %@, key class %@", overrides, keyClass);
            if (sysRef) CFRelease(sysRef);
            if (appRef) CFRelease(appRef);
        }
    }
}

- (void)testPasswordOperationsMatchSystemKeychain {
    NSString *uuid = NSUUID.UUID.UUIDString;
    NSString *app = @"KeychainFixture.app";
    NSInteger groupID = 18;
    NSString *group = [LCSharedUtils.teamIdentifier stringByAppendingString:@".com.kdt.livecontainer.shared.18"];
    NSURL *home = [[NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES] URLByAppendingPathComponent:uuid];
    NSError *error;
    XCTAssertTrue([NSFileManager.defaultManager createDirectoryAtURL:home withIntermediateDirectories:YES attributes:nil error:&error]);
    XCTAssertTrue([LCProtectionVault enrollNewContainer:uuid forApp:app group:groupID error:&error], @"%@", error);
    [self addTeardownBlock:^{
        XCTAssertTrue([NSFileManager.defaultManager removeItemAtURL:home error:nil]);
        NSError *cleanupError;
        XCTAssertTrue([LCProtectionVault deleteTokenForContainer:uuid error:&cleanupError], @"%@", cleanupError);
    }];
    NSData *token = [LCProtectionVault launchTokenForContainer:uuid forApp:app error:&error];
    OSStatus start = LCProtectedKeychainStart(home, uuid, token, 1, groupID);
    XCTAssertEqual(start, errSecSuccess);
    if (start) return;
    [self compareRawKeysInGroup:group];
    [self compareGeneratedKeysInGroup:group];

    for (id cls in @[(__bridge id)kSecClassGenericPassword, (__bridge id)kSecClassInternetPassword]) {
        id serviceKey = [cls isEqual:(__bridge id)kSecClassGenericPassword] ? (__bridge id)kSecAttrService : (__bridge id)kSecAttrServer;
        NSDictionary *query = @{
            (__bridge id)kSecClass: cls, (__bridge id)kSecAttrAccessGroup: group,
            (__bridge id)kSecAttrAccount: uuid, serviceKey: @"lc-keychain-differential"
        };
        [self addTeardownBlock:^{ SecItemDelete((__bridge CFDictionaryRef)query); }];
        NSMutableDictionary *adding = [query mutableCopy];
        NSData *initial = [@"initial fixture" dataUsingEncoding:NSUTF8StringEncoding];
        adding[(__bridge id)kSecValueData] = initial;
        CFDictionaryRef item = (__bridge CFDictionaryRef)adding;
        OSStatus baseline = SecItemAdd(item, NULL);
        XCTAssertEqual(baseline, errSecSuccess);
        XCTAssertEqual(LCProtectedItemAdd(item, NULL), baseline);
        XCTAssertEqual(LCProtectedItemAdd(item, NULL), SecItemAdd(item, NULL));

        NSMutableDictionary *lookup = [query mutableCopy];
        lookup[(__bridge id)kSecReturnAttributes] = @YES;
        lookup[(__bridge id)kSecReturnData] = @YES;
        NSDictionary *changes = @{(__bridge id)kSecValueData: [@"updated fixture" dataUsingEncoding:NSUTF8StringEncoding]};
        for (NSUInteger read = 0; read < 2; read++) {
            CFTypeRef real = NULL, protected = NULL;
            OSStatus actual = SecItemCopyMatching((__bridge CFDictionaryRef)lookup, &real);
            XCTAssertEqual(actual, errSecSuccess);
            XCTAssertEqual(LCProtectedItemCopyMatching((__bridge CFDictionaryRef)lookup, &protected), actual);
            NSDictionary *a = CFBridgingRelease(real), *b = CFBridgingRelease(protected);
            for (id key in @[serviceKey, (__bridge id)kSecAttrAccount, (__bridge id)kSecAttrAccessGroup,
                             (__bridge id)kSecValueData, (__bridge id)kSecAttrAccessible]) {
                XCTAssertEqualObjects(b[key], a[key], @"%@", key);
            }
            if (read == 0) {
                baseline = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)changes);
                XCTAssertEqual(baseline, errSecSuccess);
                XCTAssertEqual(LCProtectedItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)changes), baseline);
            }
        }
        baseline = SecItemDelete((__bridge CFDictionaryRef)query);
        XCTAssertEqual(baseline, errSecSuccess);
        XCTAssertEqual(LCProtectedItemDelete((__bridge CFDictionaryRef)query), baseline);
        XCTAssertEqual(LCProtectedItemCopyMatching((__bridge CFDictionaryRef)query, NULL), SecItemCopyMatching((__bridge CFDictionaryRef)query, NULL));
    }
}
@end

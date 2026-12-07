// Standalone store regression tests. The device-key provider is deterministic
// across subprocesses so these tests can exercise restarts without signing.
#import "../../LiveContainer/Tweaks/LCProtectedKeychain.h"
#import "../../LiveContainer/LCSharedUtils.h"
#import <sys/wait.h>
#import <spawn.h>

#define K(key) ((__bridge NSString *)(key))
#define DICT(value) ((__bridge CFDictionaryRef)(value))
#define CHECK(expression) do { if (!(expression)) { fprintf(stderr, "line %d: %s\n", __LINE__, #expression); exit(1); } } while (0)

static BOOL locked;
static NSUInteger unlockProbes;
static BOOL missingDeviceKey;
static BOOL wrongDeviceKey;
static NSString * const uuid = @"D58D6B99-2016-4028-859B-297A9A958CBC";

@implementation LCSharedUtils
+ (NSString *)teamIdentifier { return @"UNITTEAM"; }
@end

static OSStatus fixtureDeviceItem(CFDictionaryRef parameters, CFTypeRef *result) {
    NSDictionary *query = (__bridge NSDictionary *)parameters;
    NSString *service = query[K(kSecAttrService)];
    CHECK([query[K(kSecAttrAccount)] isEqual:uuid]);
    CHECK([query[K(kSecAttrAccessGroup)] isEqual:@"UNITTEAM.com.kdt.livecontainer.shared.3"]);
    if ([service isEqual:LCProtectedUnlockedMarkerService]) {
        unlockProbes++;
        CHECK([query[K(kSecAttrAccessible)] isEqual:K(kSecAttrAccessibleWhenUnlockedThisDeviceOnly)]);
        if (locked) return errSecInteractionNotAllowed;
    } else {
        CHECK([service isEqual:LCProtectedDeviceKeyService]);
        CHECK([query[K(kSecAttrAccessible)] isEqual:K(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly)]);
        if (missingDeviceKey) return errSecItemNotFound;
    }
    NSMutableData *data = [NSMutableData dataWithLength:32];
    memset(data.mutableBytes, wrongDeviceKey ? 0x23 : 0xa1, data.length);
    if (result) *result = CFBridgingRetain(data);
    return errSecSuccess;
}

OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef *) = fixtureDeviceItem;
OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *) = fixtureDeviceItem;
SecKeyRef (*orig_SecKeyCreateWithData)(CFDataRef, CFDictionaryRef, CFErrorRef *) = SecKeyCreateWithData;
SecKeyRef (*orig_SecKeyCreateRandomKey)(CFDictionaryRef, CFErrorRef *) = SecKeyCreateRandomKey;

static NSData *value(NSString *s) { return [s dataUsingEncoding:NSUTF8StringEncoding]; }

static void testCRUD(void) {
    NSDictionary *q = @{K(kSecClass):K(kSecClassGenericPassword), K(kSecAttrService):@"auth-fixture", K(kSecAttrAccount):@"account-fixture"};
    NSMutableDictionary *adding = q.mutableCopy;
    adding[K(kSecValueData)] = value(@"plaintext-secret");
    NSMutableData *clientAttribute = [value(@"original attribute") mutableCopy];
    adding[K(kSecAttrGeneric)] = clientAttribute;
    adding[K(kSecReturnPersistentRef)] = @YES;
    CFTypeRef out = NULL;
    CHECK(LCProtectedItemAdd(DICT(adding), &out) == errSecSuccess && out);
    NSData *persistent = CFBridgingRelease(out);
    [clientAttribute appendData:value(@" changed by caller")];
    CHECK(LCProtectedItemAdd(DICT(adding), NULL) == errSecDuplicateItem);
    NSMutableDictionary *lookup = [@{K(kSecValuePersistentRef):persistent, K(kSecReturnData):@YES} mutableCopy];
    CHECK(LCProtectedItemCopyMatching(DICT(lookup), &out) == errSecSuccess && [CFBridgingRelease(out) isEqual:adding[K(kSecValueData)]]);
    lookup[K(kSecReturnAttributes)] = @YES;
    CHECK(LCProtectedItemCopyMatching(DICT(lookup), &out) == errSecSuccess);
    NSDictionary *combined = CFBridgingRelease(out);
    CHECK([combined[K(kSecAttrGeneric)] isEqual:value(@"original attribute")]);
    CHECK([combined[K(kSecAttrAccessGroup)] isEqual:@"UNITTEAM.com.kdt.livecontainer.shared.3"]);
    CHECK([combined[K(kSecValueData)] isEqual:adding[K(kSecValueData)]]);
    locked = YES;
    CHECK(LCProtectedItemCopyMatching(DICT(lookup), &out) == errSecInteractionNotAllowed && !out);
    locked = NO;
    adding[K(kSecAttrAccount)] = @"account-two";
    CHECK(LCProtectedItemAdd(DICT(adding), NULL) == errSecSuccess);
    NSDictionary *collision = @{K(kSecAttrAccount):@"account-two"};
    CHECK(LCProtectedItemUpdate(DICT(q), DICT(collision)) == errSecDuplicateItem);
    NSDictionary *changes = @{K(kSecAttrService):@"updated-service", K(kSecValueData):value(@"updated-secret")};
    CHECK(LCProtectedItemUpdate(DICT(q), DICT(changes)) == errSecSuccess);
    CHECK(LCProtectedItemCopyMatching(DICT(lookup), &out) == errSecSuccess);
    combined = CFBridgingRelease(out);
    CHECK([combined[K(kSecValueData)] isEqual:changes[K(kSecValueData)]]);
    CHECK([combined[K(kSecAttrService)] isEqual:@"updated-service"]);
    NSDictionary *matchAll = @{K(kSecClass):K(kSecClassGenericPassword), K(kSecMatchLimit):K(kSecMatchLimitAll), K(kSecReturnAttributes):@YES};
    unlockProbes = 0;
    CHECK(LCProtectedItemCopyMatching(DICT(matchAll), &out) == errSecSuccess);
    NSArray *results = CFBridgingRelease(out);
    CHECK(results.count == 2 && unlockProbes == 1);
    locked = YES;
    CHECK(LCProtectedItemCopyMatching(DICT(matchAll), &out) == errSecInteractionNotAllowed && !out);
    CHECK(unlockProbes == 2);
    locked = NO;
    NSDictionary *remove = @{K(kSecClass):K(kSecClassGenericPassword), K(kSecAttrAccount):@"account-two"};
    CHECK(LCProtectedItemDelete(DICT(remove)) == errSecSuccess);
    CHECK(LCProtectedItemDelete(DICT(remove)) == errSecItemNotFound);
    adding[K(kSecAttrSynchronizable)] = @YES;
    CHECK(LCProtectedItemAdd(DICT(adding), NULL) == errSecParam);
    [adding removeObjectForKey:K(kSecAttrSynchronizable)];
    adding[K(kSecAttrAccessControl)] = @"unsupported-access-control";
    CHECK(LCProtectedItemAdd(DICT(adding), NULL) == errSecParam);
    NSDictionary *inet = @{K(kSecClass):K(kSecClassInternetPassword), K(kSecAttrServer):@"example.invalid", K(kSecAttrAccount):@"user", K(kSecAttrAccessible):K(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly), K(kSecValueData):value(@"internet-secret")};
    CHECK(LCProtectedItemAdd(DICT(inet), NULL) == errSecSuccess);
    locked = YES;
    NSDictionary *inetQuery = @{K(kSecClass):K(kSecClassInternetPassword), K(kSecReturnData):@YES};
    CHECK(LCProtectedItemCopyMatching(DICT(inetQuery), &out) == errSecSuccess && [CFBridgingRelease(out) isEqual:value(@"internet-secret")]);
    locked = NO;
}

static void testKey(void) {
    NSDictionary *opts = @{ K(kSecAttrKeyType):K(kSecAttrKeyTypeECSECPrimeRandom), K(kSecAttrKeySizeInBits):@256,
        K(kSecPrivateKeyAttrs):@{K(kSecAttrIsPermanent):@YES, K(kSecAttrApplicationTag):value(@"key-fixture")} };
    CFErrorRef error = NULL;
    SecKeyRef generated = LCProtectedKeyCreateRandomKey(DICT(opts), &error);
    CHECK(generated != NULL && !error);
    NSDictionary *q = @{K(kSecClass):K(kSecClassKey), K(kSecAttrApplicationTag):value(@"key-fixture"), K(kSecReturnRef):@YES};
    CFTypeRef key = NULL;
    CHECK(LCProtectedItemCopyMatching(DICT(q), &key) == errSecSuccess && key && CFGetTypeID(key) == SecKeyGetTypeID());
    NSData *original = CFBridgingRelease(SecKeyCopyExternalRepresentation(generated, NULL));
    NSData *recovered = CFBridgingRelease(SecKeyCopyExternalRepresentation((SecKeyRef)key, NULL));
    CHECK([original isEqual:recovered]);
    CFRelease(key);
    CFRelease(generated);
}

static NSDictionary *realmKeyQuery(void) {
    return @{K(kSecClass):K(kSecClassKey), K(kSecAttrApplicationTag):value(@"realm-fixture"),
             K(kSecAttrKeyClass):K(kSecAttrKeyClassSymmetric)};
}

static NSData *realmKeyValue(uint8_t start) {
    NSMutableData *bytes = [NSMutableData dataWithLength:64];
    for (NSUInteger i = 0; i < bytes.length; i++) ((uint8_t *)bytes.mutableBytes)[i] = start + i;
    return bytes;
}

static void testRawKey(void) {
    NSMutableDictionary *adding = realmKeyQuery().mutableCopy;
    adding[K(kSecValueData)] = realmKeyValue(0x21);
    CHECK(LCProtectedItemAdd(DICT(adding), NULL) == errSecSuccess);
    CHECK(LCProtectedItemAdd(DICT(adding), NULL) == errSecDuplicateItem);
    NSMutableDictionary *query = realmKeyQuery().mutableCopy;
    query[K(kSecReturnData)] = @YES;
    CFTypeRef out = NULL;
    CHECK(LCProtectedItemCopyMatching(DICT(query), &out) == errSecSuccess && [CFBridgingRelease(out) isEqual:realmKeyValue(0x21)]);
    [query removeObjectForKey:K(kSecReturnData)];
    query[K(kSecReturnRef)] = @YES;
    CHECK(LCProtectedItemCopyMatching(DICT(query), &out) == errSecParam && !out);
    NSDictionary *changes = @{K(kSecValueData):realmKeyValue(0xb0)};
    CHECK(LCProtectedItemUpdate(DICT(realmKeyQuery()), DICT(changes)) == errSecSuccess);
}

static void testPermanentKeyPair(void) {
    for (NSNumber *publicOverride in @[@YES, @NO]) {
        NSData *tag = value(publicOverride.boolValue ? @"persist-pair" : @"persist-private");
        NSMutableDictionary *params = [@{K(kSecAttrKeyType):K(kSecAttrKeyTypeECSECPrimeRandom),
            K(kSecAttrKeySizeInBits):@256, K(kSecAttrIsPermanent):@YES, K(kSecAttrApplicationTag):tag} mutableCopy];
        if (!publicOverride.boolValue) params[K(kSecPublicKeyAttrs)] = @{K(kSecAttrIsPermanent):@NO};
        SecKeyRef generatedPublic = NULL, generatedPrivate = NULL;
        CHECK(LCProtectedKeyGeneratePair(DICT(params), &generatedPublic, &generatedPrivate) == errSecSuccess);
        for (id keyClass in @[K(kSecAttrKeyClassPrivate), K(kSecAttrKeyClassPublic)]) {
            BOOL isPublic = [keyClass isEqual:K(kSecAttrKeyClassPublic)];
            NSDictionary *lookup = @{K(kSecClass):K(kSecClassKey), K(kSecAttrApplicationTag):tag,
                K(kSecAttrKeyClass):keyClass, K(kSecReturnData):@YES};
            CFTypeRef out = NULL;
            OSStatus status = LCProtectedItemCopyMatching(DICT(lookup), &out);
            if (isPublic && !publicOverride.boolValue) { CHECK(status == errSecItemNotFound && !out); continue; }
            NSData *expected = CFBridgingRelease(SecKeyCopyExternalRepresentation(isPublic ? generatedPublic : generatedPrivate, NULL));
            CHECK(status == errSecSuccess && [CFBridgingRelease(out) isEqual:expected]);
        }
        CFRelease(generatedPublic);
        CFRelease(generatedPrivate);
    }
}

static void measureLookups(void) {
    const NSUInteger count = 440;
    NSMutableDictionary *q = [@{K(kSecClass):K(kSecClassGenericPassword), K(kSecAttrService):@"benchmark"} mutableCopy];
    for (NSUInteger i = 0; i < count; i++) {
        @autoreleasepool {
            q[K(kSecAttrAccount)] = @(i).stringValue;
            CHECK(LCProtectedItemAdd(DICT(q), NULL) == errSecSuccess);
        }
    }
    q[K(kSecReturnData)] = @YES;
    for (NSUInteger round = 0; round < 2; round++) {
        uint64_t start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        for (NSUInteger i = 0; i < count; i++) {
            @autoreleasepool {
                q[K(kSecAttrAccount)] = @(i).stringValue;
                CFTypeRef result = NULL;
                CHECK(LCProtectedItemCopyMatching(DICT(q), &result) == errSecSuccess && result);
                CFRelease(result);
            }
        }
        if (round) printf("Mean credential lookup with >440 stored items: %.3f ms\n",
                          (clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start) / (1e6 * count));
    }
}

static void testCertificateAndIdentity(NSString *directory) {
    NSData *der = [NSData dataWithContentsOfFile:[directory stringByAppendingPathComponent:@"fixture.cer"]];
    NSData *privateData = [NSData dataWithContentsOfFile:[directory stringByAppendingPathComponent:@"fixture.key"]];
    SecCertificateRef certificate = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)der);
    NSDictionary *parameters = @{K(kSecAttrKeyClass):K(kSecAttrKeyClassPrivate), K(kSecAttrKeyType):K(kSecAttrKeyTypeRSA)};
    SecKeyRef key = SecKeyCreateWithData((__bridge CFDataRef)privateData, DICT(parameters), NULL);
    CHECK(certificate && key);
    SecIdentityRef identity = SecIdentityCreate(NULL, certificate, key);
    CHECK(identity);
    for (id object in @[(__bridge id)certificate, (__bridge id)identity]) {
        NSDictionary *adding = @{K(kSecValueRef):object, K(kSecReturnPersistentRef):@YES};
        CFTypeRef out = NULL;
        CHECK(LCProtectedItemAdd(DICT(adding), &out) == errSecSuccess);
        NSData *uid = CFBridgingRelease(out);
        NSDictionary *lookup = @{K(kSecValuePersistentRef):uid, K(kSecReturnRef):@YES};
        CHECK(LCProtectedItemCopyMatching(DICT(lookup), &out) == errSecSuccess);
        CHECK(CFGetTypeID(out) == CFGetTypeID((__bridge CFTypeRef)object));
        if (CFGetTypeID(out) == SecIdentityGetTypeID()) {
            SecKeyRef restoredKey = NULL;
            CHECK(SecIdentityCopyPrivateKey((SecIdentityRef)out, &restoredKey) == errSecSuccess);
            CHECK([CFBridgingRelease(SecKeyCopyExternalRepresentation(restoredKey, NULL)) isEqual:privateData]);
            CFRelease(restoredKey);
        }
        CFRelease(out);
    }
    CFRelease(identity);
    CFRelease(key);
    CFRelease(certificate);
}

static pid_t spawnChild(const char *binary, const char *mode, NSURL *home, NSString *secret) {
    extern char **environ;
    char * const args[] = {(char *)binary, (char *)mode, (char *)home.fileSystemRepresentation, (char *)secret.UTF8String, NULL};
    pid_t pid;
    CHECK(posix_spawn(&pid, binary, NULL, NULL, args, environ) == 0);
    return pid;
}

static void waitForChild(pid_t pid) {
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void child(const char *binary, const char *mode, NSURL *home, NSString *secret) {
    waitForChild(spawnChild(binary, mode, home, secret));
}

int main(int argc, char **argv) {
    @autoreleasepool {
        BOOL parent = argc == 1;
        NSString *mode = parent ? @"create" : @(argv[1]);
        NSURL *base = [NSURL fileURLWithPath:NSTemporaryDirectory() isDirectory:YES];
        NSURL *suite = [base URLByAppendingPathComponent:NSUUID.UUID.UUIDString isDirectory:YES];
        NSURL *home = parent ? [suite URLByAppendingPathComponent:uuid isDirectory:YES] : [NSURL fileURLWithPath:@(argv[2]) isDirectory:YES];
        if (parent) CHECK([NSFileManager.defaultManager createDirectoryAtURL:home withIntermediateDirectories:YES attributes:nil error:nil]);
        NSData *secret = parent ? [NSMutableData dataWithLength:32] : [[NSData alloc] initWithBase64EncodedString:@(argv[3]) options:0];
        missingDeviceKey = [mode isEqual:@"missing"];
        wrongDeviceKey = [mode isEqual:@"wrong-device"];
        OSStatus status = [mode isEqual:@"helper"] ? LCProtectedKeychainStartWithRoot(home, uuid, secret, 1, 3) : LCProtectedKeychainStart(home, uuid, secret, 1, 3);
        if (missingDeviceKey) { CHECK(status == errSecItemNotFound); return 0; }
        if (wrongDeviceKey || [mode isEqual:@"wrong-token"] || [mode isEqual:@"corruption"]) { CHECK(status == errSecDecode); return 0; }
        CHECK(status == errSecSuccess);
        if ([mode isEqual:@"vector"]) {
            NSDictionary *q = @{K(kSecClass):K(kSecClassGenericPassword)};
            CHECK(LCProtectedItemCopyMatching(DICT(q), NULL) == errSecItemNotFound);
            return 0;
        }
        if ([mode hasPrefix:@"writer-"]) {
            for (NSUInteger i = 0; i < 8; i++) {
                NSDictionary *q = @{K(kSecClass): K(kSecClassGenericPassword), K(kSecAttrService): @"concurrent",
                    K(kSecAttrAccount): [mode stringByAppendingFormat:@"-%lu", (unsigned long)i]};
                CHECK(LCProtectedItemAdd(DICT(q), NULL) == errSecSuccess);
            }
            return 0;
        }
        if (!parent) {
            NSDictionary *q = @{K(kSecClass):K(kSecClassGenericPassword), K(kSecAttrService):@"updated-service", K(kSecReturnData):@YES};
            CFTypeRef found = NULL;
            CHECK(LCProtectedItemCopyMatching(DICT(q), &found) == errSecSuccess && [CFBridgingRelease(found) isEqual:value(@"updated-secret")]);
            NSMutableDictionary *raw = realmKeyQuery().mutableCopy;
            raw[K(kSecReturnData)] = @YES;
            CHECK(LCProtectedItemCopyMatching(DICT(raw), &found) == errSecSuccess && [CFBridgingRelease(found) isEqual:realmKeyValue(0xb0)]);
            return 0;
        }
        // Known-answer vectors produced with OpenSSL HKDF-SHA256 and AES-GCM,
        // zero token, 0xa1 device key, and the UUID above. The file contains an
        // empty v1 binary plist, salt 00..1f, nonce 00..0b and generation 0.
        CHECK([[LCProtectedKeychainChildRoot() base64EncodedStringWithOptions:0] isEqual:@"RMy79Co8T2bNqMoOBUCZUA1GfNO7f32L6yEZsBOyVn4="]);
        testCRUD();
        testKey();
        testRawKey();
        testPermanentKeyPair();
        testCertificateAndIdentity([@(argv[0]) stringByDeletingLastPathComponent]);
        NSURL *file = [home URLByAppendingPathComponent:@"SystemData/LCKeychain.lckc"];
        NSMutableData *ciphertext = [NSMutableData dataWithContentsOfURL:file];
        CHECK(ciphertext.length > 80);
        CHECK([ciphertext rangeOfData:realmKeyValue(0xb0) options:0 range:NSMakeRange(0, ciphertext.length)].location == NSNotFound);
        for (NSString *text in @[@"account-fixture", @"updated-secret", @"updated-service", @"internet-secret", @"key-fixture"]) {
            CHECK([ciphertext rangeOfData:value(text) options:0 range:NSMakeRange(0, ciphertext.length)].location == NSNotFound);
        }
        NSString *token = [secret base64EncodedStringWithOptions:0];
        NSURL *orphan = [home URLByAppendingPathComponent:@"SystemData/LCKeychain.lckc.tmp"];
        CHECK([value(@"incomplete staging data") writeToURL:orphan atomically:YES]);
        child(argv[0], "reopen", home, token);
        pid_t first = spawnChild(argv[0], "writer-1", home, token);
        pid_t second = spawnChild(argv[0], "writer-2", home, token);
        waitForChild(first);
        waitForChild(second);
        CHECK(![NSFileManager.defaultManager fileExistsAtPath:orphan.path]);
        NSDictionary *concurrent = @{K(kSecClass):K(kSecClassGenericPassword), K(kSecAttrService):@"concurrent",
            K(kSecMatchLimit):K(kSecMatchLimitAll), K(kSecReturnAttributes):@YES};
        CFTypeRef all = NULL;
        CHECK(LCProtectedItemCopyMatching(DICT(concurrent), &all) == errSecSuccess && [CFBridgingRelease(all) count] == 16);
        child(argv[0], "helper", home, [LCProtectedKeychainChildRoot() base64EncodedStringWithOptions:0]);
        child(argv[0], "wrong-device", home, token);
        child(argv[0], "missing", home, token);
        NSMutableData *bad = secret.mutableCopy;
        ((uint8_t *)bad.mutableBytes)[0] = 1;
        child(argv[0], "wrong-token", home, [bad base64EncodedStringWithOptions:0]);
        measureLookups();
        ((uint8_t *)ciphertext.mutableBytes)[ciphertext.length-1] ^= 1;
        CHECK([ciphertext writeToURL:file atomically:YES]);
        child(argv[0], "corruption", home, token);
        NSData *vector = [[NSData alloc] initWithBase64EncodedString:
            @"TENLQwABAAAAAAABAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8AAQIDBAUGBwgJCgsAAAAAAAAAAAp2cUvdi+i8C4poVApsJBdcVj0sWk83aAoxk8/yuMJZfGDaBOlNuXWz2XDpEGgGYHeunXLPqnOpvYDLU7VAvcmNccL95dSfIALi+4R7" options:0];
        CHECK([vector writeToURL:file atomically:YES]);
        child(argv[0], "vector", home, token);
        CHECK([NSFileManager.defaultManager removeItemAtURL:suite error:nil]);
        puts("Protected keychain CRUD, access policy, key references, encryption, restart and corruption checks passed.");
    }
    return 0;
}

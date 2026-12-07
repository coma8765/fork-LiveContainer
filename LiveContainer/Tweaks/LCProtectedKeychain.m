#import "LCProtectedKeychain.h"
#import <LiveContainerShared/LiveContainerShared-Swift.h>
#import "../LCSharedUtils.h"
#import "../LCProtectionPaths.h"
#import <CommonCrypto/CommonDigest.h>
#import <sys/stat.h>

#define K(key) ((__bridge NSString *)(key))

extern OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef *);
extern OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *);
extern SecKeyRef (*orig_SecKeyCreateWithData)(CFDataRef, CFDictionaryRef, CFErrorRef *);
extern SecKeyRef (*orig_SecKeyCreateRandomKey)(CFDictionaryRef, CFErrorRef *);

NSString * const LCProtectedDeviceKeyService = @"com.livecontainer.kc-device";
NSString * const LCProtectedUnlockedMarkerService = @"com.livecontainer.kc-unlocked";
static LCSealedKeychainStore *store;
static NSString *storeGroup;
static NSString *storeAccount;

static OSStatus deviceItem(NSString *group, NSString *account, NSString *service, CFStringRef accessibility, BOOL create, NSData **value) {
    NSMutableDictionary *query = [@{
        K(kSecClass): K(kSecClassGenericPassword), K(kSecAttrAccessGroup): group,
        K(kSecAttrService): service, K(kSecAttrAccount): account,
        K(kSecAttrAccessible): K(accessibility), K(kSecReturnData): @YES
    } mutableCopy];
    CFTypeRef result = NULL;
    OSStatus status = orig_SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (status == errSecItemNotFound && create) {
        uint8_t random[32];
        status = SecRandomCopyBytes(kSecRandomDefault, sizeof(random), random);
        if (status != errSecSuccess) return status;
        query[K(kSecValueData)] = [NSData dataWithBytes:random length:sizeof(random)];
        memset_s(random, sizeof(random), 0, sizeof(random));
        status = orig_SecItemAdd((__bridge CFDictionaryRef)query, &result);
        if (status == errSecDuplicateItem) return deviceItem(group, account, service, accessibility, NO, value);
    }
    NSData *data = CFBridgingRelease(result);
    if (status != errSecSuccess) return status;
    if (![data isKindOfClass:NSData.class] || data.length != 32) return errSecDecode;
    if (value) *value = data;
    return errSecSuccess;
}

static OSStatus start(NSURL *container, NSString *uuid, NSData *secret, BOOL derived, uint32_t version, NSInteger groupID) {
    if (store || !container.isFileURL || ![[NSUUID alloc] initWithUUIDString:uuid] ||
        ![uuid isEqual:container.lastPathComponent] || version != 1 || secret.length != 32 ||
        groupID < 0 || groupID >= 128) return errSecParam;
    NSString *team = LCSharedUtils.teamIdentifier;
    if (!team.length) return errSecMissingEntitlement;
    NSString *group = [team stringByAppendingString:@".com.kdt.livecontainer.shared"];
    if (groupID) group = [group stringByAppendingFormat:@".%ld", (long)groupID];
    NSURL *directory = LCProtectedSystemDirectory(container);
    NSFileManager *fm = NSFileManager.defaultManager;
    if (![fm createDirectoryAtURL:directory withIntermediateDirectories:NO attributes:nil error:nil] &&
        ![fm fileExistsAtPath:directory.path]) return errSecIO;
    struct stat directoryStat;
    if (lstat(directory.fileSystemRepresentation, &directoryStat) || !S_ISDIR(directoryStat.st_mode)) return errSecIO;
    NSURL *file = LCProtectedKeychainURL(directory);
    struct stat fileStat;
    BOOL exists = lstat(file.fileSystemRepresentation, &fileStat) == 0;
    if ((!exists && errno != ENOENT) || (exists && !S_ISREG(fileStat.st_mode))) return errSecIO;
    NSData *deviceKey;
    OSStatus status = deviceItem(group, uuid, LCProtectedDeviceKeyService, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, !exists, &deviceKey);
    if (status != errSecSuccess) return status;
    LCSealedKeychainStore *candidate = [[LCSealedKeychainStore alloc] initWithFile:file
                                                                          lockFile:LCProtectedKeychainLockURL(directory)
                                                                     temporaryFile:LCProtectedKeychainTemporaryURL(directory)
                                                                     containerUUID:uuid secret:secret derived:derived version:version deviceKey:deviceKey];
    if (!candidate) return errSecParam;
    status = [candidate prepare];
    if (status == errSecSuccess) {
        storeGroup = [group copy];
        storeAccount = [uuid copy];
        store = candidate;
    }
    return status;
}

OSStatus LCProtectedKeychainStart(NSURL *container, NSString *uuid, NSData *token, uint32_t version, NSInteger groupID) {
    return start(container, uuid, token, NO, version, groupID);
}
OSStatus LCProtectedKeychainStartWithRoot(NSURL *container, NSString *uuid, NSData *root, uint32_t version, NSInteger groupID) {
    return start(container, uuid, root, YES, version, groupID);
}
NSData *LCProtectedKeychainChildRoot(void) { return store.childRoot; }
BOOL LCProtectedKeychainIsActive(void) { return store != nil; }

static NSArray<NSString *> *primaryKeys(NSString *cls) {
    if ([cls isEqual:K(kSecClassGenericPassword)]) return @[K(kSecAttrAccount), K(kSecAttrService)];
    if ([cls isEqual:K(kSecClassInternetPassword)]) return @[K(kSecAttrAccount), K(kSecAttrServer), K(kSecAttrSecurityDomain), K(kSecAttrProtocol), K(kSecAttrAuthenticationType), K(kSecAttrPort), K(kSecAttrPath)];
    if ([cls isEqual:K(kSecClassKey)]) return @[K(kSecAttrKeyClass), K(kSecAttrKeyType), K(kSecAttrApplicationLabel), K(kSecAttrApplicationTag), K(kSecAttrKeySizeInBits)];
    if ([cls isEqual:K(kSecClassCertificate)] || [cls isEqual:K(kSecClassIdentity)]) return @[K(kSecAttrIssuer), K(kSecAttrSerialNumber)];
    return nil;
}

static NSSet *attributeKeys(void) {
    static NSSet *keys;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        keys = [NSSet setWithArray:@[K(kSecClass), K(kSecAttrAccessGroup), K(kSecAttrAccessible), K(kSecAttrSynchronizable),
                 K(kSecAttrAccount), K(kSecAttrService), K(kSecAttrGeneric), K(kSecAttrLabel),
                 K(kSecAttrDescription), K(kSecAttrComment), K(kSecAttrCreator), K(kSecAttrType),
                 K(kSecAttrIsInvisible), K(kSecAttrIsNegative), K(kSecAttrServer), K(kSecAttrSecurityDomain),
                 K(kSecAttrProtocol), K(kSecAttrAuthenticationType), K(kSecAttrPort), K(kSecAttrPath),
                 K(kSecAttrApplicationTag), K(kSecAttrApplicationLabel), K(kSecAttrKeyType),
                 K(kSecAttrKeyClass), K(kSecAttrKeySizeInBits), K(kSecAttrEffectiveKeySize),
                 K(kSecAttrIsPermanent), K(kSecAttrCanEncrypt), K(kSecAttrCanDecrypt), K(kSecAttrCanDerive),
                 K(kSecAttrCanSign), K(kSecAttrCanVerify), K(kSecAttrCanWrap), K(kSecAttrCanUnwrap),
                 K(kSecAttrIssuer), K(kSecAttrSerialNumber), K(kSecAttrSubject), K(kSecAttrPublicKeyHash),
                 K(kSecAttrCertificateType), K(kSecAttrCertificateEncoding), K(kSecAttrCreationDate), K(kSecAttrModificationDate)]];
    });
    return keys;
}

typedef NS_ENUM(NSInteger, ItemOperation) { InsertItem, FindItem, MatchWrite, ChangeItem };

static OSStatus validate(NSDictionary *q, ItemOperation op) {
    if (![q isKindOfClass:NSDictionary.class]) return errSecParam;
    NSString *cls = q[K(kSecClass)];
    if (cls && !primaryKeys(cls)) return errSecParam;
    if (!cls && op != ChangeItem && !q[K(kSecValuePersistentRef)] && !q[K(kSecValueRef)] && !q[K(kSecMatchItemList)]) return errSecParam;
    for (NSString *key in q) {
        id value = q[key];
        if ([attributeKeys() containsObject:key]) {
            if ([key isEqual:K(kSecAttrSynchronizable)]) {
                if ([value isEqual:K(kSecAttrSynchronizableAny)] && (op == FindItem || op == MatchWrite)) continue;
                if (![value isEqual:@NO]) return errSecParam;
            }
            if ([key isEqual:K(kSecAttrAccessible)] &&
                ![@[K(kSecAttrAccessibleWhenUnlocked), K(kSecAttrAccessibleWhenUnlockedThisDeviceOnly), K(kSecAttrAccessibleAfterFirstUnlock), K(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly)] containsObject:value]) return errSecParam;
            if (!([value isKindOfClass:NSString.class] || [value isKindOfClass:NSNumber.class] ||
                  [value isKindOfClass:NSData.class] || [value isKindOfClass:NSDate.class])) return errSecParam;
            if (op == ChangeItem && [@[K(kSecClass), K(kSecAttrCreationDate), K(kSecAttrModificationDate)] containsObject:key]) return errSecParam;
            continue;
        }
        if ([key isEqual:K(kSecValueData)] && (op == InsertItem || op == ChangeItem) && [value isKindOfClass:NSData.class]) continue;
        if ([key isEqual:K(kSecValueRef)] && op != ChangeItem) continue;
        if ([key isEqual:K(kSecValuePersistentRef)] && (op == FindItem || op == MatchWrite) && [value isKindOfClass:NSData.class]) continue;
        if ([key isEqual:K(kSecMatchItemList)] && (op == FindItem || op == MatchWrite) && [value isKindOfClass:NSArray.class]) continue;
        if ([key isEqual:K(kSecMatchLimit)] && op == FindItem &&
            [@[K(kSecMatchLimitOne), K(kSecMatchLimitAll)] containsObject:value]) continue;
        if ([key isEqual:K(kSecMatchCaseInsensitive)] && (op == FindItem || op == MatchWrite) && [value isKindOfClass:NSNumber.class]) continue;
        if ([key isEqual:K(kSecUseDataProtectionKeychain)] && [value isEqual:@YES]) continue;
        if ((op == InsertItem || op == FindItem) && [@[K(kSecReturnData), K(kSecReturnAttributes), K(kSecReturnRef), K(kSecReturnPersistentRef)] containsObject:key] && [value isKindOfClass:NSNumber.class]) continue;
        return errSecParam;
    }
    return errSecSuccess;
}

static OSStatus checkAccess(NSDictionary *attrs, BOOL *unlocked) {
    NSString *protection = attrs[K(kSecAttrAccessible)];
    if ([protection isEqual:K(kSecAttrAccessibleWhenUnlocked)] || [protection isEqual:K(kSecAttrAccessibleWhenUnlockedThisDeviceOnly)]) {
        // Check once per SecItem transaction so bulk queries do not fetch the
        // same marker for every matching row. Recheck on the next API call.
        if (*unlocked) return errSecSuccess;
        OSStatus status = deviceItem(storeGroup, storeAccount, LCProtectedUnlockedMarkerService, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, YES, NULL);
        *unlocked = status == errSecSuccess;
        return status;
    }
    return errSecSuccess;
}

static NSData *itemContext(NSDictionary *attrs) {
    NSMutableArray *fields = [NSMutableArray arrayWithObject:attrs[K(kSecClass)]];
    for (NSString *key in primaryKeys(attrs[K(kSecClass)])) {
        if (attrs[key]) [fields addObject:@[key, attrs[key]]];
    }
    return [NSPropertyListSerialization dataWithPropertyList:fields format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
}

static NSData *digest(NSData *data) {
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, hash);
    return [NSData dataWithBytes:hash length:sizeof(hash)];
}

static NSData *keyData(SecKeyRef key, NSMutableDictionary *attrs) {
    NSDictionary *properties = CFBridgingRelease(SecKeyCopyAttributes(key));
    for (NSString *name in @[K(kSecAttrKeyType), K(kSecAttrKeyClass), K(kSecAttrKeySizeInBits), K(kSecAttrEffectiveKeySize),
                              K(kSecAttrApplicationLabel), K(kSecAttrCanEncrypt), K(kSecAttrCanDecrypt), K(kSecAttrCanSign),
                              K(kSecAttrCanVerify), K(kSecAttrCanWrap), K(kSecAttrCanUnwrap), K(kSecAttrCanDerive)]) {
        if (properties[name]) attrs[name] = properties[name];
    }
    attrs[K(kSecAttrIsPermanent)] = @YES;
    return CFBridgingRelease(SecKeyCopyExternalRepresentation(key, NULL));
}

static NSData *certData(SecCertificateRef cert, NSMutableDictionary *attrs) {
    NSData *der = CFBridgingRelease(SecCertificateCopyData(cert));
    NSData *serial = CFBridgingRelease(SecCertificateCopySerialNumberData(cert, NULL));
    NSData *issuer = CFBridgingRelease(SecCertificateCopyNormalizedIssuerSequence(cert));
    if (!der || !serial || !issuer) return nil;
    attrs[K(kSecAttrSerialNumber)] = serial;
    attrs[K(kSecAttrIssuer)] = issuer;
    return der;
}

static NSData *material(NSDictionary *query, NSMutableDictionary *attrs) {
    NSString *cls = attrs[K(kSecClass)];
    id object = query[K(kSecValueRef)];
    NSData *value = query[K(kSecValueData)];
    if (object && value) return nil;
    if ([cls isEqual:K(kSecClassKey)]) {
        if (object && CFGetTypeID((__bridge CFTypeRef)object) != SecKeyGetTypeID()) return nil;
        id imported;
        if (!object && value) {
            // SecItem also accepts opaque key data. Symmetric secrets such as
            // a Realm encryption key need no SecKey algorithm or import.
            NSString *keyClass = attrs[K(kSecAttrKeyClass)];
            NSString *keyType = attrs[K(kSecAttrKeyType)];
            if (!keyType || !keyClass || [keyClass isEqual:K(kSecAttrKeyClassSymmetric)]) return value;
            imported = CFBridgingRelease(orig_SecKeyCreateWithData((__bridge CFDataRef)value, (__bridge CFDictionaryRef)@{
                K(kSecAttrKeyType): keyType, K(kSecAttrKeyClass): keyClass
            }, NULL));
            object = imported;
        }
        return object ? keyData((__bridge SecKeyRef)object, attrs) : nil;
    }
    if ([cls isEqual:K(kSecClassCertificate)]) {
        if (object && CFGetTypeID((__bridge CFTypeRef)object) != SecCertificateGetTypeID()) return nil;
        id certificate = object ?: (value ? CFBridgingRelease(SecCertificateCreateWithData(NULL, (__bridge CFDataRef)value)) : nil);
        return certificate ? certData((__bridge SecCertificateRef)certificate, attrs) : nil;
    }
    if ([cls isEqual:K(kSecClassIdentity)]) {
        if (!object || CFGetTypeID((__bridge CFTypeRef)object) != SecIdentityGetTypeID()) return nil;
        SecIdentityRef identity = (__bridge SecIdentityRef)object;
        SecCertificateRef certificate = NULL;
        SecKeyRef key = NULL;
        if (SecIdentityCopyCertificate(identity, &certificate) || !certificate) return nil;
        NSData *der = certData(certificate, attrs);
        CFRelease(certificate);
        if (!der || SecIdentityCopyPrivateKey(identity, &key) || !key) return nil;
        NSMutableDictionary *keyAttrs = [NSMutableDictionary dictionary];
        NSData *privateData = keyData(key, keyAttrs);
        CFRelease(key);
        if (!privateData) return nil;
        return [NSPropertyListSerialization dataWithPropertyList:@[der, privateData, keyAttrs] format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    }
    return object ? nil : (value ?: NSData.data);
}

static id reference(NSDictionary *attrs, NSData *value) {
    NSString *cls = attrs[K(kSecClass)];
    if ([cls isEqual:K(kSecClassCertificate)]) return CFBridgingRelease(SecCertificateCreateWithData(NULL, (__bridge CFDataRef)value));
    if ([cls isEqual:K(kSecClassKey)]) {
        NSString *keyClass = attrs[K(kSecAttrKeyClass)];
        NSString *keyType = attrs[K(kSecAttrKeyType)];
        if (!keyClass || !keyType) return nil;
        return CFBridgingRelease(orig_SecKeyCreateWithData((__bridge CFDataRef)value, (__bridge CFDictionaryRef)@{
            K(kSecAttrKeyType): keyType, K(kSecAttrKeyClass): keyClass
        }, NULL));
    }
    if ([cls isEqual:K(kSecClassIdentity)]) {
        NSArray *parts = [NSPropertyListSerialization propertyListWithData:value options:0 format:nil error:nil];
        if (![parts isKindOfClass:NSArray.class] || parts.count != 3) return nil;
        SecCertificateRef certificate = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)parts[0]);
        NSMutableDictionary *keyAttrs = [parts[2] mutableCopy];
        keyAttrs[K(kSecClass)] = K(kSecClassKey);
        id key = reference(keyAttrs, parts[1]);
        id identity = key && certificate ? CFBridgingRelease(SecIdentityCreate(NULL, certificate, (__bridge SecKeyRef)key)) : nil;
        if (certificate) CFRelease(certificate);
        return identity;
    }
    return nil;
}

static BOOL matches(NSDictionary *item, NSDictionary *query) {
    NSDictionary *attrs = item[@"a"];
    if (query[K(kSecValuePersistentRef)] && ![item[@"u"] isEqual:query[K(kSecValuePersistentRef)]]) return NO;
    if (query[K(kSecMatchItemList)] || query[K(kSecValueRef)]) {
        NSArray *candidates = query[K(kSecMatchItemList)] ?: @[query[K(kSecValueRef)]];
        BOOL found = NO;
        for (id candidate in candidates) {
            if ([candidate isKindOfClass:NSData.class] && [candidate isEqual:item[@"u"]]) { found = YES; break; }
            NSMutableDictionary *refAttrs = [@{K(kSecClass): attrs[K(kSecClass)]} mutableCopy];
            NSData *encoded = material(@{K(kSecValueRef):candidate}, refAttrs);
            if (encoded && [item[@"fingerprint"] isEqual:digest(encoded)]) { found = YES; break; }
        }
        if (!found) return NO;
    }
    for (NSString *key in query) {
        if (![attributeKeys() containsObject:key] || [key isEqual:K(kSecAttrAccessGroup)]) continue;
        id value = query[key];
        if ([key isEqual:K(kSecAttrSynchronizable)] && [value isEqual:K(kSecAttrSynchronizableAny)]) continue;
        id actual = attrs[key];
        if ([query[K(kSecMatchCaseInsensitive)] boolValue] && [actual isKindOfClass:NSString.class] && [value isKindOfClass:NSString.class]) {
            if ([actual caseInsensitiveCompare:value] != NSOrderedSame) return NO;
        } else if (![value isEqual:actual]) return NO;
    }
    return YES;
}

static OSStatus returned(NSDictionary *item, NSDictionary *query, id *result) {
    NSDictionary *attrs = item[@"a"];
    BOOL wantData = [query[K(kSecReturnData)] boolValue];
    BOOL wantAttrs = [query[K(kSecReturnAttributes)] boolValue];
    BOOL wantRef = [query[K(kSecReturnRef)] boolValue];
    BOOL wantID = [query[K(kSecReturnPersistentRef)] boolValue];
    if (!(wantData || wantAttrs || wantRef || wantID)) return errSecSuccess;
    // Identities contain both certificate and private-key material internally.
    // Only expose their Security.framework reference representation.
    if (wantData && [attrs[K(kSecClass)] isEqual:K(kSecClassIdentity)]) return errSecParam;
    NSMutableDictionary *combined = wantAttrs ? attrs.mutableCopy : [NSMutableDictionary dictionary];
    NSData *value;
    if (wantData || wantRef) {
        value = [store openValue:item[@"s"] itemID:item[@"u"] context:itemContext(attrs)];
        if (!value) return errSecDecode;
    }
    id ref;
    if (wantRef) {
        ref = reference(attrs, value);
        if (!ref) return errSecParam;
        combined[K(kSecValueRef)] = ref;
    }
    if (wantData) combined[K(kSecValueData)] = value;
    if (wantID) combined[K(kSecValuePersistentRef)] = item[@"u"];
    if (wantAttrs || wantRef + wantData + wantID > 1) *result = combined;
    else if (wantRef) *result = ref;
    else *result = wantID ? item[@"u"] : value;
    return errSecSuccess;
}

static BOOL hasDuplicate(NSArray *items, NSDictionary *attributes, NSData *except) {
    NSData *primary = itemContext(attributes);
    for (NSDictionary *item in items) {
        if (![item[@"u"] isEqual:except] && [primary isEqual:itemContext(item[@"a"])]) return YES;
    }
    return NO;
}

static NSMutableDictionary *attributesIn(NSDictionary *query) {
    NSMutableDictionary *attrs = [NSMutableDictionary dictionary];
    for (NSString *key in attributeKeys()) if (query[key]) attrs[key] = query[key];
    return attrs;
}

static OSStatus insert(NSMutableArray *items, NSDictionary *query, id *result, BOOL *unlocked) {
    NSMutableDictionary *attrs = attributesIn(query);
    id ref = query[K(kSecValueRef)];
    if (!attrs[K(kSecClass)] && ref) {
        CFTypeID type = CFGetTypeID((__bridge CFTypeRef)ref);
        if (type == SecKeyGetTypeID()) attrs[K(kSecClass)] = K(kSecClassKey);
        else if (type == SecCertificateGetTypeID()) attrs[K(kSecClass)] = K(kSecClassCertificate);
        else if (type == SecIdentityGetTypeID()) attrs[K(kSecClass)] = K(kSecClassIdentity);
    }
    if (!primaryKeys(attrs[K(kSecClass)])) return errSecParam;
    attrs[K(kSecAttrAccessGroup)] = storeGroup;
    attrs[K(kSecAttrSynchronizable)] = @NO;
    attrs[K(kSecAttrAccessible)] = attrs[K(kSecAttrAccessible)] ?: K(kSecAttrAccessibleWhenUnlocked);
    attrs[K(kSecAttrCreationDate)] = attrs[K(kSecAttrModificationDate)] = [NSDate date];
    if ([attrs[K(kSecClass)] isEqual:K(kSecClassGenericPassword)] || [attrs[K(kSecClass)] isEqual:K(kSecClassInternetPassword)]) {
        for (NSString *field in primaryKeys(attrs[K(kSecClass)])) {
            if (!attrs[field]) attrs[field] = [field isEqual:K(kSecAttrPort)] ? @0 : @"";
        }
    }
    OSStatus status = checkAccess(attrs, unlocked);
    if (status != errSecSuccess) return status;
    NSData *value = material(query, attrs);
    if (!value) return errSecParam;
    if (hasDuplicate(items, attrs, nil)) return errSecDuplicateItem;
    uuid_t uuid;
    [NSUUID.UUID getUUIDBytes:uuid];
    NSData *uid = [NSData dataWithBytes:uuid length:sizeof(uuid)];
    NSData *sealed = [store sealValue:value itemID:uid context:itemContext(attrs)];
    if (!sealed) return errSecInternalComponent;
    NSMutableDictionary *item = [@{@"a":attrs, @"u":uid, @"s":sealed} mutableCopy];
    if ([attrs[K(kSecClass)] isEqual:K(kSecClassKey)] || [attrs[K(kSecClass)] isEqual:K(kSecClassCertificate)] ||
        [attrs[K(kSecClass)] isEqual:K(kSecClassIdentity)]) item[@"fingerprint"] = digest(value);
    [items addObject:item];
    return returned(item, query, result);
}

OSStatus LCProtectedItemAdd(CFDictionaryRef parameters, CFTypeRef *result) {
    if (result) *result = NULL;
    NSDictionary *query = (__bridge NSDictionary *)parameters;
    OSStatus status = validate(query, InsertItem);
    if (status || !store) return status ?: errSecNotAvailable;
    __block id answer;
    status = [store performWrite:YES operation:^OSStatus(NSMutableArray *items) {
        id value;
        BOOL unlocked = NO;
        OSStatus operationStatus = insert(items, query, &value, &unlocked);
        answer = value;
        return operationStatus;
    }];
    if (!status && result && answer) *result = CFBridgingRetain(answer);
    return status;
}

OSStatus LCProtectedItemCopyMatching(CFDictionaryRef parameters, CFTypeRef *result) {
    if (result) *result = NULL;
    NSDictionary *query = (__bridge NSDictionary *)parameters;
    OSStatus status = validate(query, FindItem);
    if (status || !store) return status ?: errSecNotAvailable;
    __block id answer;
    status = [store performWrite:NO operation:^OSStatus(NSMutableArray *items) {
        BOOL all = [query[K(kSecMatchLimit)] isEqual:K(kSecMatchLimitAll)];
        NSMutableArray *results = [NSMutableArray array];
        BOOL found = NO;
        BOOL unlocked = NO;
        for (NSDictionary *item in items) {
            if (!matches(item, query)) continue;
            OSStatus check = checkAccess(item[@"a"], &unlocked);
            if (check != errSecSuccess) return check;
            found = YES;
            id value = nil;
            check = returned(item, query, &value);
            if (check != errSecSuccess) return check;
            if (!all) { answer = value; break; }
            if (value) [results addObject:value];
        }
        if (all && results.count) answer = results;
        return found ? errSecSuccess : errSecItemNotFound;
    }];
    if (!status && result && answer) *result = CFBridgingRetain(answer);
    return status;
}

OSStatus LCProtectedItemUpdate(CFDictionaryRef parameters, CFDictionaryRef changesRef) {
    NSDictionary *query = (__bridge NSDictionary *)parameters;
    NSDictionary *changes = (__bridge NSDictionary *)changesRef;
    OSStatus status = validate(query, MatchWrite);
    if (!status) status = validate(changes, ChangeItem);
    if (status || !store) return status ?: errSecNotAvailable;
    if (!changes.count) return errSecParam;
    return [store performWrite:YES operation:^OSStatus(NSMutableArray *items) {
        BOOL found = NO;
        BOOL unlocked = NO;
        for (NSUInteger i = 0; i < items.count; i++) {
            NSDictionary *item = items[i];
            if (!matches(item, query)) continue;
            NSDictionary *oldAttrs = item[@"a"];
            OSStatus check = checkAccess(oldAttrs, &unlocked);
            if (check) return check;
            NSString *cls = oldAttrs[K(kSecClass)];
            if ([cls isEqual:K(kSecClassKey)] || [cls isEqual:K(kSecClassCertificate)] || [cls isEqual:K(kSecClassIdentity)]) {
                NSArray *editable = @[K(kSecAttrAccessible), K(kSecAttrLabel), K(kSecAttrApplicationTag), K(kSecValueData)];
                for (NSString *key in changes) if (![editable containsObject:key]) return errSecParam;
            }
            NSMutableDictionary *attrs = [oldAttrs mutableCopy];
            [attrs addEntriesFromDictionary:attributesIn(changes)];
            attrs[K(kSecAttrAccessGroup)] = storeGroup;
            attrs[K(kSecAttrModificationDate)] = [NSDate date];
            if ((check = checkAccess(attrs, &unlocked))) return check;
            NSData *value = changes[K(kSecValueData)];
            if (value) {
                if ([attrs[K(kSecClass)] isEqual:K(kSecClassIdentity)]) return errSecParam;
                value = material(changes, attrs);
            } else {
                value = [store openValue:item[@"s"] itemID:item[@"u"] context:itemContext(oldAttrs)];
            }
            if (!value) return errSecDecode;
            if (hasDuplicate(items, attrs, item[@"u"])) return errSecDuplicateItem;
            NSData *sealed = [store sealValue:value itemID:item[@"u"] context:itemContext(attrs)];
            if (!sealed) return errSecInternalComponent;
            NSMutableDictionary *updated = [item mutableCopy];
            updated[@"a"] = attrs;
            updated[@"s"] = sealed;
            if (item[@"fingerprint"]) updated[@"fingerprint"] = digest(value);
            items[i] = updated;
            found = YES;
        }
        return found ? errSecSuccess : errSecItemNotFound;
    }];
}

OSStatus LCProtectedItemDelete(CFDictionaryRef parameters) {
    NSDictionary *query = (__bridge NSDictionary *)parameters;
    OSStatus status = validate(query, MatchWrite);
    if (status || !store) return status ?: errSecNotAvailable;
    return [store performWrite:YES operation:^OSStatus(NSMutableArray *items) {
        NSMutableIndexSet *removed = [NSMutableIndexSet indexSet];
        BOOL unlocked = NO;
        for (NSUInteger i = 0; i < items.count; i++) {
            if (!matches(items[i], query)) continue;
            OSStatus check = checkAccess(items[i][@"a"], &unlocked);
            if (check) return check;
            [removed addIndex:i];
        }
        [items removeObjectsAtIndexes:removed];
        return removed.count ? errSecSuccess : errSecItemNotFound;
    }];
}

static BOOL keyParameterPolicy(NSDictionary *params) {
    if (![params isKindOfClass:NSDictionary.class] || params[K(kSecAttrTokenID)] || params[K(kSecAttrAccessControl)] ||
        [params[K(kSecAttrSynchronizable)] boolValue] || [params[K(kSecAttrIsSensitive)] boolValue] ||
        (params[K(kSecAttrIsExtractable)] && ![params[K(kSecAttrIsExtractable)] boolValue])) return NO;
    id accessible = params[K(kSecAttrAccessible)];
    if (accessible && ![@[K(kSecAttrAccessibleWhenUnlocked), K(kSecAttrAccessibleWhenUnlockedThisDeviceOnly),
                          K(kSecAttrAccessibleAfterFirstUnlock), K(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly)] containsObject:accessible]) return NO;
    for (NSString *key in @[K(kSecPrivateKeyAttrs), K(kSecPublicKeyAttrs)]) {
        if (params[key] && !keyParameterPolicy(params[key])) return NO;
    }
    return YES;
}

static SecKeyRef keyError(OSStatus status, CFErrorRef *error) {
    if (error) *error = CFErrorCreate(NULL, kCFErrorDomainOSStatus, status, NULL);
    return NULL;
}

static NSMutableDictionary *temporaryKeyParameters(NSDictionary *params) {
    NSMutableDictionary *temporary = [params mutableCopy];
    [temporary removeObjectForKey:K(kSecAttrAccessGroup)];
    temporary[K(kSecAttrIsPermanent)] = @NO;
    for (NSString *name in @[K(kSecPrivateKeyAttrs), K(kSecPublicKeyAttrs)]) {
        if (params[name]) temporary[name] = temporaryKeyParameters(params[name]);
    }
    return temporary;
}

static OSStatus storeKey(NSMutableArray *items, SecKeyRef key, NSDictionary *options, BOOL *unlocked) {
    NSMutableDictionary *q = attributesIn(options);
    q[K(kSecClass)] = K(kSecClassKey);
    q[K(kSecValueRef)] = (__bridge id)key;
    id unused;
    return insert(items, q, &unused, unlocked);
}

SecKeyRef LCProtectedKeyCreateRandomKey(CFDictionaryRef parameters, CFErrorRef *error) {
    NSDictionary *params = (__bridge NSDictionary *)parameters;
    if (!keyParameterPolicy(params)) return keyError(errSecParam, error);
    NSDictionary *tmp = temporaryKeyParameters(params);
    SecKeyRef key = orig_SecKeyCreateRandomKey((__bridge CFDictionaryRef)tmp, error);
    if (!key) return NULL;
    NSMutableDictionary *privateOpts = [params mutableCopy];
    [privateOpts addEntriesFromDictionary:params[K(kSecPrivateKeyAttrs)] ?: @{}];
    NSMutableDictionary *publicOpts = [params mutableCopy];
    [publicOpts addEntriesFromDictionary:params[K(kSecPublicKeyAttrs)] ?: @{}];
    BOOL persistPrivate = [privateOpts[K(kSecAttrIsPermanent)] boolValue], persistPublic = [publicOpts[K(kSecAttrIsPermanent)] boolValue];
    if (!persistPublic && !persistPrivate) return key;
    OSStatus status = [store performWrite:YES operation:^OSStatus(NSMutableArray *items) {
        BOOL unlocked = NO;
        OSStatus result = persistPrivate ? storeKey(items, key, privateOpts, &unlocked) : errSecSuccess;
        if (result || !persistPublic) return result;
        SecKeyRef publicKey = SecKeyCopyPublicKey(key);
        if (!publicKey) return errSecParam;
        result = storeKey(items, publicKey, publicOpts, &unlocked);
        CFRelease(publicKey);
        return result;
    }];
    if (status == errSecSuccess) return key;
    CFRelease(key);
    return keyError(status, error);
}

SecKeyRef LCProtectedKeyCreateWithData(CFDataRef data, CFDictionaryRef parameters, CFErrorRef *error) {
    NSDictionary *params = (__bridge NSDictionary *)parameters;
    if (!keyParameterPolicy(params) || params[K(kSecPrivateKeyAttrs)] || params[K(kSecPublicKeyAttrs)]) return keyError(errSecParam, error);
    SecKeyRef key = orig_SecKeyCreateWithData(data, (__bridge CFDictionaryRef)temporaryKeyParameters(params), error);
    if (!key || ![params[K(kSecAttrIsPermanent)] boolValue]) return key;
    OSStatus status = [store performWrite:YES operation:^OSStatus(NSMutableArray *items) {
        BOOL unlocked = NO;
        return storeKey(items, key, params, &unlocked);
    }];
    if (!status) return key;
    CFRelease(key);
    return keyError(status, error);
}

OSStatus LCProtectedKeyGeneratePair(CFDictionaryRef params, SecKeyRef *publicKey, SecKeyRef *privateKey) {
    if (publicKey) *publicKey = NULL;
    if (privateKey) *privateKey = NULL;
    CFErrorRef error = NULL;
    SecKeyRef key = LCProtectedKeyCreateRandomKey(params, &error);
    if (!key) {
        OSStatus status = error ? (OSStatus)CFErrorGetCode(error) : errSecParam;
        if (error) CFRelease(error);
        return status;
    }
    if (publicKey) *publicKey = SecKeyCopyPublicKey(key);
    if (privateKey) *privateKey = key;
    else CFRelease(key);
    return errSecSuccess;
}

#import <Foundation/Foundation.h>
#import <Security/Security.h>

NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT NSString * const LCProtectedDeviceKeyService;
FOUNDATION_EXPORT NSString * const LCProtectedUnlockedMarkerService;
OSStatus LCProtectedKeychainStart(NSURL *containerURL, NSString *containerUUID, NSData *token, uint32_t version, NSInteger keychainGroupId);
OSStatus LCProtectedKeychainStartWithRoot(NSURL *containerURL, NSString *containerUUID, NSData *root, uint32_t version, NSInteger keychainGroupId);
NSData * _Nullable LCProtectedKeychainChildRoot(void);
BOOL LCProtectedKeychainIsActive(void);
OSStatus LCProtectedItemAdd(CFDictionaryRef attributes, CFTypeRef _Nullable * _Nullable result);
OSStatus LCProtectedItemCopyMatching(CFDictionaryRef query, CFTypeRef _Nullable * _Nullable result);
OSStatus LCProtectedItemUpdate(CFDictionaryRef query, CFDictionaryRef changes);
OSStatus LCProtectedItemDelete(CFDictionaryRef query);
SecKeyRef _Nullable LCProtectedKeyCreateRandomKey(CFDictionaryRef params, CFErrorRef _Nullable * _Nullable error) CF_RETURNS_RETAINED;
SecKeyRef _Nullable LCProtectedKeyCreateWithData(CFDataRef value, CFDictionaryRef params, CFErrorRef _Nullable * _Nullable error) CF_RETURNS_RETAINED;
OSStatus LCProtectedKeyGeneratePair(CFDictionaryRef params, SecKeyRef _Nullable * _Nullable publicKey, SecKeyRef _Nullable * _Nullable privateKey);
NS_ASSUME_NONNULL_END

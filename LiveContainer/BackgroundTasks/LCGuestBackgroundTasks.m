#import "LCGuestBackgroundTasks.h"
#import "LCBackgroundRegistry.h"
#import "../utils.h"
#import <Security/Security.h>
static BOOL fail(NSError **error, NSString *message) {
    if (error) *error = [NSError errorWithDomain:@"LiveContainer.BackgroundTasks" code:1 userInfo:@{NSLocalizedDescriptionKey:message}];
    return NO;
}
@implementation LCGuestBackgroundTasks
+ (BOOL)replaceTasks:(NSArray<NSDictionary *> *)tasks error:(NSError **)error {
    if (!NSUserDefaults.lcGuestAppId) return fail(error, @"This API must run inside a guest.");
    NSDictionary *manifest = @{@"version":@1, @"tasks":tasks ?: @[]};
    if (![LCBackgroundRegistry validatedTasks:manifest]) return fail(error, @"Invalid background task declarations.");
    NSData *data = [NSJSONSerialization dataWithJSONObject:manifest options:0 error:error];
    if (!data || data.length > 65536) return fail(error, @"The task registry is too large.");
    NSURL *url = [[NSURL fileURLWithPath:NSHomeDirectory() isDirectory:YES] URLByAppendingPathComponent:LCBackgroundManifestPath];
    if (![NSFileManager.defaultManager createDirectoryAtURL:url.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:error]) return NO;
    return [data writeToURL:url options:NSDataWritingAtomic|NSDataWritingFileProtectionCompleteUntilFirstUserAuthentication error:error];
}
+ (BOOL)setAuthorization:(NSString *)authorization forTask:(NSString *)identifier error:(NSError **)error {
    if (!NSUserDefaults.lcGuestAppId || ![LCBackgroundRegistry validatedTasks:@{@"version":@1, @"tasks":@[@{@"id":identifier ?: @"", @"handler":@"https-post", @"url":@"https://localhost/"}]}]) return fail(error,@"Invalid guest task identifier.");
    if (authorization && (![authorization isKindOfClass:NSString.class] || authorization.length > 8192 || [authorization rangeOfCharacterFromSet:NSCharacterSet.newlineCharacterSet].location != NSNotFound)) return fail(error,@"Invalid authorization header.");
    NSString *account = [NSString stringWithFormat:@"%@/%@", NSHomeDirectory().lastPathComponent, identifier];
    NSDictionary *query = @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword, (__bridge id)kSecAttrService:@"LiveContainer.BackgroundTasks", (__bridge id)kSecAttrAccount:account};
    OSStatus status;
    if (!authorization) status = SecItemDelete((__bridge CFDictionaryRef)query);
    else {
        NSDictionary *value = @{(__bridge id)kSecValueData:[authorization dataUsingEncoding:NSUTF8StringEncoding], (__bridge id)kSecAttrAccessible:(__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly};
        status = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)value);
        if (status == errSecItemNotFound) { NSMutableDictionary *add = query.mutableCopy; [add addEntriesFromDictionary:value]; status = SecItemAdd((__bridge CFDictionaryRef)add, NULL); }
    }
    if (status == errSecSuccess || (!authorization && status == errSecItemNotFound)) return YES;
    return fail(error,@"Unable to store the task authorization in Keychain.");
}
@end

#import "LCSigningIdentity.h"
#import <TargetConditionals.h>

NSString *const LCSigningIdentityBookmarkKey = @"LCJITLessIdentityBookmark";
static const NSUInteger LCIdentitySizeLimit = 1024 * 1024;
static void LCIdentityError(NSError **error, NSString *message) {
    if (error) *error = [NSError errorWithDomain:@"LiveContainer.SigningIdentity" code:1
        userInfo:@{NSLocalizedDescriptionKey: message}];
}
@implementation LCSigningIdentity
+ (instancetype)identityWithCertificateData:(NSData *)data password:(NSString *)password {
    if (![data isKindOfClass:NSData.class] || data.length == 0 || data.length > LCIdentitySizeLimit ||
        ![password isKindOfClass:NSString.class] || password.length > 4096) return nil;
    LCSigningIdentity *identity = [self new];
    identity->_certificateData = data.copy;
    identity->_password = password.copy;
    return identity;
}
+ (instancetype)identityFromData:(NSData *)data error:(NSError **)error {
    if (![data isKindOfClass:NSData.class] || data.length > LCIdentitySizeLimit + 32768) {
        LCIdentityError(error, @"The signing identity is too large."); return nil;
    }
    NSDictionary *values = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
    if (![values isKindOfClass:NSDictionary.class] || ![values[@"version"] isEqual:@1]) {
        LCIdentityError(error, @"Invalid signing identity format."); return nil;
    }
    LCSigningIdentity *identity = [self identityWithCertificateData:values[@"certificateData"] password:values[@"password"]];
    if (!identity) LCIdentityError(error, @"Invalid signing identity fields.");
    return identity;
}
- (NSData *)serializedData {
    return [NSPropertyListSerialization dataWithPropertyList:@{@"version": @1,
        @"certificateData": self.certificateData, @"password": self.password}
        format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
}
- (NSData *)bookmarkInDirectory:(NSURL *)directory error:(NSError **)error {
    if (!directory.isFileURL) { LCIdentityError(error, @"A private file directory is required."); return nil; }
    NSFileManager *fm = NSFileManager.defaultManager;
    NSDictionary *attributes = [fm attributesOfItemAtPath:directory.path error:nil];
    if (attributes && ![attributes[NSFileType] isEqual:NSFileTypeDirectory]) {
        LCIdentityError(error, @"The identity directory must not be a symlink or file."); return nil;
    }
    if (![fm createDirectoryAtURL:directory withIntermediateDirectories:YES
        attributes:@{NSFilePosixPermissions: @0700} error:error]) return nil;
    if (![fm setAttributes:@{NSFilePosixPermissions: @0700} ofItemAtPath:directory.path error:error]) return nil;
    NSURL *file = [directory URLByAppendingPathComponent:@"SigningIdentity.plist"];
    attributes = [fm attributesOfItemAtPath:file.path error:nil];
    if (attributes && ![attributes[NSFileType] isEqual:NSFileTypeRegular]) {
        LCIdentityError(error, @"The identity must be a regular private file."); return nil;
    }
    NSData *encoded = self.serializedData;
    // Preserve the inode while concurrently launched guests resolve their bookmarks.
    NSDictionary *existing = nil;
    if ([attributes[NSFileSize] unsignedLongLongValue] <= LCIdentitySizeLimit + 32768) {
        existing = [NSDictionary dictionaryWithContentsOfURL:file];
    }
    NSDictionary *values = [NSPropertyListSerialization propertyListWithData:encoded options:0 format:NULL error:nil];
    if (![existing isEqualToDictionary:values]) {
        NSDataWritingOptions options = NSDataWritingAtomic;
#if TARGET_OS_IPHONE
        options |= NSDataWritingFileProtectionCompleteUntilFirstUserAuthentication;
#endif
        if (![encoded writeToURL:file options:options error:error]) return nil;
    }
    if (![fm setAttributes:@{NSFilePosixPermissions: @0600} ofItemAtPath:file.path error:error]) return nil;
    // Same security-scoped bookmark option used for the existing guest/container handoff.
    return [file bookmarkDataWithOptions:(1 << 11) includingResourceValuesForKeys:nil relativeToURL:nil error:error];
}
+ (instancetype)consumeLaunchRequest:(NSMutableDictionary *)request error:(NSError **)error {
    id bookmark = request[LCSigningIdentityBookmarkKey];
    [request removeObjectForKey:LCSigningIdentityBookmarkKey];
    if (!bookmark) return nil;
    if (![bookmark isKindOfClass:NSData.class] || [bookmark length] > LCIdentitySizeLimit) {
        LCIdentityError(error, @"Invalid signing identity bookmark."); return nil;
    }
    BOOL stale = NO;
    NSURL *file = [NSURL URLByResolvingBookmarkData:bookmark options:0 relativeToURL:nil bookmarkDataIsStale:&stale error:error];
    if (!file || ![file startAccessingSecurityScopedResource]) {
        LCIdentityError(error, @"Unable to access the LiveContainer signing identity."); return nil;
    }
    @try {
        NSNumber *size;
        if (![file getResourceValue:&size forKey:NSURLFileSizeKey error:error] || size.unsignedLongLongValue > LCIdentitySizeLimit + 32768) {
            LCIdentityError(error, @"Invalid signing identity file size."); return nil;
        }
        NSData *data = [NSData dataWithContentsOfURL:file options:0 error:error];
        return data ? [self identityFromData:data error:error] : nil;
    } @finally { [file stopAccessingSecurityScopedResource]; }
}
@end

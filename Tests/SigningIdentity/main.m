#import <Foundation/Foundation.h>
#import <sys/stat.h>
#import "LCSigningIdentity.h"
static void require(BOOL condition, NSString *message) {
    if (!condition) { NSLog(@"FAIL: %@", message); exit(1); }
}
int main(void) { @autoreleasepool {
    NSData *bytes = [@"test identity transport bytes" dataUsingEncoding:NSUTF8StringEncoding];
    LCSigningIdentity *identity = [LCSigningIdentity identityWithCertificateData:bytes password:@""];
    require(identity != nil, @"Empty PKCS#12 password is valid");
    NSError *error = nil;
    LCSigningIdentity *decoded = [LCSigningIdentity identityFromData:identity.serializedData error:&error];
    require(decoded && !error && [decoded.certificateData isEqual:bytes] && [decoded.password isEqual:@""], @"Identity round trip");
    require(![LCSigningIdentity identityWithCertificateData:NSData.data password:@"x"], @"Reject empty certificate");
    require(![LCSigningIdentity identityFromData:[@"malformed" dataUsingEncoding:NSUTF8StringEncoding] error:&error] && error, @"Reject malformed property list");
    NSData *invalid = [NSPropertyListSerialization dataWithPropertyList:@{@"version": @1, @"certificateData": @"wrong type", @"password": @"x"} format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    error = nil;
    require(![LCSigningIdentity identityFromData:invalid error:&error] && error, @"Reject invalid field types");
    NSMutableDictionary *request = [@{@"selected": @"guest", LCSigningIdentityBookmarkKey: @"invalid capability"} mutableCopy];
    error = nil;
    require(![LCSigningIdentity consumeLaunchRequest:request error:&error] && error, @"Reject invalid capability");
    require(!request[LCSigningIdentityBookmarkKey] && [request[@"selected"] isEqual:@"guest"], @"Strip capability on failure, preserve launch metadata");
    error = nil;
    require(![LCSigningIdentity consumeLaunchRequest:request error:&error] && !error, @"Legacy launch without capability remains valid");
    NSURL *directory = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString] isDirectory:YES];
    // Unsandboxed macOS may refuse scoped bookmark creation; file invariants still apply.
    [identity bookmarkInDirectory:directory error:nil];
    NSURL *file = [directory URLByAppendingPathComponent:@"SigningIdentity.plist"];
    struct stat before, after, folder;
    require(stat(file.path.fileSystemRepresentation, &before) == 0, @"Protected file exists");
    require(stat(directory.path.fileSystemRepresentation, &folder) == 0 && (folder.st_mode & 0777) == 0700, @"Directory mode 0700");
    require((before.st_mode & 0777) == 0600, @"File mode 0600");
    [identity bookmarkInDirectory:directory error:nil];
    require(stat(file.path.fileSystemRepresentation, &after) == 0 && before.st_ino == after.st_ino, @"Unchanged identity retains its inode for concurrent launches");
    [NSFileManager.defaultManager removeItemAtURL:file error:nil];
    NSURL *other = [directory URLByAppendingPathComponent:@"other"];
    [@"unrelated" writeToURL:other atomically:YES encoding:NSUTF8StringEncoding error:nil];
    [NSFileManager.defaultManager createSymbolicLinkAtURL:file withDestinationURL:other error:nil];
    error = nil;
    require(![identity bookmarkInDirectory:directory error:&error] && error, @"Reject identity symlinks");
    require([[NSString stringWithContentsOfURL:other encoding:NSUTF8StringEncoding error:nil] isEqual:@"unrelated"], @"Do not overwrite the symlink target");
    [NSFileManager.defaultManager removeItemAtURL:directory error:nil];
    puts("Signing identity transport checks passed");
    return 0;
} }

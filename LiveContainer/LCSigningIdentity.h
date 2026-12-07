#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT NSString *const LCSigningIdentityBookmarkKey;
/// Transport for the identity already validated by LiveContainer's certificate importer.
/// Never put the serialized identity itself in an extension launch request or log it.
@interface LCSigningIdentity : NSObject
@property(nonatomic, readonly, copy) NSData *certificateData;
@property(nonatomic, readonly, copy) NSString *password;
+ (nullable instancetype)identityWithCertificateData:(NSData *)data password:(NSString *)password;
+ (nullable instancetype)identityFromData:(NSData *)data error:(NSError **)error;
- (NSData *)serializedData;
- (nullable NSData *)bookmarkInDirectory:(NSURL *)directory error:(NSError **)error;
/// Removes the private capability even when resolving it fails, before the caller logs the request.
+ (nullable instancetype)consumeLaunchRequest:(NSMutableDictionary *)request error:(NSError **)error;
@end
NS_ASSUME_NONNULL_END

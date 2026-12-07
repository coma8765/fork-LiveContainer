#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface LCProtectionVault : NSObject
@property (class, nonatomic, readonly) BOOL isAvailable;
@property (class, nonatomic, readonly) BOOL requiresScopedLaunches;
// Presentation caches never authorize a process or a bookmark.
+ (BOOL)requiresScopedLaunchesForAuthorization;
+ (void)invalidateCachedPolicy;

+ (BOOL)isProtectedContainer:(NSString *)container;
+ (BOOL)enrollNewContainer:(NSString *)container forApp:(NSString *)relativeBundlePath group:(NSInteger)group error:(NSError **)error
    NS_SWIFT_NAME(enrollNewContainer(_:forApp:group:));
+ (nullable NSData *)launchTokenForContainer:(NSString *)container forApp:(NSString *)relativeBundlePath error:(NSError **)error
    NS_SWIFT_NAME(launchToken(forContainer:forApp:));
+ (BOOL)deleteTokenForContainer:(NSString *)container error:(NSError **)error
    NS_SWIFT_NAME(deleteToken(forContainer:));
+ (BOOL)clearGuestKeychainWithError:(NSError **)error NS_SWIFT_NAME(clearGuestKeychain());
+ (void)removeVaultAccessFromCloneEntitlements:(NSMutableDictionary *)entitlements;
@end

NS_ASSUME_NONNULL_END

#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
/// Call inside a running guest. Approval is controlled separately by the host UI.
@interface LCGuestBackgroundTasks : NSObject
/// Replace this container's full task list (including [] to unregister everything).
/// Each task: id, handler="https-post", url (HTTPS), body (optional JSON object),
/// authenticated (optional bool). Unknown fields/handlers are rejected.
+ (BOOL)replaceTasks:(NSArray<NSDictionary *> *)tasks error:(NSError **)error;
/// Store a complete Authorization header in the guest's virtualized Keychain.
/// Supply nil to remove it. Never put credentials in the task manifest.
+ (BOOL)setAuthorization:(nullable NSString *)authorization forTask:(NSString *)identifier error:(NSError **)error;
@end
NS_ASSUME_NONNULL_END

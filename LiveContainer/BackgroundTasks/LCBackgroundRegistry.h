#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT NSString *const LCBackgroundManifestPath;
/// Data-only declarations. A guest never supplies executable code to a cold host.
@interface LCBackgroundRegistry : NSObject
+ (nullable NSArray<NSDictionary *> *)validatedTasks:(id)manifest;
+ (NSArray<NSDictionary *> *)tasksInRoot:(NSURL *)root;
+ (NSArray<NSDate *> *)nextSlotsAfter:(NSDate *)date calendar:(NSCalendar *)calendar;
+ (NSString *)nightForDate:(NSDate *)date calendar:(NSCalendar *)calendar;
/// Atomic, persistent, cross-process claim; cancellation also consumes the night.
+ (BOOL)claimNight:(NSString *)night directory:(NSURL *)directory;
@end
NS_ASSUME_NONNULL_END

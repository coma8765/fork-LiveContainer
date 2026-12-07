#import <Foundation/Foundation.h>
@interface LCBackgroundTaskHost : NSObject
+ (void)startWithHome:(NSString *)home group:(NSURL *)group team:(NSString *)team;
/// Called from host settings after consent changes; never prompts on a cold wake.
+ (void)consentChanged;
@end

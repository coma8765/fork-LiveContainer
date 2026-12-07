// Standalone Simulator harness: exercises the real host warning/generation paths
// with a notification-center double; it does NOT simulate iOS overnight delivery.
#import <UIKit/UIKit.h>
#import "../../LiveContainer/BackgroundTasks/LCBackgroundTaskHost.m"
static void check(BOOL value, NSString *message) { if (!value) { NSLog(@"FAIL %@",message); exit(1); } }
@interface LCTestTask : NSObject
@property NSUInteger completions;
@property BOOL success;
@end
@implementation LCTestTask
- (void)setTaskCompletedWithSuccess:(BOOL)success { self.completions++; self.success=success; }
@end
@interface LCTestCenter : NSObject
@property (weak) id delegate;
@property UNNotificationRequest *warning;
@end
@implementation LCTestCenter
- (void)getNotificationCategoriesWithCompletionHandler:(void (^)(NSSet *))completion { completion([NSSet set]); }
- (void)setNotificationCategories:(NSSet *)categories {}
- (void)addNotificationRequest:(UNNotificationRequest *)request withCompletionHandler:(void (^)(NSError *))completion { self.warning=request; completion(nil); }
- (void)removeDeliveredNotificationsWithIdentifiers:(NSArray *)identifiers {}
@end
@interface LCTestResponse : NSObject
@property UNNotification *notification;
@property NSString *actionIdentifier;
@end
@implementation LCTestResponse
@end
@interface LCTestNotification : NSObject
@property UNNotificationRequest *request;
@end
@implementation LCTestNotification
@end
@interface LCProbeHost : LCBackgroundTaskHost
@property NSUInteger executions;
@property NSTimeInterval started;
@property NSTimeInterval executionDelay;
@end
@implementation LCProbeHost
- (void)runIndex:(NSUInteger)index generation:(NSUInteger)generation {
    self.executions++; self.executionDelay = NSProcessInfo.processInfo.systemUptime-self.started;
    [self finish:YES];
}
@end
@interface LCTestDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@property NSArray *probes;
@end
@implementation LCTestDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    application.idleTimerDisabled=YES;
    self.window=[[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds]; self.window.rootViewController=[UIViewController new]; [self.window makeKeyAndVisible];
    NSMutableArray *probes=[NSMutableArray array];
    for (NSUInteger i=0;i<2;i++) {
        LCProbeHost *probe=[LCProbeHost new]; probe.bundle=NSBundle.mainBundle; probe.center=(id)[LCTestCenter new]; probe.active=(id)[LCTestTask new]; probe.night=@"test-night"; probe.generation=1;
        probe.stateDirectory=[NSURL fileURLWithPath:NSTemporaryDirectory()]; probe.snapshot=@[@{}]; probe.started=NSProcessInfo.processInfo.systemUptime;
        [probe warn:1]; [probes addObject:probe];
    }
    self.probes=probes;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,2*NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        LCProbeHost *cancelled=self.probes[1]; LCTestCenter *center=(id)cancelled.center;
        check(center.warning.content.categoryIdentifier.length>0,@"warning has cancel category");
        LCTestNotification *notification=[LCTestNotification new]; notification.request=center.warning;
        LCTestResponse *response=[LCTestResponse new]; response.notification=(id)notification; response.actionIdentifier=cancelID;
        [cancelled userNotificationCenter:cancelled.center didReceiveNotificationResponse:(id)response withCompletionHandler:^{}];
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,55*NSEC_PER_SEC),dispatch_get_main_queue(), ^{
        check(((LCProbeHost *)self.probes[0]).executions==0,@"no work before full minute");
        check(((LCProbeHost *)self.probes[1]).executions==0,@"cancelled batch did no work");
        NSLog(@"PASS warning pending before 60 seconds");
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,63*NSEC_PER_SEC),dispatch_get_main_queue(), ^{
        LCProbeHost *normal=self.probes[0], *cancelled=self.probes[1];
        check(normal.executions==1 && normal.executionDelay>=60,@"one execution after full minute");
        check(cancelled.executions==0 && !cancelled.active,@"cancel invalidates pending timer");
        NSLog(@"PASS Simulator host warning: minute delay, single dispatch, Cancel suppresses dispatch");
        NSString *result=[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/result.txt"];
        [@"PASS minute warning, one dispatch, cancel suppresses dispatch" writeToFile:result atomically:YES encoding:NSUTF8StringEncoding error:nil];
    });
    return YES;
}
@end
int main(int argc,char **argv) { @autoreleasepool { return UIApplicationMain(argc,argv,nil,NSStringFromClass(LCTestDelegate.class)); } }

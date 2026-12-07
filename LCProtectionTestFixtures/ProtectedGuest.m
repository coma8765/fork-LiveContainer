#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <unistd.h>

@interface LCFixtureDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation LCFixtureDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [UIViewController new];
    [self.window makeKeyAndVisible];
    // Exercise the guest's public Security API after UIKit has initialized.
    NSString *home = @(getenv("HOME"));
    NSString *documents = [home stringByAppendingPathComponent:@"Documents"];
    NSString *receipt = [documents stringByAppendingPathComponent:@"launch-receipt.plist"];
    NSDictionary *settings = [NSDictionary dictionaryWithContentsOfFile:[documents stringByAppendingPathComponent:@"fixture-settings.plist"]];
    BOOL reopening = [[NSFileManager defaultManager] fileExistsAtPath:receipt];
    NSDictionary *item = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: settings[@"service"] ?: @"fixture.launch",
        (__bridge id)kSecAttrAccount: @"fixture.account"
    };
    NSString *secret = settings[@"value"] ?: @"sample credential for protected launch test";
    NSData *value = [secret dataUsingEncoding:NSUTF8StringEncoding];
    OSStatus add = errSecSuccess;
    if (!reopening) {
        NSMutableDictionary *attributes = [item mutableCopy];
        attributes[(__bridge id)kSecValueData] = value;
        add = SecItemAdd((__bridge CFDictionaryRef)attributes, NULL);
    }
    NSMutableDictionary *query = [item mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    CFTypeRef result = NULL;
    OSStatus read = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    NSData *stored = CFBridgingRelease(result);
    NSString *expectedTmp = [home stringByAppendingPathComponent:@"tmp"].stringByStandardizingPath;
    char posixTmp[PATH_MAX];
    BOOL privateTmp = confstr(_CS_DARWIN_USER_TEMP_DIR, posixTmp, sizeof(posixTmp)) > 0 &&
        [[NSString stringWithUTF8String:posixTmp].stringByStandardizingPath isEqual:expectedTmp] &&
        [[NSString stringWithUTF8String:getenv("TMPDIR")].stringByStandardizingPath isEqual:expectedTmp] &&
        [NSTemporaryDirectory().stringByStandardizingPath isEqual:expectedTmp] &&
        [NSFileManager.defaultManager.temporaryDirectory.path.stringByStandardizingPath isEqual:expectedTmp];
    BOOL inboxDelivered = NO;
    NSString *documentName = settings[@"openInDocument"];
    if (documentName) {
        NSString *platformTmp = [@(getenv("LP_HOME_PATH")) stringByAppendingPathComponent:@"tmp"];
        NSString *route = [platformTmp stringByAppendingPathComponent:[NSBundle.mainBundle.bundleIdentifier stringByAppendingString:@"-Inbox"]];
        NSData *document = [documentName dataUsingEncoding:NSUTF8StringEncoding];
        NSString *inbox = [home stringByAppendingPathComponent:@"Inbox"];
        inboxDelivered = [document writeToFile:[route stringByAppendingPathComponent:documentName] atomically:NO] &&
            [document isEqual:[NSData dataWithContentsOfFile:[inbox stringByAppendingPathComponent:documentName]]];
    }
    [@{@"reopening": @(reopening), @"add": @(add), @"read": @(read),
       @"matches": @([value isEqual:stored]), @"pid": @(getpid()),
       @"privateTmp": @(privateTmp), @"inboxDelivered": @(inboxDelivered)}
        writeToFile:receipt atomically:YES];
    if (settings) {
        NSString *release = [documents stringByAppendingPathComponent:@"fixture-finished"];
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:60];
        [NSTimer scheduledTimerWithTimeInterval:0.1 repeats:YES block:^(NSTimer *timer) {
            if ([NSFileManager.defaultManager fileExistsAtPath:release] || deadline.timeIntervalSinceNow <= 0) exit(0);
        }];
    } else {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), dispatch_get_main_queue(), ^{ exit(0); });
    }
    return YES;
}
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(LCFixtureDelegate.class));
    }
}

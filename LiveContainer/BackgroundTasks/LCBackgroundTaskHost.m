#import "LCBackgroundTaskHost.h"
#import "LCBackgroundRegistry.h"
#import <BackgroundTasks/BackgroundTasks.h>
#import <UserNotifications/UserNotifications.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <dlfcn.h>

static NSString *const categoryID = @"LiveContainer.NightlyTasks";
static NSString *const cancelID = @"LiveContainer.CancelNight";
static NSString *const warningID = @"LiveContainer.NightlyWarning";
@interface LCBackgroundTaskHost () <UNUserNotificationCenterDelegate, NSURLSessionDownloadDelegate>
@property NSArray<NSURL *> *roots;
@property NSString *team;
@property NSBundle *bundle;
@property NSURL *stateDirectory;
@property NSArray<NSString *> *identifiers;
@property BGTaskScheduler *scheduler;
@property UNUserNotificationCenter *center;
@property (weak) id<UNUserNotificationCenterDelegate> forwardedDelegate;
@property BGTask *active;
@property NSArray<NSDictionary *> *snapshot;
@property NSString *night;
@property NSURLSession *session;
@property NSURLSessionTask *request;
@property NSUInteger generation;
@property BOOL succeeded;
@end
static LCBackgroundTaskHost *host;
static id expand(id value, NSString *attempt, NSString *night) {
    if ([value isKindOfClass:NSString.class]) return [[value stringByReplacingOccurrencesOfString:@"${attemptId}" withString:attempt] stringByReplacingOccurrencesOfString:@"${night}" withString:night];
    if ([value isKindOfClass:NSArray.class]) { NSMutableArray *a = [NSMutableArray array]; for (id x in value) [a addObject:expand(x,attempt,night)]; return a; }
    if ([value isKindOfClass:NSDictionary.class]) { NSMutableDictionary *d = [NSMutableDictionary dictionary]; for (id k in value) d[k] = expand(value[k],attempt,night); return d; }
    return value;
}
@implementation LCBackgroundTaskHost
+ (void)startWithHome:(NSString *)home group:(NSURL *)group team:(NSString *)team {
    if (host) return;
    host = [self new]; host.team = team; host.bundle = NSBundle.mainBundle;
    NSMutableArray *roots = [NSMutableArray arrayWithObject:[[NSURL fileURLWithPath:home isDirectory:YES] URLByAppendingPathComponent:@"Documents" isDirectory:YES]];
    if (group) [roots addObject:[group URLByAppendingPathComponent:@"LiveContainer" isDirectory:YES]];
    host.roots = roots;
    host.stateDirectory = [[NSURL fileURLWithPath:home isDirectory:YES] URLByAppendingPathComponent:@"Library/Application Support/LiveContainer/NightlyTasks" isDirectory:YES];
    host.scheduler = BGTaskScheduler.sharedScheduler; host.center = UNUserNotificationCenter.currentNotificationCenter;
    host.identifiers = @[@"com.kdt.livecontainer.nightly.3",@"com.kdt.livecontainer.nightly.4",@"com.kdt.livecontainer.nightly.5",@"com.kdt.livecontainer.nightly.6",@"com.kdt.livecontainer.nightly.7"];
    // Must happen before UIApplicationMain/didFinishLaunching and guest bundle spoofing.
    for (NSString *identifier in host.identifiers) {
        [host.scheduler registerForTaskWithIdentifier:identifier usingQueue:dispatch_get_main_queue() launchHandler:^(BGTask *task) { [host wake:task]; }];
    }
    [NSNotificationCenter.defaultCenter addObserver:host selector:@selector(activated:) name:UIApplicationDidBecomeActiveNotification object:nil];
    [NSNotificationCenter.defaultCenter addObserver:host selector:@selector(clockChanged:) name:UIApplicationSignificantTimeChangeNotification object:nil];
    dispatch_async(dispatch_get_main_queue(), ^{ [host schedule]; });
}
+ (void)consentChanged {
    if (!host) return;
    [host.center requestAuthorizationWithOptions:UNAuthorizationOptionAlert|UNAuthorizationOptionSound completionHandler:^(BOOL granted, NSError *error) {}];
    [host schedule];
}
- (void)activated:(NSNotification *)notification { [self schedule]; }
- (void)clockChanged:(NSNotification *)notification {
    for (NSString *identifier in self.identifiers) [self.scheduler cancelTaskRequestWithIdentifier:identifier];
    [self schedule];
}
- (NSArray *)tasks {
    NSMutableArray *a = [NSMutableArray array];
    for (NSURL *root in self.roots) [a addObjectsFromArray:[LCBackgroundRegistry tasksInRoot:root]];
    return [a subarrayWithRange:NSMakeRange(0, MIN(a.count, 64))];
}
- (BOOL)hasConsent {
    for (NSURL *root in self.roots) {
        NSURL *apps = [root URLByAppendingPathComponent:@"Applications"];
        for (NSURL *app in [NSFileManager.defaultManager contentsOfDirectoryAtURL:apps includingPropertiesForKeys:nil options:0 error:nil]) {
            NSDictionary *info = [NSDictionary dictionaryWithContentsOfURL:[app URLByAppendingPathComponent:@"LCAppInfo.plist"]];
            if ([info[@"LCBackgroundTasksEnabled"] boolValue]) return YES;
        }
    }
    return NO;
}
- (void)schedule {
    if (![self hasConsent]) {
        for (NSString *identifier in self.identifiers) [self.scheduler cancelTaskRequestWithIdentifier:identifier];
        return;
    }
    [self.scheduler getPendingTaskRequestsWithCompletionHandler:^(NSArray<BGTaskRequest *> *pending) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (![self hasConsent]) return;
            NSMutableSet *existing = [NSMutableSet set]; for (BGTaskRequest *r in pending) [existing addObject:r.identifier];
            NSCalendar *calendar = NSCalendar.currentCalendar; NSDate *now = NSDate.date;
            NSString *today = [LCBackgroundRegistry nightForDate:now calendar:calendar];
            if ([NSFileManager.defaultManager fileExistsAtPath:[self.stateDirectory URLByAppendingPathComponent:today].path]) now = [calendar dateByAddingUnit:NSCalendarUnitDay value:1 toDate:[calendar startOfDayForDate:now] options:0];
            NSArray *dates = [LCBackgroundRegistry nextSlotsAfter:now calendar:calendar];
            for (NSUInteger i = 0; i < self.identifiers.count; i++) {
                if ([existing containsObject:self.identifiers[i]]) continue;
                BGProcessingTaskRequest *request = [[BGProcessingTaskRequest alloc] initWithIdentifier:self.identifiers[i]];
                request.earliestBeginDate = dates[i]; request.requiresNetworkConnectivity = YES;
                [self.scheduler submitTaskRequest:request error:nil];
            }
        });
    }];
}
- (void)wake:(BGTask *)task {
    NSCalendar *calendar = NSCalendar.currentCalendar; NSDate *now = NSDate.date;
    NSInteger hour = [calendar component:NSCalendarUnitHour fromDate:now];
    NSString *night = [LCBackgroundRegistry nightForDate:now calendar:calendar];
    if (self.active) { [task setTaskCompletedWithSuccess:YES]; return; }
    if (hour < 3 || hour >= 8) {
        for (NSString *identifier in self.identifiers) [self.scheduler cancelTaskRequestWithIdentifier:identifier];
        [task setTaskCompletedWithSuccess:YES]; [self schedule]; return;
    }
    if (![LCBackgroundRegistry claimNight:night directory:self.stateDirectory]) { [task setTaskCompletedWithSuccess:YES]; [self schedule]; return; }
    self.active = task; self.night = night; self.generation++; self.succeeded = YES;
    self.snapshot = self.tasks;
    for (NSString *identifier in self.identifiers) [self.scheduler cancelTaskRequestWithIdentifier:identifier];
    // Queue the next night before any network request can replace/terminate the host.
    [self schedule];
    NSUInteger generation = self.generation;
    task.expirationHandler = ^{ dispatch_async(dispatch_get_main_queue(), ^{ if (host.generation == generation) [host finish:NO]; }); };
    if (!self.snapshot.count) { [self finish:YES]; return; }
    [self.center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!self.active || self.generation != generation) return;
            // Do not execute a night without its promised warning and cancel action.
            if (settings.authorizationStatus != UNAuthorizationStatusAuthorized) { [self finish:NO]; return; }
            [self warn:generation];
        });
    }];
}
- (void)warn:(NSUInteger)generation {
    if (self.center.delegate != self) self.forwardedDelegate = self.center.delegate;
    self.center.delegate = self;
    [self.center getNotificationCategoriesWithCompletionHandler:^(NSSet<UNNotificationCategory *> *categories) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!self.active || self.generation != generation) return;
            UNNotificationAction *cancel = [UNNotificationAction actionWithIdentifier:cancelID title:[self.bundle localizedStringForKey:@"lc.background.cancel" value:@"Cancel tonight" table:nil] options:UNNotificationActionOptionDestructive];
            UNNotificationCategory *category = [UNNotificationCategory categoryWithIdentifier:categoryID actions:@[cancel] intentIdentifiers:@[] options:0];
            NSMutableSet *all = categories.mutableCopy; [all addObject:category]; [self.center setNotificationCategories:all];
            UNMutableNotificationContent *content = [UNMutableNotificationContent new];
            content.title = [self.bundle localizedStringForKey:@"lc.background.title" value:@"Nightly tasks in one minute" table:nil];
            content.body = [self.bundle localizedStringForKey:@"lc.background.warning" value:@"Approved apps will request their nightly work. VPN may connect temporarily. Cancel to skip tonight." table:nil];
            content.sound = UNNotificationSound.defaultSound; content.categoryIdentifier = categoryID; content.userInfo = @{@"night":self.night};
            __weak LCBackgroundTaskHost *weakSelf = self;
            [self.center addNotificationRequest:[UNNotificationRequest requestWithIdentifier:warningID content:content trigger:nil] withCompletionHandler:^(NSError *error) {
                LCBackgroundTaskHost *self = weakSelf;
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (!self.active || self.generation != generation) return;
                    if (error) { [self finish:NO]; return; }
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 60*NSEC_PER_SEC), dispatch_get_main_queue(), ^{ if (self.active && self.generation == generation) [self runIndex:0 generation:generation]; });
                });
            }];
        });
    }];
}
- (NSString *)authorizationForTask:(NSDictionary *)task {
    NSString *suffix = [task[@"group"] integerValue] == 0 ? @"" : [NSString stringWithFormat:@".%@",task[@"group"]];
    NSString *group = [NSString stringWithFormat:@"%@.com.kdt.livecontainer.shared%@",self.team,suffix];
    NSDictionary *query = @{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword, (__bridge id)kSecAttrService:@"LiveContainer.BackgroundTasks", (__bridge id)kSecAttrAccount:[NSString stringWithFormat:@"%@/%@",task[@"container"],task[@"id"]], (__bridge id)kSecAttrAccessGroup:group, (__bridge id)kSecReturnData:@YES, (__bridge id)kSecMatchLimit:(__bridge id)kSecMatchLimitOne};
    OSStatus (**original)(CFDictionaryRef,CFTypeRef *) = dlsym(RTLD_DEFAULT,"orig_SecItemCopyMatching");
    CFTypeRef result = NULL;
    OSStatus status = original && *original ? (*original)((__bridge CFDictionaryRef)query,&result) : SecItemCopyMatching((__bridge CFDictionaryRef)query,&result);
    NSData *data = CFBridgingRelease(result);
    if (status || ![data isKindOfClass:NSData.class] || data.length > 8192) return nil;
    NSString *header = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    return [header rangeOfCharacterFromSet:NSCharacterSet.newlineCharacterSet].location == NSNotFound ? header : nil;
}
- (void)runIndex:(NSUInteger)index generation:(NSUInteger)generation {
    if (!self.active || self.generation != generation) return;
    if (index == self.snapshot.count) { [self finish:self.succeeded]; return; }
    NSDictionary *task = self.snapshot[index];
    // Consent/removal changes during the warning take effect before dispatch.
    if (![self.tasks containsObject:task]) { [self runIndex:index+1 generation:generation]; return; }
    NSString *authorization = [task[@"authenticated"] boolValue] ? [self authorizationForTask:task] : nil;
    if ([task[@"authenticated"] boolValue] && !authorization) { self.succeeded = NO; [self runIndex:index+1 generation:generation]; return; }
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:task[@"url"]]];
    request.HTTPMethod = @"POST"; request.timeoutInterval = 20;
    [request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    if (authorization) [request setValue:authorization forHTTPHeaderField:@"Authorization"];
    request.HTTPBody = [NSJSONSerialization dataWithJSONObject:expand(task[@"body"] ?: @{}, NSUUID.UUID.UUIDString,self.night) options:0 error:nil];
    NSURLSessionConfiguration *config = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    config.timeoutIntervalForResource = 20; config.HTTPMaximumConnectionsPerHost = 1; config.URLCache = nil; config.HTTPCookieStorage = nil;
    self.session = [NSURLSession sessionWithConfiguration:config delegate:self delegateQueue:nil];
    // A download task bounds response memory and never interprets a server body as code.
    self.request = [self.session downloadTaskWithRequest:request completionHandler:^(NSURL *location, NSURLResponse *response, NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!self.active || self.generation != generation) return;
            NSInteger status = [response isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)response statusCode] : 0;
            if (error || status < 200 || status >= 300) self.succeeded = NO;
            [self.session finishTasksAndInvalidate]; self.session = nil; self.request = nil;
            [self runIndex:index+1 generation:generation];
        });
    }]; [self.request resume];
}
- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask didWriteData:(int64_t)bytesWritten totalBytesWritten:(int64_t)totalBytesWritten totalBytesExpectedToWrite:(int64_t)totalBytesExpectedToWrite {
    if (totalBytesWritten > 65536 || totalBytesExpectedToWrite > 65536) [downloadTask cancel];
}
- (void)URLSession:(NSURLSession *)session downloadTask:(NSURLSessionDownloadTask *)downloadTask didFinishDownloadingToURL:(NSURL *)location {}
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task willPerformHTTPRedirection:(NSHTTPURLResponse *)response newRequest:(NSURLRequest *)request completionHandler:(void (^)(NSURLRequest *))completionHandler { completionHandler(nil); }
- (void)finish:(BOOL)success {
    if (!self.active) return;
    BGTask *active = self.active; self.active = nil; self.generation++;
    [self.request cancel]; [self.session invalidateAndCancel]; self.request = nil; self.session = nil;
    [self.center removeDeliveredNotificationsWithIdentifiers:@[warningID]];
    [@{@"night":self.night ?: @"", @"success":@(success), @"taskCount":@(self.snapshot.count), @"finishedAt":NSDate.date} writeToURL:[self.stateDirectory URLByAppendingPathComponent:@"LastRun.plist"] atomically:YES];
    self.snapshot = nil; [active setTaskCompletedWithSuccess:success];
}
- (BOOL)respondsToSelector:(SEL)selector { return [super respondsToSelector:selector] || [self.forwardedDelegate respondsToSelector:selector]; }
- (id)forwardingTargetForSelector:(SEL)selector { return [self.forwardedDelegate respondsToSelector:selector] ? self.forwardedDelegate : [super forwardingTargetForSelector:selector]; }
- (void)userNotificationCenter:(UNUserNotificationCenter *)center didReceiveNotificationResponse:(UNNotificationResponse *)response withCompletionHandler:(void (^)(void))completion {
    if ([response.notification.request.identifier isEqual:warningID]) {
        dispatch_async(dispatch_get_main_queue(), ^{ if ([response.actionIdentifier isEqual:cancelID] && [response.notification.request.content.userInfo[@"night"] isEqual:self.night]) [self finish:NO]; completion(); });
    } else if ([self.forwardedDelegate respondsToSelector:_cmd]) [self.forwardedDelegate userNotificationCenter:center didReceiveNotificationResponse:response withCompletionHandler:completion];
    else completion();
}
- (void)userNotificationCenter:(UNUserNotificationCenter *)center willPresentNotification:(UNNotification *)notification withCompletionHandler:(void (^)(UNNotificationPresentationOptions))completion {
    if ([notification.request.identifier isEqual:warningID]) completion(UNNotificationPresentationOptionBanner|UNNotificationPresentationOptionList|UNNotificationPresentationOptionSound);
    else if ([self.forwardedDelegate respondsToSelector:_cmd]) [self.forwardedDelegate userNotificationCenter:center willPresentNotification:notification withCompletionHandler:completion];
    else completion(0);
}
@end

#import "LCBackgroundRegistry.h"
#import <fcntl.h>
#import <unistd.h>
NSString *const LCBackgroundManifestPath = @"Library/Application Support/LiveContainer/BackgroundTasks/manifest.json";
static BOOL component(id value) {
    if (![value isKindOfClass:NSString.class] || [value length] == 0 || [value length] > 128) return NO;
    return [value rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."] invertedSet]].location == NSNotFound && ![value isEqual:@"."] && ![value isEqual:@".."];
}
static id jsonAt(NSURL *url) {
    NSDictionary *attrs = [NSFileManager.defaultManager attributesOfItemAtPath:url.path error:nil];
    if (![attrs[NSFileType] isEqual:NSFileTypeRegular] || [attrs[NSFileSize] unsignedIntegerValue] > 65536) return nil;
    NSData *data = [NSData dataWithContentsOfURL:url];
    return data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
}
static BOOL contained(NSURL *url, NSURL *root) {
    NSString *base = [root.URLByResolvingSymlinksInPath.path stringByAppendingString:@"/"];
    return [url.URLByResolvingSymlinksInPath.path hasPrefix:base];
}
@implementation LCBackgroundRegistry
+ (NSArray<NSDictionary *> *)validatedTasks:(id)manifest {
    if (![manifest isKindOfClass:NSDictionary.class] || ![manifest[@"version"] isEqual:@1] || ![manifest[@"tasks"] isKindOfClass:NSArray.class] || [manifest[@"tasks"] count] > 8) return nil;
    NSMutableArray *result = [NSMutableArray array]; NSMutableSet *ids = [NSMutableSet set];
    for (id task in manifest[@"tasks"]) {
        if (![task isKindOfClass:NSDictionary.class] || !component(task[@"id"]) || [ids containsObject:task[@"id"]] || ![task[@"handler"] isEqual:@"https-post"]) return nil;
        if (![task[@"url"] isKindOfClass:NSString.class] || [task[@"url"] length] > 2048) return nil;
        NSURL *url = [NSURL URLWithString:task[@"url"]];
        if (![url.scheme.lowercaseString isEqual:@"https"] || url.host.length == 0 || url.user || url.password || url.fragment) return nil;
        if (task[@"body"] && (![task[@"body"] isKindOfClass:NSDictionary.class] || ![NSJSONSerialization isValidJSONObject:task[@"body"]])) return nil;
        // Auth is fetched from a container-scoped Keychain item, never the manifest.
        NSSet *allowed = [NSSet setWithArray:@[@"id", @"handler", @"url", @"body", @"authenticated"]];
        for (id key in task) if (![allowed containsObject:key]) return nil;
        if (task[@"authenticated"] && ![task[@"authenticated"] isKindOfClass:NSNumber.class]) return nil;
        if ([NSJSONSerialization dataWithJSONObject:task options:0 error:nil].length > 8192) return nil;
        [ids addObject:task[@"id"]]; [result addObject:[task copy]];
    }
    return result;
}
+ (NSArray<NSDictionary *> *)tasksInRoot:(NSURL *)root {
    NSFileManager *fm = NSFileManager.defaultManager; NSMutableArray *tasks = [NSMutableArray array];
    NSURL *apps = [root URLByAppendingPathComponent:@"Applications" isDirectory:YES];
    NSArray *bundles = [[fm contentsOfDirectoryAtURL:apps includingPropertiesForKeys:nil options:0 error:nil] sortedArrayUsingComparator:^NSComparisonResult(NSURL *a, NSURL *b) { return [a.path compare:b.path]; }];
    // Bound filesystem work independently of untrusted manifests.
    for (NSURL *bundle in [bundles subarrayWithRange:NSMakeRange(0, MIN(bundles.count, 256))]) {
        if (![bundle.pathExtension isEqual:@"app"] || !contained(bundle, apps)) continue;
        NSURL *metaURL = [bundle URLByAppendingPathComponent:@"LCAppInfo.plist"];
        if (!contained(metaURL, bundle)) continue;
        NSDictionary *meta = [NSDictionary dictionaryWithContentsOfURL:metaURL];
        if (![meta[@"LCBackgroundTasksEnabled"] boolValue]) continue;
        NSMutableSet *folders = [NSMutableSet set];
        if (component(meta[@"LCDataUUID"])) [folders addObject:meta[@"LCDataUUID"]];
        if ([meta[@"LCContainers"] isKindOfClass:NSArray.class]) for (id c in meta[@"LCContainers"]) {
            if ([c isKindOfClass:NSDictionary.class] && !c[@"bookmarkData"] && component(c[@"folderName"])) [folders addObject:c[@"folderName"]];
        }
        for (NSString *folder in [folders.allObjects sortedArrayUsingSelector:@selector(compare:)]) {
            NSURL *home = [root URLByAppendingPathComponent:[@"Data/Application" stringByAppendingPathComponent:folder] isDirectory:YES];
            NSURL *manifest = [home URLByAppendingPathComponent:LCBackgroundManifestPath];
            if (!contained(home, [root URLByAppendingPathComponent:@"Data/Application"]) || !contained(manifest, home)) continue;
            NSURL *info = [home URLByAppendingPathComponent:@"LCContainerInfo.plist"];
            if (!contained(info, home)) continue;
            NSDictionary *container = [NSDictionary dictionaryWithContentsOfURL:info];
            if (![container[@"keychainGroupId"] isKindOfClass:NSNumber.class]) continue;
            NSInteger group = [container[@"keychainGroupId"] integerValue];
            if (group < 0 || group > 127) continue;
            NSArray *declarations = [self validatedTasks:jsonAt(manifest)];
            for (NSDictionary *declaration in declarations) {
                if (tasks.count == 64) return tasks;
                NSMutableDictionary *task = declaration.mutableCopy;
                task[@"container"] = folder; task[@"group"] = @(group);
                task[@"owner"] = bundle.lastPathComponent;
                [tasks addObject:task];
            }
        }
    }
    return tasks;
}
+ (NSString *)nightForDate:(NSDate *)date calendar:(NSCalendar *)calendar {
    NSDateComponents *c = [calendar components:NSCalendarUnitYear|NSCalendarUnitMonth|NSCalendarUnitDay fromDate:date];
    return [NSString stringWithFormat:@"%04ld-%02ld-%02ld", (long)c.year, (long)c.month, (long)c.day];
}
+ (NSArray<NSDate *> *)nextSlotsAfter:(NSDate *)date calendar:(NSCalendar *)calendar {
    NSDate *start = [calendar startOfDayForDate:date];
    if ([calendar component:NSCalendarUnitHour fromDate:date] >= 8)
        start = [calendar dateByAddingUnit:NSCalendarUnitDay value:1 toDate:start options:0];
    NSMutableArray *slots = [NSMutableArray array];
    for (NSInteger h = 3; h <= 7; h++)
        [slots addObject:[calendar dateBySettingHour:h minute:0 second:0 ofDate:start options:0]];
    return slots;
}
+ (BOOL)claimNight:(NSString *)night directory:(NSURL *)directory {
    if (!component(night)) return NO;
    if (![NSFileManager.defaultManager createDirectoryAtURL:directory withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:nil]) return NO;
    NSURL *file = [directory URLByAppendingPathComponent:night];
    int fd = open(file.fileSystemRepresentation, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0600);
    if (fd < 0) return NO; fsync(fd); close(fd);
    return YES;
}
@end

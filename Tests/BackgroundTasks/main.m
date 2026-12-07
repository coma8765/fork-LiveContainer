#import <Foundation/Foundation.h>
#import "LCBackgroundRegistry.h"
#import <sys/wait.h>
#import <unistd.h>
static void check(BOOL value, NSString *message) { if (!value) { NSLog(@"FAIL: %@",message); exit(1); } }
static void plist(NSDictionary *value, NSURL *url) { [NSFileManager.defaultManager createDirectoryAtURL:url.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil]; check([value writeToURL:url atomically:YES],@"write plist"); }
static void manifest(NSArray *tasks, NSURL *home) { NSURL *url = [home URLByAppendingPathComponent:LCBackgroundManifestPath]; [NSFileManager.defaultManager createDirectoryAtURL:url.URLByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil]; check([[NSJSONSerialization dataWithJSONObject:@{@"version":@1,@"tasks":tasks} options:0 error:nil] writeToURL:url atomically:YES],@"write manifest"); }
static NSDictionary *task(NSString *identifier) { return @{@"id":identifier,@"handler":@"https-post",@"url":@"https://example.invalid/refresh",@"body":@{@"attemptId":@"${attemptId}"},@"authenticated":@YES}; }
int main(int argc, char **argv) { @autoreleasepool {
    if (argc == 3 && strcmp(argv[1], "claim") == 0) return [LCBackgroundRegistry claimNight:@"2026-12-08" directory:[NSURL fileURLWithPath:@(argv[2])]] ? 17 : 18;
    NSURL *root = [NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString] isDirectory:YES];
    NSFileManager *fm = NSFileManager.defaultManager;
    @try {
        NSDictionary *t = task(@"refresh");
        check([LCBackgroundRegistry validatedTasks:@{@"version":@1,@"tasks":@[t]}].count == 1,@"valid declaration");
        check([LCBackgroundRegistry validatedTasks:@{@"version":@1,@"tasks":@[]}].count == 0,@"unregister all");
        check(![LCBackgroundRegistry validatedTasks:@{@"version":@2,@"tasks":@[t]}],@"unknown version");
        check(![LCBackgroundRegistry validatedTasks:@{@"version":@1,@"tasks":@[t,t]}],@"duplicate id");
        for (NSDictionary *change in @[@{@"handler":@"guest-code"},@{@"url":@"http://example.invalid"},@{@"url":@"https://user:pass@example.invalid"},@{@"url":@"https://example.invalid/#fragment"},@{@"id":@"../outside"},@{@"Authorization":@"secret"},@{@"owner":@"other.app"},@{@"body":@[]}]) {
            NSMutableDictionary *bad = t.mutableCopy; [bad addEntriesFromDictionary:change];
            check(![LCBackgroundRegistry validatedTasks:@{@"version":@1,@"tasks":@[bad]}],@"reject malformed/unsafe declaration");
        }
        NSURL *app = [root URLByAppendingPathComponent:@"Applications/Guest.app"];
        NSURL *meta = [app URLByAppendingPathComponent:@"LCAppInfo.plist"];
        NSURL *home = [root URLByAppendingPathComponent:@"Data/Application/guest-one"];
        NSDictionary *consent = @{@"LCBackgroundTasksEnabled":@YES,@"LCDataUUID":@"guest-one",@"LCContainers":@[@{@"folderName":@"guest-one"}]};
        plist(consent,meta); plist(@{@"keychainGroupId":@0},[home URLByAppendingPathComponent:@"LCContainerInfo.plist"]); manifest(@[t],home);
        NSArray *first = [LCBackgroundRegistry tasksInRoot:root];
        check(first.count == 1,@"deduplicate default container");
        check([first[0][@"owner"] isEqual:@"Guest.app"] && [first[0][@"container"] isEqual:@"guest-one"],@"owner is host-derived");
        manifest(@[t,task(@"sync")],home);
        check([LCBackgroundRegistry tasksInRoot:root].count == 2,@"dynamic task addition");
        manifest(@[task(@"sync")],home); check([LCBackgroundRegistry tasksInRoot:root].count == 1,@"dynamic task removal");
        plist(@{@"LCDataUUID":@"guest-one"},meta); check([LCBackgroundRegistry tasksInRoot:root].count == 0,@"approval defaults off");
        plist(consent,meta); manifest(@[],home); check([LCBackgroundRegistry tasksInRoot:root].count == 0,@"guest unregister");
        manifest(@[t],home); [fm removeItemAtURL:app error:nil]; check([LCBackgroundRegistry tasksInRoot:root].count == 0,@"removed app loses tasks");
        plist(consent,meta);
        NSURL *manifestURL = [home URLByAppendingPathComponent:LCBackgroundManifestPath]; [fm removeItemAtURL:manifestURL error:nil];
        check([fm createSymbolicLinkAtURL:manifestURL withDestinationURL:meta error:nil],@"create symlink fixture"); check([LCBackgroundRegistry tasksInRoot:root].count == 0,@"reject manifest symlink");
        NSURL *ledger = [root URLByAppendingPathComponent:@"ledger"];
        check([LCBackgroundRegistry claimNight:@"2026-12-07" directory:ledger],@"first wake claims night");
        check(![LCBackgroundRegistry claimNight:@"2026-12-07" directory:ledger],@"later wake/cancel cannot retry night");
        check(![LCBackgroundRegistry claimNight:@"../invalid" directory:ledger],@"reject ledger path traversal");
        // Independent processes compete for one durable claim, as duplicate cold wakes would.
        int winners = 0; NSMutableArray<NSTask *> *children = [NSMutableArray array];
        for (int i=0;i<8;i++) {
            NSTask *child = [NSTask new]; child.executableURL = [NSURL fileURLWithPath:@(argv[0])]; child.arguments = @[@"claim",ledger.path];
            check([child launchAndReturnError:nil],@"launch competing process"); [children addObject:child];
        }
        for (NSTask *child in children) { [child waitUntilExit]; if (child.terminationStatus == 17) winners++; }
        check(winners == 1,@"exactly one cross-process winner");
        NSCalendar *calendar = [[NSCalendar alloc] initWithCalendarIdentifier:NSCalendarIdentifierGregorian]; calendar.timeZone = [NSTimeZone timeZoneWithName:@"Europe/Moscow"];
        NSDateComponents *c = [NSDateComponents new]; c.year=2026;c.month=12;c.day=7;c.hour=1;
        NSDate *date = [calendar dateFromComponents:c]; NSArray *slots = [LCBackgroundRegistry nextSlotsAfter:date calendar:calendar];
        check(slots.count==5,@"five slots");
        for(NSUInteger i=0;i<5;i++) check([calendar component:NSCalendarUnitHour fromDate:slots[i]]==(NSInteger)i+3,@"03 through 07 local");
        c.hour=9; slots=[LCBackgroundRegistry nextSlotsAfter:[calendar dateFromComponents:c] calendar:calendar];
        check([[LCBackgroundRegistry nightForDate:slots[0] calendar:calendar] isEqual:@"2026-12-08"],@"after window schedules next day");
        c.hour=4; slots=[LCBackgroundRegistry nextSlotsAfter:[calendar dateFromComponents:c] calendar:calendar];
        check([[LCBackgroundRegistry nightForDate:slots[0] calendar:calendar] isEqual:@"2026-12-07"],@"startup during window retains today's opportunity");
        NSLog(@"Dynamic registry, consent, scheduling and concurrent claim checks passed");
    } @finally { [fm removeItemAtURL:root error:nil]; }
} return 0; }

//
//  main.m
//  LiveProcess
//
//  Created by Duy Tran on 3/5/25.
//

#import <dlfcn.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <crt_externs.h>

int LiveProcessMain(int argc, char *argv[]);
#import "../LiveContainer/utils.h"
#import "../LiveContainer/Tweaks/Tweaks.h"
#import "../SideStoreSupport/XPCServer.h"
#import "../LiveContainer/LivePlugInSupport/PrivateXPC.h"
#import "../LiveContainer/LivePlugInSupport/LivePlugInServer.h"
#import "../LiveContainer/LCSharedUtils.h"

@interface LiveProcessHandler : NSObject<NSExtensionRequestHandling>
@end
@implementation LiveProcessHandler
static NSExtensionContext *extensionContext;
static NSDictionary *retrievedAppInfo;
+ (NSExtensionContext *)extensionContext {
    return extensionContext;
}

+ (NSDictionary *)retrievedAppInfo {
    return retrievedAppInfo;
}

- (void)beginRequestWithExtensionContext:(NSExtensionContext *)context {
    extensionContext = context;
    NSExtensionItem *item = context.inputItems.firstObject;
    NSMutableDictionary *request = item.userInfo.mutableCopy;
    if ([request[@"lcProtection"] isKindOfClass:NSDictionary.class]) {
        NSMutableDictionary *protection = [request[@"lcProtection"] mutableCopy];
        NSData *token = protection[@"token"];
        if ([token isKindOfClass:NSData.class]) protection[@"token"] = token.mutableCopy;
        [request removeObjectForKey:@"lcProtection"];
        item.userInfo = request.copy;
        request[@"lcProtection"] = protection;
    }
    retrievedAppInfo = request;
#if TARGET_OS_SIMULATOR
    // Simulator hosts deliver requests to the extension principal class on the
    // system run loop. Start the guest after the delivery callback returns.
    dispatch_async(dispatch_get_main_queue(), ^{
        LiveProcessMain(*_NSGetArgc(), *_NSGetArgv());
    });
#else
    CFRunLoopStop(CFRunLoopGetMain());
#endif
}
@end

extern int LCRunLiveProcess(int argc, char *argv[], NSDictionary *request, NSArray<NSURL *> *scopes);
static int rejectRequest(NSString *reason) {
    NSLog(@"[LiveProcess] %@", reason);
    [LiveProcessHandler.extensionContext cancelRequestWithError:[NSError errorWithDomain:@"LiveProcess" code:1
        userInfo:@{NSLocalizedDescriptionKey: reason}]];
    return 1;
}
static char **_envp, **_apple = NULL;
int LiveProcessMain(int argc, char *argv[]) {
#if !TARGET_OS_SIMULATOR
    // Device startup enters here while waiting for the extension request.
    CFRunLoopRun();
#endif
    // Ensure app info is delivered
    NSDictionary *appInfo = LiveProcessHandler.retrievedAppInfo;
    if (!appInfo) return rejectRequest(@"Missing launch request.");
    
    // Check if we received a request to execute a custom payload
    NSString *customPayloadDylib = appInfo[@"customPayloadDylib"];
    if(customPayloadDylib) {
        if (appInfo[@"lcProtection"]) return rejectRequest(@"Invalid protected launch request.");
        void *handle = dlopen(customPayloadDylib.fileSystemRepresentation, RTLD_LAZY);
        NSCAssert(appInfo, @"Failed to load custom payload dylib at path: %@", customPayloadDylib);
        
        NSString *customPayloadEntry = appInfo[@"customPayloadEntry"];
        NSCAssert(customPayloadEntry, @"Missing customPayloadEntry");
        int (*payloadEntry)(int, char **, char **, char **) = dlsym(handle, customPayloadEntry.UTF8String);
        return payloadEntry(argc, argv, _envp, _apple);
    }
    
    // Launch requests contain scoped bookmarks and may contain a keychain token.
    // Set LiveContainer's home path
    setenv("LP_HOME_PATH", getenv("HOME"), 1);
    const char *overrideHomePath = [appInfo[@"lcHomePath"] fileSystemRepresentation];
    if(overrideHomePath) setenv("LC_HOME_PATH", overrideHomePath, 1);
    NSMutableArray<NSURL *> *bookmarkedUrls = [NSMutableArray array];
    for (NSData *bookmark in appInfo[@"bookmarks"]) {
        BOOL stale = NO;
        NSError *error = nil;
        NSURL *url = [NSURL URLByResolvingBookmarkData:bookmark options:NSURLBookmarkResolutionWithoutImplicitStartAccessing
                                        relativeToURL:nil bookmarkDataIsStale:&stale error:&error];
        if (!url) return rejectRequest([NSString stringWithFormat:@"Unable to resolve guest directory bookmark (%@ %ld).", error.domain, (long)error.code]);
#if !TARGET_OS_SIMULATOR
        if (stale && appInfo[@"lcProtection"]) return rejectRequest(@"The protected guest directory bookmark is stale.");
#endif
        // Simulator may mark a fresh, valid bookmark stale. These are one-shot
        // grants. Bootstrap verifies both the exact path and the filesystem
        // identity observed by the host before releasing data to the guest.
        BOOL access = [url startAccessingSecurityScopedResource];
#if TARGET_OS_SIMULATOR
        // Simulator may already grant access to the resolved URL. Verify the
        // actual directory before allowing the launch to use the bookmark.
        if (!access) access = [url checkResourceIsReachableAndReturnError:&error];
#endif
        if (!access) return rejectRequest(@"Access to a required guest directory was denied.");
        [bookmarkedUrls addObject:url];
    }

    if ([appInfo[@"selected"] isEqualToString:@"builtinSideStore"] && appInfo[@"endpoint"]) {

        NSXPCListenerEndpoint* endpoint = appInfo[@"endpoint"];

        NSXPCConnection* connection = [[NSXPCConnection alloc] initWithListenerEndpoint:endpoint];
        connection.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(RefreshServer)];
        connection.interruptionHandler = ^{
            NSLog(@"interrupted!!!");
        };
        
        [connection activate];
        
        NSObject<RefreshServer>* proxy = [connection remoteObjectProxy];
        LiveProcessSideStoreHandler.shared.server = proxy;
        LiveProcessSideStoreHandler.shared.connection = connection;
        
    }

    
    return LCRunLiveProcess(argc, argv, appInfo, bookmarkedUrls);
}

#if !TARGET_OS_SIMULATOR
// this is our fake UIApplicationMain called from _xpc_objc_uimain (xpc_main)
__attribute__((visibility("default")))
int UIApplicationMain(int argc, char * argv[], NSString * principalClassName, NSString * delegateClassName) {
    return LiveProcessMain(argc, argv);
}

// NSExtensionMain will load UIKit and call UIApplicationMain, so we need to redirect it to our fake one
static void* (*orig_dlopen)(void* dyldApiInstancePtr, const char* path, int mode);
static void* hook_dlopen(void* dyldApiInstancePtr, const char* path, int mode) {
    const char *UIKitFrameworkPath = "/System/Library/Frameworks/UIKit.framework/UIKit";
    if(path && !strncmp(path, UIKitFrameworkPath, strlen(UIKitFrameworkPath))) {
        // switch back to original dlopen
        performHookDyldApi("dlopen", 2, (void**)&orig_dlopen, orig_dlopen);
        // FIXME: may be incompatible with jailbreak tweaks?
        return RTLD_MAIN_ONLY;
    } else {
        __attribute__((musttail)) return orig_dlopen(dyldApiInstancePtr, path, mode);
    }
}

#endif

extern int LivePlugInMain(int argc, char *argv[], char *envp[], char *apple[]);
// Extension entry point
int NSExtensionMain(int argc, char *argv[], char *envp[], char *apple[]) {
    xpc_object_t properties = launch_copy_extension_properties_for_pid(getpid());
    pid_t expectedHostPID = (pid_t)xpc_dictionary_get_int64(properties, "XPCExtensionHostPID");

    NSString *appGroup = LCSharedUtils.appGroupID;

    NSString *service = LCLivePlugInServiceName(appGroup, expectedHostPID);
    mach_port_t port = MACH_PORT_NULL;
    kern_return_t status = bootstrap_look_up(bootstrap_port, service.UTF8String, &port);
    if (status == KERN_SUCCESS && MACH_PORT_VALID(port)) {
        mach_port_deallocate(mach_task_self(), port);
        return LivePlugInMain(argc, argv, envp, apple);
    }
    
#if !TARGET_OS_SIMULATOR
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wundeclared-selector"
    method_setImplementation(class_getInstanceMethod(NSClassFromString(@"NSXPCDecoder"), @selector(_validateAllowedClass:forKey:allowingInvocations:)), (IMP)hook_do_nothing);
#pragma clang diagnostic pop
    // hook dlopen UIKit
    performHookDyldApi("dlopen", 2, (void**)&orig_dlopen, hook_dlopen);
#endif
    // call the real one
    _envp = envp;
    _apple = apple;
    int (*orig_NSExtensionMain)(int argc, char * argv[]) = dlsym(RTLD_NEXT, "NSExtensionMain");
    return orig_NSExtensionMain(argc, argv);
}

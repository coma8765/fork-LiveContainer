//
//  AppSceneView.m
//  LiveContainer
//
//  Created by s s on 2025/5/17.
//
#import "AppSceneViewController.h"
#import "DecoratedAppSceneViewController.h"
#import "LiveContainerSwiftUI-Swift.h"
#import "../../LiveContainerSwiftUI/Utilities/LCUtils.h"
#import "PiPManager.h"
#import "Localization.h"
#import "LCSharedUtils.h"
#import "../../LiveContainer/LCProtectionVault.h"
#import "../../LiveContainer/LCProtectionPaths.h"
#import "utils.h"
#import "UIKitPrivate+MultitaskSupport.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

@interface AppSceneViewController()
@property int resizeDebounceToken;
@property CFTimeInterval lastResizeRequestTime;
@property CGPoint normalizedOrigin;
@property bool isNativeWindow;
@property NSUUID* identifier;
@end

@interface AppSceneViewController()
@property(nonatomic) UIWindowScene *hostScene;
@property(nonatomic) NSString *sceneID;
@property(nonatomic) NSExtension* extension;
@property(nonatomic) bool isAppTerminationCleanUpCalled;
@property(nonatomic) BOOL tracksUnscopedRequest;
@property(nonatomic) BOOL ownsContainerReservation;
@property(nonatomic) BOOL terminationRequested;
@end

@implementation AppSceneViewController

static NSUInteger unscopedRequests;

+ (BOOL)hasUnscopedGuestSessions {
    @synchronized (AppSceneViewController.class) {
        return unscopedRequests != 0;
    }
}

- (void)releaseLaunchReservation {
    @synchronized (AppSceneViewController.class) {
        if (self.ownsContainerReservation) {
            self.ownsContainerReservation = NO;
            [MultitaskManager unregisterMultitaskContainerWithContainer:self.dataUUID];
        }
        if (self.tracksUnscopedRequest) {
            self.tracksUnscopedRequest = NO;
            unscopedRequests--;
        }
    }
}

static NSError *launchError(NSString *message) {
    return [NSError errorWithDomain:@"LiveProcess" code:2 userInfo:@{NSLocalizedDescriptionKey: message}];
}

static BOOL validPathComponent(NSString *name) {
    return name.length && [name isEqual:name.lastPathComponent] && ![name isEqual:@"."] && ![name isEqual:@".."] && ![name containsString:@"/"];
}

static BOOL addBookmark(NSMutableArray *bookmarks, NSURL *url, BOOL readOnly, NSError **error) {
    // A bookmark follows symlinks. Never issue a grant for a substituted directory.
    NSURL *home = [NSURL fileURLWithPath:NSHomeDirectory() isDirectory:YES];
    NSString *prefix = [home.path stringByAppendingString:@"/"];
    if (![url.path hasPrefix:prefix]) {
        *error = launchError(@"The selected directory is outside the host container.");
        return NO;
    }
    NSString *relative = [url.path substringFromIndex:prefix.length];
    NSURL *expected = [home.URLByResolvingSymlinksInPath URLByAppendingPathComponent:relative];
    if (![url.URLByResolvingSymlinksInPath.path isEqual:expected.path]) {
        *error = launchError(@"The selected directory resolves to another location.");
        return NO;
    }
    // Security-scoped and read-only bookmark creation flags are unavailable by name on iOS.
#if TARGET_OS_SIMULATOR
    // Simulator supports iOS implicit cross-process bookmarks; the macOS
    // explicit-scope flags create bookmarks that another process cannot resolve.
    NSURLBookmarkCreationOptions options = 0;
#else
    NSURLBookmarkCreationOptions options = (1 << 11) | (readOnly ? (1 << 12) : 0);
#endif
    NSData *data = [url bookmarkDataWithOptions:options includingResourceValuesForKeys:nil relativeToURL:nil error:error];
    if (data) [bookmarks addObject:data];
    return data != nil;
}

// Once a host uses restricted grants, private guests cannot initialize the
// shared Tweaks directory themselves. Maintain its existing bundled loader link
// from the host, without following a substituted directory.
static BOOL preparePrivateTweakLoader(NSURL *tweaks, NSError **error) {
    const char *directory = tweaks.fileSystemRepresentation;
    if (mkdir(directory, 0755) && errno != EEXIST) {
        *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
        return NO;
    }
    int fd = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
        return NO;
    }
    const char *name = "TweakLoader.dylib";
    struct stat item;
    // Preserve a working loader as ordinary private launches have always done.
    if (fstatat(fd, name, &item, 0) == 0) {
        close(fd);
        return YES;
    }
    if (fstatat(fd, name, &item, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(item.st_mode)) {
        unlinkat(fd, name, 0);
    }
    NSURL *target = [NSBundle.mainBundle.privateFrameworksURL URLByAppendingPathComponent:@"TweakLoader.dylib"];
    int result = symlinkat(target.fileSystemRepresentation, fd, name);
    int status = errno;
    close(fd);
    if (result == 0) return YES;
    *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:status userInfo:nil];
    return NO;
}

+ (BOOL)prepareLaunchGrantsForApp:(NSString *)app container:(NSString *)uuid userInfo:(NSMutableDictionary *)info scoped:(BOOL *)usesScopedLaunch error:(NSError **)error {
    BOOL scoped = [LCProtectionVault requiresScopedLaunchesForAuthorization];
    *usesScopedLaunch = scoped;
    if (scoped) info[@"lcScopedLaunch"] = @YES;
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray *bookmarks = info[@"bookmarks"];
    NSURL *doc = [fm URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask].firstObject;
    // Built-in SideStore has no managed data UUID. Even while every guest is
    // forced into Multitask, it needs only its dedicated Documents/SideStore.
    if ([app isEqual:@"builtinSideStore"] && uuid.length == 0) {
        NSURL *home = [doc URLByAppendingPathComponent:@"SideStore" isDirectory:YES];
        if (![fm createDirectoryAtURL:home withIntermediateDirectories:YES attributes:nil error:error]) return NO;
        return addBookmark(bookmarks, home, NO, error);
    }
    if (!validPathComponent(app) || !validPathComponent(uuid)) {
        *error = launchError(@"Invalid app or container selection.");
        return NO;
    }
    if ([LCProtectionVault isProtectedContainer:uuid]) {
        NSURL *root = LCProtectionRootURL(NSHomeDirectory());
        NSBundle *localExtension = [NSBundle bundleWithURL:[NSBundle.mainBundle.builtInPlugInsURL URLByAppendingPathComponent:@"LiveProcess.appex"]];
        if (!localExtension || ![LCUtils.liveProcessBundleIdentifier isEqual:localExtension.bundleIdentifier]) {
            *error = launchError(@"A protected app requires this LiveContainer’s LiveProcess extension.");
            return NO;
        }
        NSURL *bindingURL = LCProtectedBindingURL(root, uuid);
        NSDictionary *binding = [NSDictionary dictionaryWithContentsOfURL:bindingURL];
        if (![binding[@"app"] isEqual:app]) {
            *error = launchError(@"The protected container is unavailable for this app.");
            return NO;
        }
        NSData *token = [LCProtectionVault launchTokenForContainer:uuid forApp:app error:error];
        if (!token) return NO;
        NSURL *bundle = LCProtectedBundleURL(root, uuid);
        NSURL *home = LCProtectedHomeURL(root, uuid);
        if (![fm fileExistsAtPath:LCProtectedMarkerURL(home).path] ||
            ![fm fileExistsAtPath:[bundle URLByAppendingPathComponent:@"LCAppInfo.plist"].path]) {
            *error = launchError(@"This protected container is incomplete.");
            return NO;
        }
        NSMutableArray *objects = [NSMutableArray array];
        for (NSURL *url in @[bundle, home]) {
            struct stat status;
            if (lstat(url.fileSystemRepresentation, &status) || !S_ISDIR(status.st_mode)) {
                *error = launchError(@"The protected directory is unavailable.");
                return NO;
            }
            [objects addObject:@[@(status.st_dev), @(status.st_ino)]];
            if (!addBookmark(bookmarks, url, [url isEqual:bundle], error)) return NO;
        }
        info[@"lcProtection"] = @{@"container": uuid, @"app": app, @"tokenVersion": @1, @"token": token, @"objects": objects};
        return YES;
    }
    if (!scoped && [NSUserDefaults.standardUserDefaults boolForKey:@"LCSharePrivateDataWithLiveProcess"]) {
        return addBookmark(bookmarks, doc, NO, error);
    }
    bool shared = false;
    NSBundle *bundle = [LCSharedUtils findBundleWithBundleId:app isSharedAppOut:&shared];
    if (!bundle) {
        *error = launchError(@"App bundle not found.");
        return NO;
    }
    if (shared) return YES;
    if (!addBookmark(bookmarks, bundle.bundleURL, scoped, error)) return NO;
    NSURL *data = [doc URLByAppendingPathComponent:[@"Data/Application" stringByAppendingPathComponent:uuid] isDirectory:YES];
    if ([fm fileExistsAtPath:data.path] && !addBookmark(bookmarks, data, NO, error)) return NO;
    NSURL *tweaks = [doc URLByAppendingPathComponent:@"Tweaks" isDirectory:YES];
    if (scoped && !preparePrivateTweakLoader(tweaks, error)) return NO;
    return ![fm fileExistsAtPath:tweaks.path] || addBookmark(bookmarks, tweaks, scoped, error);
}


- (instancetype)initWithBundleId:(NSString*)bundleId dataUUID:(NSString*)dataUUID delegate:(id<AppSceneViewControllerDelegate>)delegate {
    self = [super initWithNibName:nil bundle:nil];
    self.delegate = delegate;
    self.dataUUID = dataUUID;
    self.bundleId = bundleId;
    self.scaleRatio = 1.0;
    self.isAppTerminationCleanUpCalled = false;
    self.isNativeWindow = [NSUserDefaults.lcSharedDefaults integerForKey:@"LCMultitaskMode" ] == 1;
    
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        UIKitFixesInit();
    });
    
    // init extension
    NSError* error = nil;
    _extension = [NSExtension extensionWithIdentifier:LCUtils.liveProcessBundleIdentifier error:&error];
    if(!_extension || error) {
        [delegate appSceneVC:self didInitializeWithError:error ?: launchError(@"The LiveProcess extension is unavailable.")];
        return nil;
    }
    _extension.preferredLanguages = @[];
    
    NSExtensionItem *item = [NSExtensionItem new];
    NSMutableArray* bookmarks = [NSMutableArray array];
    NSMutableDictionary *userInfo = @{
        @"hostUrlScheme": NSUserDefaults.lcAppUrlScheme,
        @"selected": _bundleId ?: @"",
        @"selectedContainer": _dataUUID ?: @"",
        @"bookmarks": bookmarks,
        @"lcHomePath": NSHomeDirectory(),
    }.mutableCopy;
    
    NSString* launchAppUrlScheme = [NSUserDefaults.standardUserDefaults stringForKey:@"launchAppUrlScheme"];
    [NSUserDefaults.lcUserDefaults removeObjectForKey:@"launchAppUrlScheme"];
    if(launchAppUrlScheme) {
        [userInfo setValue:launchAppUrlScheme forKey:@"launchAppUrlScheme"];
    }
    
    BOOL scoped = NO;
    if (![AppSceneViewController prepareLaunchGrantsForApp:bundleId container:dataUUID userInfo:userInfo scoped:&scoped error:&error]) {
        [delegate appSceneVC:self didInitializeWithError:error ?: launchError(@"Unable to authorize the guest launch.")];
        return nil;
    }
    if (![MultitaskManager registerMultitaskContainerWithContainer:self.dataUUID]) {
        [delegate appSceneVC:self didInitializeWithError:launchError(@"This container is already starting or running.")];
        return nil;
    }
    self.ownsContainerReservation = YES;
    item.userInfo = userInfo;
    if (!scoped) {
        @synchronized (AppSceneViewController.class) {
            self.tracksUnscopedRequest = YES;
            unscopedRequests++;
        }
    }

    __weak typeof(self) weakSelf = self;
    [_extension setRequestCancellationBlock:^(NSUUID *uuid, NSError *error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf finishRequestWithError:error ?: launchError(@"The guest launch was cancelled.")];
        });
    }];
    [_extension setRequestInterruptionBlock:^(NSUUID *uuid) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [weakSelf appTerminationCleanUp];
        });
    }];
    [_extension beginExtensionRequestWithInputItems:@[item] completion:^(NSUUID *identifier) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (self.isAppTerminationCleanUpCalled) return;
            int pid = identifier ? [self.extension pidForRequestIdentifier:identifier] : 0;
            if (pid <= 0) {
                [self finishRequestWithError:launchError(@"LiveProcess exited before it could start the app.")];
                return;
            }
            self.identifier = identifier;
            self.pid = pid;
            if (self.terminationRequested) {
                [self terminate];
                return;
            }
            [self.delegate appSceneVC:self didInitializeWithError:nil];
            [self setUpAppPresenter];
        });
    }];
    
    return self;
}

- (void)setUpAppPresenter {
    RBSProcessPredicate* predicate = [PrivClass(RBSProcessPredicate) predicateMatchingIdentifier:@(self.pid)];
    FBProcessManager *manager = [PrivClass(FBProcessManager) sharedInstance];
    // At this point, the process is spawned and we're ready to create a scene to render in our app
    RBSProcessHandle* processHandle = [PrivClass(RBSProcessHandle) handleForPredicate:predicate error:nil];
    [manager registerProcessForAuditToken:processHandle.auditToken];
    UIApplicationSceneSpecification *specification = [UIApplicationSceneSpecification specification];
    
    void (^updateSceneSettings)(id) = ^void(UIMutableApplicationSceneSettings *settings) {
        settings.canShowAlerts = YES;
        settings.cornerRadiusConfiguration = [[PrivClass(BSCornerRadiusConfiguration) alloc] initWithTopLeft:self.view.layer.cornerRadius bottomLeft:self.view.layer.cornerRadius bottomRight:self.view.layer.cornerRadius topRight:self.view.layer.cornerRadius];
        settings.displayConfiguration = UIScreen.mainScreen.displayConfiguration;
        settings.foreground = YES;
        //settings.interruptionPolicy = 2; // reconnect
        settings.level = 1;
        settings.persistenceIdentifier = self.dataUUID;
        settings.statusBarDisabled = !self.isNativeWindow;
        //settings.previewMaximumSize =
        //settings.deviceOrientationEventsEnabled = YES;
        if(!self.usesHostingControllerAPI) {
            settings.safeAreaInsetsPortrait = self.view.safeAreaInsets;
        }
    };
    void (^updateSceneClientSettings)(id) = ^void(UIMutableApplicationSceneClientSettings *clientSettings) {
        clientSettings.interfaceOrientation = UIInterfaceOrientationPortrait;
        clientSettings.statusBarStyle = 0;
    };

    if (@available(iOS 18.0, *)) {
        // Use new API for iOS 18+. While some of these APIs are available since 17.0, we're only interested in fixing event deferring issue
        _UISceneHostingControllerAdvancedConfiguration *config = [[_UISceneHostingControllerAdvancedConfiguration alloc] initWithProcessIdentity:processHandle.identity];
        config.sceneSpecification = specification;
        if (@available(iOS 27.0, *)) {} else {
            // on 27 manually adding this is not need, also setAdditionalExtensions: doesn't exist for some reason
            config.additionalExtensions = [NSOrderedSet orderedSetWithArray:@[
                PrivClass(_UISceneHostingEventDeferringExtension),
            ]];
        }
        self.hostingController = [[_UISceneHostingController alloc] initWithAdvancedConfiguration:config];
        /// !! do NOT use self.hostingController.sceneView here as it breaks keyboard focus on iOS 26 below. I have no idea why this happens even though both return the same object. Maybe sceneView didn't initialize its ViewController properly?
        self.contentView = self.hostingController.sceneViewController.view;
        self.contentView.clipsToBounds = NO;
        // _scenePresenter was a property in 26, but made only ivar in 27
        self.presenter = [self.contentView valueForKey:@"_scenePresenter"];
        self.sceneID = self.presenter.identifier;
        FBScene *scene = self.presenter.scene;
        [scene configureParameters:^(FBSMutableSceneParameters *parameters) {
            [parameters updateSettingsWithBlock:updateSceneSettings];
            [parameters updateClientSettingsWithBlock:updateSceneClientSettings];
        }];
        
        /// Fix keyboard focus by setting up event deferring extension. Previously we worked around it by changing identifier, but that broke other things
        _UISceneEventDeferringHostComponent *deferringComponent = self.hostingController._eventDeferringComponent;
        NSAssert(deferringComponent, @"Unexpectedly nil _UISceneEventDeferringHostComponent");
        if (@available(iOS 27.0, *)) { // _UIKeyboardArbiterUsesDeferringGraph()
            /// UIKitCore`__85-[_UIRemoteViewControllerSceneHostingImpl _viewServiceHostSessionDidConnectToClient:]_block_invoke
            /// iOS 27 requires setting up _UISceneEventDeferringHostComponent for keyboard focus to work
            
            /// Replicate these methods since they are made private
            /// -[_UISceneEventDeferringHostComponent setFirstResponderTrackingSelectionPath:]:
            [deferringComponent setValue:self forKey:@"_firstResponderTrackingSelectionPath"];
            // if (!deferringComponent->_flags.clientIsInChain) return;
            /// -[_UISceneEventDeferringHostComponent becomeFirstResponderIfNecessary]:
            // if (deferringComponent->_flags.maintainHostFirstResponderWhenClientWantsKeyboard)
            
            deferringComponent.grantBehavior = 2;
            deferringComponent.selectionRequestBehavior = 2;
        }
        /// UIKitCore`-[_UISceneHostingController createSceneWithConfiguration:]
        /// Lower iOS uses _UISceneHostingEventDeferringExtension, no further setup needed
        
        // Now it's time to get the initial settings from decorated VC
        [self.delegate appSceneVCWillActivateScene:self];
        [self addChildViewController:self.hostingController.sceneViewController];
        
        // For new API, let FBSSceneObserver send host scene events instead of NSExtensionContext
        NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
        [center removeObserver:self.extension name:UIApplicationDidBecomeActiveNotification object:UIApp];
        [center removeObserver:self.extension name:UIApplicationWillResignActiveNotification object:UIApp];
        [center removeObserver:self.extension name:UIApplicationDidEnterBackgroundNotification object:UIApp];
        [center removeObserver:self.extension name:UIApplicationWillEnterForegroundNotification object:UIApp];
    } else {
        self.sceneID = [NSString stringWithFormat:@"sceneID:%@-%@", @"LiveProcess", self.dataUUID];
        FBSMutableSceneDefinition *definition = [PrivClass(FBSMutableSceneDefinition) definition];
        definition.identity = [PrivClass(FBSSceneIdentity) identityForIdentifier:self.sceneID];
        definition.clientIdentity = [PrivClass(FBSSceneClientIdentity) identityForProcessIdentity:processHandle.identity];
        definition.specification = specification;
        
        FBSMutableSceneParameters *parameters = [PrivClass(FBSMutableSceneParameters) parametersForSpecification:specification];
        [parameters updateSettingsWithBlock:updateSceneSettings];
        [parameters updateClientSettingsWithBlock:updateSceneClientSettings];
        FBScene *scene = [[PrivClass(FBSceneManager) sharedInstance] createSceneWithDefinition:definition initialParameters:parameters];
        self.presenter = [scene.uiPresentationManager createPresenterWithIdentifier:self.sceneID];
        [self.presenter modifyPresentationContext:^(UIMutableScenePresentationContext *context) {
            context.appearanceStyle = 2;
        }];
        [self.presenter activate];
        
        self.contentView = [[UIView alloc] init];
        [self.contentView addSubview:self.presenter.presentationView];
    }
    [self.view addSubview:_contentView];
    
    // If we have a staging URL scheme, pass it now
    NSString *launchUrl = [NSUserDefaults.standardUserDefaults stringForKey:@"launchAppUrlScheme"];
    if(launchUrl) {
        [NSUserDefaults.standardUserDefaults removeObjectForKey:@"launchAppUrlScheme"];
        [self openURLScheme:launchUrl];
    }
    
    self.contentView.layer.anchorPoint = CGPointMake(0, 0);
    self.contentView.layer.position = CGPointMake(0, 0);
    
    [self.view.window.windowScene _registerSettingsDiffActionArray:@[self] forKey:self.sceneID];
}

- (BOOL)terminate {
    if (!self.ownsContainerReservation) return NO;
    self.terminationRequested = YES;
    if(self.isAppRunning) {
        [self.extension _kill:SIGTERM];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (self.ownsContainerReservation && self.isAppRunning) [self.extension _kill:SIGKILL];
        });
    }
    return YES;
}

- (void)_performActionsForUIScene:(UIScene *)scene withUpdatedFBSScene:(id)fbsScene settingsDiff:(FBSSceneSettingsDiff *)diff fromSettings:(UIApplicationSceneSettings *)settings transitionContext:(id)context lifecycleActionType:(uint32_t)actionType {
    if(!self.isAppRunning) {
        [self appTerminationCleanUp];
        return;
    }
    if(!diff) return;
    
    UIMutableApplicationSceneSettings *baseSettings = [diff settingsByApplyingToMutableCopyOfSettings:settings];
    UIApplicationSceneTransitionContext *newContext = [context copy];
    newContext.actions = nil;
    [self.delegate appSceneVC:self didUpdateFromSettings:baseSettings transitionContext:newContext lifecycleActionType:actionType];
}

- (void)viewWillLayoutSubviews {
    /// For native window we let iPadOS handle it however it wants, which is usually live resize (autoresizingMask set in appSceneVCWillActivateScene)
    if(_contentView.autoresizingMask != (UIViewAutoresizingFlexibleWidth|UIViewAutoresizingFlexibleHeight)) {
        [self updateFrameWithSettingsBlock:nil];
    }
}
- (void)updateFrameWithSettingsBlock:(void (^)(UIMutableApplicationSceneSettings *settings))block {
    __block int currentDebounceToken = ++_resizeDebounceToken;
    dispatch_block_t queueBlock = ^{
        if(currentDebounceToken != self.resizeDebounceToken) {
            return;
        }
        [self updateSettingsWithBlock:^(UIMutableApplicationSceneSettings *settings) {
            settings.deviceOrientation = UIDevice.currentDevice.orientation;
            settings.interfaceOrientation = self.view.window.windowScene.interfaceOrientation;
            CGRect frame = self.view.frame;
            if(!self.usesHostingControllerAPI) {
                frame.size.width /= self.scaleRatio;
                frame.size.height /= self.scaleRatio;
            }
            if(UIInterfaceOrientationIsLandscape(settings.interfaceOrientation)) {
                CGSize size = frame.size;
                frame.size.width = size.height;
                frame.size.height = size.width;
            }
            settings.frame = frame;
            if(block) {
                block(settings);
            }
        }];
    };
    if(_shouldSkipDebounceOnce) {
        _shouldSkipDebounceOnce = NO;
        queueBlock();
    } else {
        dispatch_time_t delay = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.05 * NSEC_PER_SEC));
        dispatch_after(delay, dispatch_get_main_queue(), queueBlock);
    }
}
- (void)updateSettingsWithBlock:(void(^)(UIMutableApplicationSceneSettings *settings))updateSettingsBlock {
    if(_shouldIgnoreSceneUpdates) {
        // Ignore all updates when in PiP mode
        return;
    }
    
    if(!_hostingController && self.contentView) {
        // Legacy path
        [self.presenter.scene updateSettingsWithBlock:updateSettingsBlock];
        return;
    }
    
    /// iOS 18.0 path, most are automatically handled by setting values to _UISceneHostingViewController
    /// This is also reachable on legacy path when contentView is nil during early setup
    UIMutableApplicationSceneSettings *tempSettings = [self.presenter.scene.settings mutableCopy];
    if(!tempSettings) {
        tempSettings = [UIMutableApplicationSceneSettings new];
    }
    updateSettingsBlock(tempSettings);
    CGRect frame = tempSettings.frame;
    if(UIInterfaceOrientationIsLandscape(tempSettings.interfaceOrientation)) {
        frame = CGRectMake(frame.origin.x, frame.origin.y, frame.size.height, frame.size.width);
    }
    
    if (self.contentView) {
        BOOL isiOS26 = NO;
        if(@available(iOS 19.0, *)) { if(@available(iOS 27.0, *)) {} else isiOS26 = YES; }
        // Discard position
        frame.origin = CGPointZero;
        self.contentView.frame = frame;
    } else {
        // This method can be called while contentView is nil to set up initial frame
        self.view.frame = frame;
    }
}

- (BOOL)isAppRunning {
    return _pid > 0 && getpgid(_pid) > 0;
}

- (void)appTerminationCleanUp {
    [self finishRequestWithError:nil];
}

// All extension completions arrive on the main queue so cleanup and PID
// delivery cannot race. A failed launch must never trigger auto-relaunch.
- (void)finishRequestWithError:(NSError *)error {
    if (_isAppTerminationCleanUpCalled) return;
    _isAppTerminationCleanUpCalled = true;
    [self releaseLaunchReservation];
    if(self.sceneID) {
        [[PrivClass(FBSceneManager) sharedInstance] destroyScene:self.sceneID withTransitionContext:nil];
    }
    if(self.usesHostingControllerAPI) {
        if(@available(iOS 17.0, *)) {
            [self.hostingController invalidate];
            [self.hostingController.sceneViewController removeFromParentViewController];
            self.hostingController = nil;
        }
    } else if(self.presenter){
        [self.presenter deactivate];
        [self.presenter invalidate];
    }
    self.presenter = nil;
    if (error || self.pid <= 0 || (self.terminationRequested && !self.contentView)) {
        [self.delegate appSceneVC:self didInitializeWithError:error ?: launchError(@"LiveProcess exited before it could start the app.")];
    } else {
        [self.delegate appSceneVCAppDidExit:self];
    }
}

- (void)setBackgroundNotificationEnabled:(bool)enabled {
    if(self.usesHostingControllerAPI) {
        /// Issue with new API: FBSSceneObserver takes priority over to send UIApplicationWillResignActiveNotification regressed #942,
        /// so here we make it foreground (UIApplicationDidBecomeActiveNotification) again.
        [self.presenter.scene updateSettingsWithBlock:^(UIMutableApplicationSceneSettings *settings) {
            settings.foreground = YES;
            settings.deactivationReasons = 0;
        }];
        return;
    }
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    if(enabled) {
        // Re-add UIApplicationDidEnterBackgroundNotification
        [center addObserver:self.extension selector:@selector(_hostDidEnterBackgroundNote:) name:UIApplicationDidEnterBackgroundNotification object:UIApp];
        [center addObserver:self.extension selector:@selector(_hostWillResignActiveNote:) name:UIApplicationWillResignActiveNotification object:UIApp];
    } else {
        // Remove UIApplicationDidEnterBackgroundNotification so apps like YouTube can continue playing video
        [center removeObserver:self.extension name:UIApplicationDidEnterBackgroundNotification object:UIApp];
        [center removeObserver:self.extension name:UIApplicationWillResignActiveNotification object:UIApp];
    }
}

- (void)viewDidMoveToWindow:(UIWindow *)newWindow shouldAppearOrDisappear:(BOOL)appear {
    [super viewDidMoveToWindow:newWindow shouldAppearOrDisappear:appear];
    if(!newWindow) {
        if(self.sceneID) {
            [self.view.window.windowScene _unregisterSettingsDiffActionArrayForKey:self.sceneID];
        }
        self.delegate = nil;
    }
}

- (void)openURLScheme:(NSString *)urlString {
    [self.presenter.scene updateSettingsWithTransitionBlock:^(id settings) {
        // pull from UserDefaults.standard.setValue(launchURLStr, forKey: "launchAppUrlScheme")
        UIApplicationSceneTransitionContext *context = [UIApplicationSceneTransitionContext new];
        NSURL *url = [NSURL URLWithString:urlString];
        context.payload = @{UIApplicationLaunchOptionsURLKey: urlString};
        context.actions = [NSSet setWithObject:[[UIOpenURLAction alloc] initWithURL:url]];
        return context;
    }];
}

- (void)handleStatusBarTapAction:(UIAction *)action {
    [self.presenter.scene updateSettingsWithTransitionBlock:^(id settings) {
        UIApplicationSceneTransitionContext *context = [UIApplicationSceneTransitionContext new];
        context.actions = [NSSet setWithObject:action];
        return context;
    }];
}

- (BOOL)usesHostingControllerAPI {
    return _hostingController != nil;
}

@end
 

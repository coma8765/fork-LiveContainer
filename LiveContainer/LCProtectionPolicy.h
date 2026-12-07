#pragma once
#include <stdbool.h>

// This probe also runs in the host executable, before loading any guest
// libraries or LiveContainerShared. Ignore transient failures when caching.
__attribute__((visibility("hidden"))) bool LCProtectionRequiresScopedLaunchesUncached(bool *cacheable);

#ifdef __OBJC__
#import <Foundation/Foundation.h>
__attribute__((visibility("hidden"))) extern NSString *const LCProtectionVaultGroupName;
__attribute__((visibility("hidden"))) extern NSString *const LCProtectionVaultService;
__attribute__((visibility("hidden"))) BOOL LCProtectionIsPrimaryHost(void);
__attribute__((visibility("hidden"))) NSMutableDictionary *LCProtectionVaultQuery(NSString *uuid);
#endif

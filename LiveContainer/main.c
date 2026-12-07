#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "LCProtectionPolicy.h"

void* lcShared = 0;

int LiveContainerMainC(int argc, char *argv[], char *envp[]) {
    const char *home = getenv("HOME");

    int (*lcMain)(int argc, char *argv[], char *envp[]) = 0;
    
    if (!home) {
        abort();
    }
    bool loadedGuestLibrary = false;
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/Library/preloadLibraries.txt", home);
    FILE *file = fopen(path, "r");
    if (!file) {
        goto loadlc;
    }
    if (LCProtectionRequiresScopedLaunchesUncached(NULL)) {
        fclose(file);
        remove(path);
        goto loadlc;
    }
    char line[PATH_MAX];
    while (fgets(line, sizeof(line), file)) {
        // Remove trailing newline if present
        size_t len = strlen(line);
        if (len > 0 && line[len - 1] == '\n') {
            line[len - 1] = '\0';
        }
        if (line[0] && dlopen(line, RTLD_LAZY|RTLD_GLOBAL)) loadedGuestLibrary = true;
    }
    
    fclose(file);
    remove(path);
    
loadlc:
    lcShared = dlopen("@executable_path/Frameworks/LiveContainerShared.framework/LiveContainerShared", RTLD_LAZY|RTLD_GLOBAL);
    if (!lcShared) return 1;
    if (loadedGuestLibrary) {
        void (*markLoaded)(void) = dlsym(lcShared, "LCMarkHostGuestCodeLoaded");
        if (!markLoaded) return 1;
        markLoaded();
    }
    lcMain = dlsym(lcShared, "LiveContainerMain");
    __attribute__((musttail)) return lcMain(argc, argv, envp);
}

import Foundation

struct LaunchAppRoute {
    let scheme: String?
    let directNewLaunch: Bool
    let allowClassicMode: Bool

    init(isShared: Bool, hasPrivateDocuments: Bool, runningScheme: String?,
         freeSharedScheme: @autoclosure () -> String?, primaryInUse: @autoclosure () -> Bool) {
        if let runningScheme {
            scheme = runningScheme.hasSuffix(".liveprocess") ? String(runningScheme.dropLast(".liveprocess".count)) : runningScheme
        } else {
            scheme = isShared ? freeSharedScheme() : "livecontainer"
        }
        // The primary authorizes its own scoped launches. Shared guests can
        // still use an installed secondary without a private Documents grant.
        let direct = scheme != nil && (scheme != "livecontainer" || hasPrivateDocuments)
        directNewLaunch = direct && runningScheme == nil
        allowClassicMode = direct && (runningScheme != nil || isShared || !primaryInUse())
    }
}

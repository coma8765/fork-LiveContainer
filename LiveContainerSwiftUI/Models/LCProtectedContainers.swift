import Foundation

/// The owner registry stays in the host sandbox. A guest receives bookmarks only to
/// its own executable and home, never the registry or their parent directories.
enum LCProtectedContainers {
    static let root = LCProtectionRootURL(NSHomeDirectory())

    static func home(_ id: String) -> URL {
        LCProtectedHomeURL(root, id)
    }

    static func bundle(_ id: String) -> URL {
        LCProtectedBundleURL(root, id)
    }

    private struct Binding: Codable {
        let app: String
        let name: String
        let group: Int
    }

    static func containers(for app: String) -> [LCContainer] {
        let directory = LCProtectedBindingDirectory(root)
        let records = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        return records.sorted { $0.lastPathComponent < $1.lastPathComponent }.compactMap { url in
            let id = url.deletingPathExtension().lastPathComponent
            guard UUID(uuidString: id) != nil, let data = try? Data(contentsOf: url),
                  let entry = try? PropertyListDecoder().decode(Binding.self, from: data), entry.app == app else { return nil }
            let item = LCContainer(folderName: id, name: entry.name, isShared: false, isolateAppGroup: true)
            item.isProtected = true
            item.loadName()
            return item
        }
    }

    @MainActor
    static func enroll(ipa: URL, app: LCAppInfo, name: String, group: Int) async throws -> LCContainer {
        guard #available(iOS 16, *), LCProtectionVault.isAvailable, !app.isShared, !(app is BuiltInSideStoreAppInfo),
              let owner = app.relativeBundlePath, let bundleID = app.bundleIdentifier(),
              let plugins = Bundle.main.builtInPlugInsURL,
              let liveProcess = Bundle(url: plugins.appendingPathComponent("LiveProcess.appex")),
              liveProcess.bundleIdentifier == LCUtils.liveProcessBundleIdentifier() else {
            throw "Protection requires a private app and the primary LiveContainer with its LiveProcess extension."
        }
        #if !targetEnvironment(simulator) && !targetEnvironment(macCatalyst)
        if #available(iOS 26.0, *), LCSharedUtils.certificatePassword() == nil {
            throw "Set up JIT-less signing in LiveContainer settings before creating a protected container."
        }
        #endif
        let fm = FileManager.default
        let id = UUID().uuidString
        for directory in [LCProtectedStagingDirectory(root), LCProtectedBindingDirectory(root), LCProtectedPendingDirectory(root),
                          LCProtectedDataDirectory(root), LCProtectedApplicationsDirectory(root)] {
            try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        }
        let stage = LCProtectedStagingDirectory(root).appendingPathComponent(id)
        try fm.createDirectory(at: stage, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: stage) }
        let access = ipa.startAccessingSecurityScopedResource()
        defer { if access { ipa.stopAccessingSecurityScopedResource() } }
        let extracted = await Task.detached {
            extractProtectedIPA(ipa.path, stage.path, Progress(totalUnitCount: 0))
        }.value
        guard extracted == 0 else { throw "Could not read the selected IPA." }
        let payload = stage.appendingPathComponent("Payload")
        let apps = try fm.contentsOfDirectory(at: payload, includingPropertiesForKeys: nil).filter { $0.pathExtension == "app" }
        guard apps.count == 1, let source = apps.first,
              let info = NSDictionary(contentsOf: source.appendingPathComponent("Info.plist")),
              info["CFBundleIdentifier"] as? String == bundleID,
              let executable = info["CFBundleExecutable"] as? String,
              !executable.isEmpty, executable == (executable as NSString).lastPathComponent,
              fm.isExecutableFile(atPath: source.appendingPathComponent(executable).path),
              let copy = LCAppInfo(bundlePath: source.path) else {
            throw "Choose the original IPA for this app."
        }
        copy.dontInjectTweakLoader = true
        copy.dontLoadTweakLoader = true
        copy.helperProcessesSupport = app.helperProcessesSupport
        copy.doUseLCBundleId = false
        copy.dontSign = false
        try await prepareExecutable(copy, forceSign: true)
        guard !copy.is32bit else { throw "Protected containers require an app compatible with Multitask." }
        guard !app.isShared, app.relativeBundlePath == owner,
              URL(fileURLWithPath: app.bundlePath()).standardizedFileURL.path == LCPath.bundlePath.appendingPathComponent(owner).standardizedFileURL.path else {
            throw "The app must remain in primary private storage during enrollment."
        }
        guard !AppSceneViewController.hasUnscopedGuestSessions() else {
            throw "Close existing guest sessions before enabling protected containers."
        }
        let pending = LCProtectedPendingURL(root, id)
        try PropertyListEncoder().encode(Binding(app: owner, name: name, group: group)).write(to: pending, options: .atomic)
        LCProtectionVault.invalidateCachedPolicy()
        defer { LCProtectionVault.invalidateCachedPolicy() }
        do {
            try LCProtectionVault.enrollNewContainer(id, forApp: owner, group: group)
        } catch {
            try fm.removeItem(at: pending)
            throw error
        }
        do {
            try fm.moveItem(at: source, to: bundle(id))
            let system = LCProtectedSystemDirectory(home(id))
            try fm.createDirectory(at: system, withIntermediateDirectories: true)
            let marker = try PropertyListSerialization.data(fromPropertyList: ["version": 1, "tokenVersion": 1], format: .binary, options: 0)
            try marker.write(to: LCProtectedMarkerURL(home(id)), options: .atomic)
            let container = LCContainer(folderName: id, name: name, isShared: false, isolateAppGroup: true)
            container.isProtected = true
            try container.writeContainerInfo(appIdentifier: bundleID, keychainGroupId: group)
            try fm.moveItem(at: pending, to: LCProtectedBindingURL(root, id))
            LCUtils.appGroupUserDefault.removeObject(forKey: "LCLaunchExtensionPrivateDocBookmark")
            return container
        } catch {
            try? finishRemoval(id)
            throw error
        }
    }

    static func prepareForLaunch(_ container: LCContainer, app: LCAppInfo) async throws {
        let url = bundle(container.folderName)
        guard FileManager.default.fileExists(atPath: url.appendingPathComponent("LCAppInfo.plist").path),
              let snapshot = LCAppInfo(bundlePath: url.path),
              snapshot.dontInjectTweakLoader, snapshot.dontLoadTweakLoader else {
            throw "The protected app snapshot is missing or incompatible."
        }
        if snapshot.helperProcessesSupport != app.helperProcessesSupport {
            snapshot.helperProcessesSupport = app.helperProcessesSupport
        }
        try await prepareExecutable(snapshot, forceSign: false)
    }

    private static func prepareExecutable(_ app: LCAppInfo, forceSign: Bool) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            app.patchExecAndSignIfNeed(completionHandler: { success, message in
                if success { continuation.resume() } else { continuation.resume(throwing: message ?? "Could not prepare the protected app.") }
            }, progressHandler: { _ in }, forceSign: forceSign)
        }
    }

    private static func finishRemoval(_ id: String) throws {
        let fm = FileManager.default
        for url in [bundle(id), home(id)] where fm.fileExists(atPath: url.path) {
            try fm.removeItem(at: url)
        }
        try LCProtectionVault.deleteToken(forContainer: id)
        let pending = LCProtectedPendingURL(root, id)
        if fm.fileExists(atPath: pending.path) { try fm.removeItem(at: pending) }
    }

    private static func requireIdle(_ container: LCContainer) throws {
        let id = container.folderName
        guard container.isProtected, UUID(uuidString: id) != nil,
              !MultitaskManager.isUsing(container: id),
              LCSharedUtils.getContainerUsingLCScheme(withFolderName: id) == nil else {
            throw "Close the protected container before changing its data."
        }
    }

    static func reset(_ container: LCContainer, keychainOnly: Bool) throws {
        try requireIdle(container)
        let fm = FileManager.default
        let system = LCProtectedSystemDirectory(container.containerURL)
        let directory = try system.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard directory.isDirectory == true, directory.isSymbolicLink != true else {
            throw "Cannot reset a protected container with invalid system data."
        }
        if keychainOnly {
            let file = LCProtectedKeychainURL(system)
            if fm.fileExists(atPath: file.path) { try fm.removeItem(at: file) }
            return
        }
        let preserved = [LCProtectedMarkerURL(container.containerURL), LCProtectedKeychainURL(system),
                         LCProtectedKeychainLockURL(system)].map(\.lastPathComponent)
        for url in try fm.contentsOfDirectory(at: system, includingPropertiesForKeys: nil)
            where !preserved.contains(url.lastPathComponent) {
            try fm.removeItem(at: url)
        }
        for url in try fm.contentsOfDirectory(at: container.containerURL, includingPropertiesForKeys: nil)
            where !["LCContainerInfo.plist", system.lastPathComponent].contains(url.lastPathComponent) {
            try fm.removeItem(at: url)
        }
    }

    static func remove(_ container: LCContainer) throws {
        try requireIdle(container)
        let id = container.folderName
        let fm = FileManager.default
        defer { LCProtectionVault.invalidateCachedPolicy() }
        let binding = LCProtectedBindingURL(root, id)
        if fm.fileExists(atPath: binding.path) {
            try fm.moveItem(at: binding, to: LCProtectedPendingURL(root, id))
        }
        try finishRemoval(id)
    }

    /// No guest can use a pending enrollment. Finish a previously interrupted
    /// enrollment rollback or confirmed deletion before loading the app list.
    static func recover() throws {
        LCProtectionVault.invalidateCachedPolicy()
        defer { LCProtectionVault.invalidateCachedPolicy() }
        let fm = FileManager.default
        let pending = LCProtectedPendingDirectory(root)
        if fm.fileExists(atPath: pending.path) {
            for url in try fm.contentsOfDirectory(at: pending, includingPropertiesForKeys: nil) {
                let id = url.deletingPathExtension().lastPathComponent
                if UUID(uuidString: id) != nil { try finishRemoval(id) }
            }
        }
        let stage = LCProtectedStagingDirectory(root)
        if fm.fileExists(atPath: stage.path) { try fm.removeItem(at: stage) }
    }
}

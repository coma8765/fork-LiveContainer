//
//  MultitaskManager.swift
//  LiveContainer
//
//  Created by s s on 2026/3/20.
//

enum MultitaskMode : Int {
    case virtualWindow = 0
    case nativeWindow = 1
}

@objc class MultitaskManager : NSObject {
    private static var usingMultitaskContainers = Set<String>()
    private static let lock = NSLock()

    // Reserve before handing the request to PlugInKit. A pending request can
    // already hold the token, even before a process identifier is available.
    @objc class func registerMultitaskContainer(container: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return usingMultitaskContainers.insert(container).inserted
    }

    @objc class func unregisterMultitaskContainer(container: String) {
        lock.lock()
        defer { lock.unlock() }
        usingMultitaskContainers.remove(container)
    }

    @objc class func isUsing(container: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return usingMultitaskContainers.contains(container)
    }

    @objc class func isMultitasking() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return !usingMultitaskContainers.isEmpty
    }
}

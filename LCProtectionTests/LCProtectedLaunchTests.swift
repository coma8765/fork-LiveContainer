import XCTest
import SwiftUI
@testable import LiveContainerSwiftUI

#if targetEnvironment(simulator)
@available(iOS 16, *)
final class LCProtectedLaunchTests: XCTestCase {
    @available(iOS 16.1, *)
    @MainActor
    func testRejectedLaunchLeavesBothWindowModesUsable() async throws {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let root = try XCTUnwrap(scene.keyWindow?.rootViewController)
        let hostedViews = MultitaskDockManager.shared.windowHostingView
        let initialChildren = root.children.count
        let initialViews = hostedViews.subviews.count
        let container = UUID().uuidString
        let invalidApp = "../missing.app"
        let modeStore = LCUtils.appGroupUserDefault
        let previousMode = modeStore.object(forKey: "LCMultitaskMode")
        defer { modeStore.set(previousMode, forKey: "LCMultitaskMode") }
        modeStore.set(0, forKey: "LCMultitaskMode")
        UserDefaults.standard.set(invalidApp, forKey: "selected")
        UserDefaults.standard.set(container, forKey: "selectedContainer")
        do {
            _ = try await LCUtils.launchMultitaskGuestApp("Rejected fixture")
            XCTFail("Expected launch authorization to fail")
        } catch {
            XCTAssertEqual(error.localizedDescription, "Invalid app or container selection.")
        }
        XCTAssertEqual(root.children.count, initialChildren)
        XCTAssertEqual(hostedViews.subviews.count, initialViews)

        let rejected = expectation(description: "native window reported the launch error")
        let nativeView = AppSceneViewSwiftUI(show: .constant(true), bundleId: invalidApp, dataUUID: container,
            initSize: CGSize(width: 320, height: 480), onAppInitialize: { pid, error in
                XCTAssertEqual(pid, 0)
                XCTAssertEqual(error?.localizedDescription, "Invalid app or container selection.")
                rejected.fulfill()
            }, onExit: { XCTFail("A rejected launch cannot produce an application exit") })
        let window = UIWindow(windowScene: scene)
        defer { window.isHidden = true }
        window.rootViewController = UIHostingController(rootView: nativeView)
        window.isHidden = false
        window.layoutIfNeeded()
        await fulfillment(of: [rejected], timeout: 5)
        XCTAssertFalse(MultitaskManager.isUsing(container: container))
    }

    @MainActor
    func testGuestReadsEncryptedKeychainAfterRelaunch() async throws {
        let fm = FileManager.default
        let ipa = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "ProtectedGuest", withExtension: "ipa"))
        let owner = "ProtectedFixture-\(UUID().uuidString).app"
        let ownerDirectory = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Applications")
            .appendingPathComponent(owner)
        try fm.createDirectory(at: ownerDirectory, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: ownerDirectory) }

        let info = try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleIdentifier": "org.livecontainer.test.protected-guest",
            "CFBundleName": "ProtectedGuest"
        ], format: .binary, options: 0)
        try info.write(to: ownerDirectory.appendingPathComponent("Info.plist"))
        let app = try XCTUnwrap(LCAppInfo(bundlePath: ownerDirectory.path))
        app.relativeBundlePath = owner
        let container = try await LCProtectedContainers.enroll(ipa: ipa, app: app, name: "Protected fixture", group: 0)
        defer { try? LCProtectedContainers.remove(container) }

        let home = LCProtectedContainers.home(container.folderName)
        let receipt = home.appendingPathComponent("Documents/launch-receipt.plist")
        let model = LCAppModel(appInfo: app)
        XCTAssertTrue(model.uiContainers.contains { $0.isProtected && $0.folderName == container.folderName })
        var pids: [Int32] = []
        for reopening in [false, true] {
            // A caller can request Classic mode. The active host policy must
            // still route the protected container through its own LiveProcess.
            try await model.runApp(multitask: false, containerFolderName: container.folderName)
            try await waitFor("guest receipt for launch \(pids.count + 1)") {
                guard let record = NSDictionary(contentsOf: receipt) else { return false }
                return record["reopening"] as? Bool == reopening
            }
            let result = try XCTUnwrap(NSDictionary(contentsOf: receipt))
            XCTAssertEqual(result["add"] as? Int, 0)
            XCTAssertEqual(result["read"] as? Int, 0)
            XCTAssertEqual(result["matches"] as? Bool, true)
            XCTAssertEqual(result["privateTmp"] as? Bool, true)
            let pid = try XCTUnwrap(result["pid"] as? Int32)
            XCTAssertFalse(pids.contains(pid))
            pids.append(pid)
            try await waitFor("LiveProcess to exit") {
                !MultitaskManager.isUsing(container: container.folderName) && getpgid(pid) < 0
            }
        }
        let bytes = try Data(contentsOf: home.appendingPathComponent("SystemData/LCKeychain.lckc"))
        XCTAssertNil(bytes.range(of: Data("sample credential for protected launch test".utf8)))
        XCTAssertNil(bytes.range(of: Data("fixture.account".utf8)))
    }

    @MainActor
    func testProtectedAndOrdinaryGuestsRunTogether() async throws {
        let fm = FileManager.default
        let ipa = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "ProtectedGuest", withExtension: "ipa"))
        let staging = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: staging, withIntermediateDirectories: false)
        defer { try? fm.removeItem(at: staging) }
        let extracted = extractProtectedIPA(ipa.path, staging.path, Progress(totalUnitCount: 0))
        XCTAssertEqual(extracted, 0)
        let owner = "Coexist-\(UUID().uuidString).app"
        let directory = LCPath.bundlePath.appendingPathComponent(owner)
        try fm.createDirectory(at: LCPath.bundlePath, withIntermediateDirectories: true)
        try fm.moveItem(at: staging.appendingPathComponent("Payload/ProtectedGuest.app"), to: directory)
        defer { try? fm.removeItem(at: directory) }
        let app = try XCTUnwrap(LCAppInfo(bundlePath: directory.path))
        app.relativeBundlePath = owner
        app.dontInjectTweakLoader = true
        app.dontLoadTweakLoader = true
        app.doSymlinkInbox = true
        let ordinaryID = UUID().uuidString
        let ordinary = LCContainer(folderName: ordinaryID, name: "Ordinary fixture", isShared: false)
        try ordinary.writeContainerInfo(appIdentifier: app.bundleIdentifier(), keychainGroupId: 0)
        app.containers = [ordinary]
        app.dataUUID = ordinaryID
        defer { try? fm.removeItem(at: ordinary.containerURL) }
        let protected = try await LCProtectedContainers.enroll(ipa: ipa, app: app, name: "Protected fixture", group: 0)
        defer { try? LCProtectedContainers.remove(protected) }
        XCTAssertTrue(LCProtectionVault.requiresScopedLaunches)

        // The two guests use identical service and account attributes. Only
        // the ordinary guest's fixture item should appear in the system store.
        let service = "coexist." + UUID().uuidString
        let team = try XCTUnwrap(LCSharedUtils.teamIdentifier())
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service, kSecAttrAccount as String: "fixture.account",
            kSecAttrAccessGroup as String: team + ".com.kdt.livecontainer.shared"
        ]
        defer { SecItemDelete(query as CFDictionary) }
        let protectedValue = "protected-" + UUID().uuidString
        let ordinaryValue = "ordinary-" + UUID().uuidString
        let guests = [(ordinary, ordinaryValue), (protected, protectedValue)]
        let releaseURLs = guests.map { $0.0.containerURL.appendingPathComponent("Documents/fixture-finished") }
        defer { for url in releaseURLs { try? Data().write(to: url) } }
        var guestPIDs: [Int32] = []
        for (guest, value) in guests {
            let documents = guest.containerURL.appendingPathComponent("Documents")
            try fm.createDirectory(at: documents, withIntermediateDirectories: true)
            var launchSettings = ["value": value, "service": service]
            if guest.folderName == ordinaryID { launchSettings["openInDocument"] = UUID().uuidString + ".txt" }
            let settings = try PropertyListSerialization.data(fromPropertyList: launchSettings, format: .binary, options: 0)
            try settings.write(to: documents.appendingPathComponent("fixture-settings.plist"))
            let model = LCAppModel(appInfo: app)
            try await model.runApp(multitask: false, containerFolderName: guest.folderName)
            let receipt = documents.appendingPathComponent("launch-receipt.plist")
            try await waitFor("guest \(guest.name) to finish launching") { fm.fileExists(atPath: receipt.path) }
            let result = try XCTUnwrap(NSDictionary(contentsOf: receipt))
            XCTAssertEqual(result["add"] as? Int, 0)
            XCTAssertEqual(result["read"] as? Int, 0)
            XCTAssertEqual(result["matches"] as? Bool, true)
            XCTAssertEqual(result["privateTmp"] as? Bool, true)
            if guest.folderName == ordinaryID { XCTAssertEqual(result["inboxDelivered"] as? Bool, true) }
            guestPIDs.append(try XCTUnwrap(result["pid"] as? Int32))
        }
        XCTAssertEqual(Set(guestPIDs).count, 2)
        for (guest, _) in guests { XCTAssertTrue(MultitaskManager.isUsing(container: guest.folderName)) }
        for pid in guestPIDs { XCTAssertGreaterThanOrEqual(getpgid(pid), 0) }
        var dataQuery = query
        dataQuery[kSecReturnData as String] = true
        var systemValue: CFTypeRef?
        XCTAssertEqual(SecItemCopyMatching(dataQuery as CFDictionary, &systemValue), errSecSuccess)
        XCTAssertEqual(systemValue as? Data, Data(ordinaryValue.utf8))
        let encrypted = try Data(contentsOf: protected.containerURL.appendingPathComponent("SystemData/LCKeychain.lckc"))
        XCTAssertNil(encrypted.range(of: Data(protectedValue.utf8)))
        XCTAssertFalse(fm.fileExists(atPath: ordinary.containerURL.appendingPathComponent("SystemData/LCKeychain.lckc").path))

        for url in releaseURLs { try Data().write(to: url) }
        try await waitFor("both fixture sessions to exit") {
            guestPIDs.allSatisfy { getpgid($0) < 0 } && guests.allSatisfy { !MultitaskManager.isUsing(container: $0.0.folderName) }
        }
    }

    @MainActor
    private func waitFor(_ description: String, until condition: () -> Bool) async throws {
        let deadline = Date().addingTimeInterval(25)
        while !condition() {
            if Date() >= deadline {
                throw NSError(domain: "ProtectedLaunchTests", code: 1,
                              userInfo: [NSLocalizedDescriptionKey: "Timed out waiting for " + description])
            }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
    }
}
#endif

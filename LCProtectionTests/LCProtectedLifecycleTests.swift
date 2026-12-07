import XCTest
@testable import LiveContainerSwiftUI

@available(iOS 16, *)
final class LCProtectedLifecycleTests: XCTestCase {
    @MainActor
    func testResetAndInterruptedRemoval() async throws {
        let fm = FileManager.default
        let owner = "Lifecycle-\(UUID().uuidString).app"
        let directory = LCPath.bundlePath.appendingPathComponent(owner)
        try fm.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: directory) }
        let info = try PropertyListSerialization.data(fromPropertyList: [
            "CFBundleIdentifier": "org.livecontainer.test.protected-guest"
        ], format: .binary, options: 0)
        try info.write(to: directory.appendingPathComponent("Info.plist"))
        let app = try XCTUnwrap(LCAppInfo(bundlePath: directory.path))
        app.relativeBundlePath = owner
        let ipa = try XCTUnwrap(Bundle(for: Self.self).url(forResource: "ProtectedGuest", withExtension: "ipa"))
        let container = try await LCProtectedContainers.enroll(ipa: ipa, app: app, name: "Personal", group: 3)
        let id = container.folderName
        defer { try? LCProtectedContainers.remove(container) }

        // Reopening the model must recover the protected association from the host registry.
        XCTAssertEqual(app.containers.first?.folderName, id)
        XCTAssertEqual(app.containers.first?.name, "Personal")
        XCTAssertTrue(app.containers.first?.isProtected == true)
        XCTAssertTrue(LCProtectedContainers.containers(for: "Sibling.app").isEmpty)
        XCTAssertFalse(container.containerURL.path.hasPrefix(LCPath.docPath.path + "/"))

        let file = container.containerURL.appendingPathComponent("user-document")
        let system = container.containerURL.appendingPathComponent("SystemData")
        let marker = system.appendingPathComponent("LCProtection.plist")
        let keychain = system.appendingPathComponent("LCKeychain.lckc")
        let contents = Data("reset fixture".utf8)
        try contents.write(to: file)
        try contents.write(to: keychain)
        try LCProtectedContainers.reset(container, keychainOnly: false)
        XCTAssertFalse(fm.fileExists(atPath: file.path))
        XCTAssertEqual(try Data(contentsOf: keychain), contents)
        try contents.write(to: file)
        try LCProtectedContainers.reset(container, keychainOnly: true)
        XCTAssertFalse(fm.fileExists(atPath: keychain.path))
        XCTAssertTrue(fm.fileExists(atPath: file.path))
        XCTAssertTrue(fm.fileExists(atPath: marker.path))

        // The durable first step of a confirmed removal moves the host binding.
        let root = LCProtectedContainers.root
        try fm.moveItem(at: root.appendingPathComponent("Bindings/\(id).plist"),
                        to: root.appendingPathComponent("Pending/\(id).plist"))
        try LCProtectedContainers.recover()
        XCTAssertTrue(app.containers.isEmpty)
        XCTAssertFalse(fm.fileExists(atPath: container.containerURL.path))
        XCTAssertFalse(fm.fileExists(atPath: LCProtectedContainers.bundle(id).path))
        XCTAssertFalse(LCProtectionVault.isProtectedContainer(id))
        try LCProtectedContainers.recover()
    }
}

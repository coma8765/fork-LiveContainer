import XCTest

final class LCLaunchIntentRoutingTests: XCTestCase {
    func testSharedGuestsUseRunningOrFreeSecondaryWithoutDocumentsBookmark() {
        let running = LaunchAppRoute(isShared: true, hasPrivateDocuments: false, runningScheme: "livecontainer2.liveprocess",
                                     freeSharedScheme: "livecontainer3", primaryInUse: true)
        XCTAssertEqual(running.scheme, "livecontainer2")
        XCTAssertFalse(running.directNewLaunch)
        let available = LaunchAppRoute(isShared: true, hasPrivateDocuments: false, runningScheme: nil,
                                       freeSharedScheme: "livecontainer3", primaryInUse: true)
        XCTAssertEqual(available.scheme, "livecontainer3")
        XCTAssertTrue(available.directNewLaunch)
        XCTAssertTrue(available.allowClassicMode)
    }

    func testPrimaryAuthorizesLaunchWhenDocumentsBookmarkIsMissing() {
        for shared in [true, false] {
            let route = LaunchAppRoute(isShared: shared, hasPrivateDocuments: false, runningScheme: nil,
                                       freeSharedScheme: "livecontainer", primaryInUse: false)
            XCTAssertEqual(route.scheme, "livecontainer")
            XCTAssertFalse(route.directNewLaunch)
            XCTAssertFalse(route.allowClassicMode)
        }
        let route = LaunchAppRoute(isShared: false, hasPrivateDocuments: true, runningScheme: nil,
                                   freeSharedScheme: "livecontainer2", primaryInUse: false)
        XCTAssertEqual(route.scheme, "livecontainer")
        XCTAssertTrue(route.directNewLaunch)
        XCTAssertTrue(route.allowClassicMode)
    }
}

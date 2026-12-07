# Protected containers v1 simulator test results

**Passed on December 7, 2026.** All 11 XCTest cases passed with 0 failures and 0 skips on an arm64 iPhone 17 Pro simulator running iOS 26.5. Xcode 26.5 ran the `LiveContainer` scheme in Debug. The standalone simulator Release build also installed and opened successfully.

## XCTest results

| Test | Verified behavior |
| --- | --- |
| Protected guest relaunch | A UIKit guest wrote a credential, exited, and read the same value from a new LiveProcess. The protected store file contained no plaintext copy of the test value. |
| Protected and ordinary guests together | Both guests requested classic launch and ran simultaneously in separate Multitask processes with private temporary directories. Each read its own credential for the same account. Writing to the platform Inbox route delivered a document to the ordinary guest. |
| Rejected Multitask launch | The native window’s SwiftUI wrapper reported the error once. The virtual window left its host view and child-controller counts unchanged. |
| Keychain API compatibility | Password operations, a tagged 64-byte key with omitted key type, and generated public/private key permanence matched the simulator system keychain. The tests also exercised explicit symmetric key class and per-key permanence overrides. |
| Shared shortcut routing | Without a private Documents bookmark, the shortcut router selected the secondary already running a shared guest or the available secondary for a new launch. |
| Primary shortcut routing | Without a private Documents bookmark, a route to the primary deferred launch authorization to the host. A private app with a bookmark retained its direct launch route. |
| Container ownership and lifecycle | The vault issued the enrolled owner a 32-byte token, rejected a different owner and duplicate enrollment, and removed the associated key material on deletion. |
| Missing vault token | A container with a missing token still required scoped launches. The vault refused to issue a launch token or re-enroll that container. |
| Vault state shown in Settings | A launch detected a pending record written after the UI read its cached state. Returning to the foreground refreshed the cached state after removal. |
| Secondary packaging | The secondary app’s entitlement list retained explicit ordinary keychain groups and excluded the vault group and wildcard. |
| Reset and interrupted removal | Data reset preserved keychain contents. Keychain reset preserved user files. Recovery finished an interrupted removal and could run a second time successfully. |

The local Xcode result bundle is `/tmp/lc-protected-review-verified.xcresult`. [XCTest cases](../LCProtectionTests/) · [UIKit guest fixture](../LCProtectionTestFixtures/ProtectedGuest.m)

## Standalone checks

- The encrypted keychain harness checked concurrent writers, corruption, and reading a raw key after restart. Looking up two `WhenUnlocked` items together made one system keychain probe. Simulating a locked device before the next lookup caused that lookup to fail. Changing a caller-owned attribute after a write left the committed data intact. [Keychain harness](../Tests/ProtectedKeychain/run.sh)
- With more than 440 items in the store, mean credential lookup took **0.197 ms** in the final simulator run. The store still encrypts the whole file and syncs the file and its directory on a successful write.
- A C harness exercised the host startup routine using simulated library loads. Permitted preloads ran before `LiveContainerShared`. With scoped launches required, the host skipped the preload entries. This check did not run MetalANGLE itself.
- All five signed-app fixture phases passed. The primary retained its token across an install-as-update, ordinary keychain cleanup preserved the protected keys, and a secondary installation could not read the primary vault. A primary build missing the vault entitlement also refused access. [Vault identity fixture](../LCProtectionTestFixtures/verify-vault-identities.py)

## Device coverage and scope

The unsigned iOS device Release build compiled successfully. Runtime testing used a simulator-native UIKit guest. The native-window test mounted its SwiftUI wrapper on iPhone. The Inbox test wrote to the delivery path, and the shortcut tests exercised routing decisions. Full iPad multiwindow, share-sheet, and Shortcuts UI flows remain unverified. Physical-device signing, sandbox enforcement, and performance require an on-device run. Existing-data migration and ordinary file encryption are separate milestones. [Agreed v1 scope](protected-apps-plan.md)

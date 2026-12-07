# Protected Apps: vault-held per-app tokens, encrypted keychain store, and VFS

Status: v1 scope agreed. Later milestones are design proposals.
Related: LiveContainer/LiveContainer#1790

## Agreed v1 scope

Only the primary LiveContainer can enroll and open a protected container. Enrollment creates a fresh, host-managed home and a private copy of the app from a user-selected IPA. The app’s bundle identifier must match the selected private app. The executable, container and owner registry live under the primary host’s Application Support directory, outside the scope of previously issued Documents bookmarks. Existing data and credentials stay with their original container.

While the primary has any protected container, every guest it launches must use Multitask with scoped access. Enrollment checks for incompatible active guest sessions and host-loaded tweaks. The protected guest receives a read-only app bookmark, its own writable home and its own vault token. User-controlled global tweaks are disabled for that launch. Secondary LiveContainer installations have no vault entitlement.

The v1 at-rest encryption promise covers supported keychain items. Ordinary app files use the private container and retain their original file format. Migration of existing containers, transparent file encryption, rotation, biometric enrollment and encrypted export are later milestones. The broader architecture and historical phase list below describe the longer-term proposal.

### Verifying v1

Run the LiveContainer scheme’s tests on an Apple Silicon iOS simulator. `LCProtectionTests` exercises primary enrollment, keychain API compatibility, protected guest relaunch, container cleanup and interrupted removal. One test requests a classic launch for two containers of the same app. It verifies that both guests run concurrently in separate Multitask processes, store different credentials for the same service and account, and that the system keychain contains only the ordinary guest’s value. The guest fixture uses the public Security APIs from its UIKit launch delegate.

The separate `Tests/ProtectedKeychain/run.sh` harness covers cryptographic vectors, concurrent writers, corrupted files and loss of key material. `LCProtectionTestFixtures/verify-vault-identities.py` installs disposable primary and secondary simulator apps to check effective keychain access and update behavior.

Simulator testing uses a simulator-native guest compiled for its runtime. Its UIKit adapter supports guests that supply an application delegate compatible with the existing application instance. Re-signed device entitlement behavior, device bookmark enforcement and physical-device performance require on-device verification.

## 0. Summary

Add an opt-in **Protected** mode per app container:

- **Host (LiveContainer main app):** a *vault*. This is a keychain access group that only the host has. It stores a random 256-bit token for each protected container. The host gives a token only to the LiveProcess it launches for that container.
- **LiveProcess:** reads the token, derives subkeys, and runs the guest app with:
  1. a **single-file encrypted keychain** that replaces the shared system keychain for that app. It has two layers: a device-bound key, plus a key derived from the passed token.
  2. an **encrypting VFS**. This is reliable for SQLite, best-effort for other file I/O, and gets full coverage when JIT is available.
- **Launch hardening.** Without it, the encryption does nothing:
  - Protected apps must be *private* apps (not shared).
  - They must launch in LiveProcess, with bookmarks scoped to only their own data.
  - They get a private `TMPDIR` and no writable shared Tweaks folder.
  - Guests are not allowed to run inside the host process while protected mode is on.

The most important point, from the feasibility review: **encryption only matters if no other guest can run code inside the protected app's process.** If one can, it just reads the decrypted data. That is why the launch-hardening phase (Phase 1) comes first. It is mostly kernel-enforced and cheap. The crypto in Phases 2–4 adds defense in depth on top.

---

## 1. Threat model

### In scope (what we defend against)
| Attacker | Capability | Defended by |
|---|---|---|
| Malicious guest running in **another LiveProcess** | Arbitrary code, raw syscalls, direct `mach_msg` to `securityd`, reads and writes the app group and all 128 shared keychain groups | Kernel sandbox (scoped bookmarks) + encrypted keychain file + VFS |
| Malicious guest that **launches LiveProcess itself** with `selected = <protected bundle>` | Can start a LiveProcess, but cannot get a token from the host | The token comes only from the host's userInfo. Without it, the protected app refuses to start (it never falls back to plaintext). |
| Backup or exfiltration of a container folder (Files app export, iTunes backup, copying an LC data dir) | Offline ciphertext | Keychain file: device key + token. VFS: token-derived key. |
| User turns protected mode off later, or shares private data with LiveProcess (`LCSharePrivateDataWithLiveProcess`) | Other guests can now reach the files on disk | Ciphertext at rest |

### Out of scope (document these explicitly in the UI and README)
- Code running **inside the protected app's own process**: its own tweaks, the app itself, a debugger attached through StikDebug or JIT enablers.
- A modified or third-party build of LiveContainer itself (the README already warns about this).
- Jailbroken devices, kernel exploits, a physical attacker with the device unlocked.
- Integrity and availability: another guest deleting or corrupting files. AES-XTS is not authenticated.
- File **names**, sizes and timestamps. Only contents are encrypted.
- Data that system daemons write out of process: cfprefsd plists, WebKit Networking/WebContent stores, `nsurlsessiond` downloads, Photos, and so on. See §6.6.

---

## 2. Facts from the current code that drive the design

| # | Fact | Location | Consequence |
|---|---|---|---|
| F1 | Private apps in multitask mode get security-scoped bookmarks only for their bundle, data container and the `Documents/Tweaks` folder | `LiveContainerSwiftUI/MultitaskSupport/AppSceneViewController.m:73-92` | A real kernel sandbox boundary already exists. Protected apps must use it. |
| F2 | Shared apps live in the app group (`LiveContainer/Applications`, `Data/Application`) and load `TweakLoader.dylib` from the shared `Tweaks` folder | `LiveContainer/LCBootstrap.m:372-374, 427-436, 511` | Any guest can inject code into them. **Shared apps can never be protected.** |
| F3 | The Tweaks bookmark is passed read-write | `AppSceneViewController.m:85-89` | A malicious private app could write a dylib into Tweaks and get it loaded into a protected app. Protected apps need a read-only Tweaks bookmark, or none. |
| F4 | `TMPDIR` is left as the LiveProcess extension's tmp folder, and `<home>/tmp` symlinks to it | `LCBootstrap.m:515-520, 554-555` | All LiveProcess instances share one extension data container, so protected apps' temp files are readable by others. Protected apps need a private tmp folder. |
| F5 | `NSLog(@"Retrieved app info: %@", appInfo)` | `LiveProcess/main.m:61` | It would print the token to the system log. It must be redacted. |
| F6 | Keychain hooks force `kSecAttrAccessGroup` to one of 128 shared groups, and LiveProcess has all 128 groups in its entitlements | `LiveContainer/Tweaks/SecItem.m`, `LiveProcess/LiveProcess.entitlements` | The real keychain is not a boundary. Protected apps must not store secrets there, which is why we use the file keychain. |
| F7 | Hooks use `litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, …)` (rebinds lazy-binding GOT/symbol pointers) and ObjC swizzling. An inline hook (`litehook_hook_function`) is used only on the JIT path. | `SecItem.m`, `dyld_bypass_validation.m:33` | Without JIT, calls *between* dyld-shared-cache libraries (for example libsqlite3 → `open`, ImageIO → `read`) are probably direct branches, so rebinding can't intercept them. Generic VFS coverage is limited without JIT. To be verified in Phase 0. |
| F8 | `NSUserDefaults` goes through `CFPrefsPlistSource` with a `containerPath`. cfprefsd writes the plists. | `LiveContainer/Tweaks/NSUserDefaults.m:44` | Preferences are written out of process and can't be encrypted by fd hooks (§6.6). |
| F9 | Helper processes and plug-ins of a guest launch more LiveProcess/LivePlugIn instances with an envelope of bookmarks and info | `LiveContainer/LivePlugInSupport/NSExtension+GuestHooks.m:59-70`, `LiveProcess/LivePlugIn.m` | Key material has to be forwarded to the children of a protected app. |
| F10 | Classic (non-multitask) launch runs the guest **inside the host process**, with host entitlements and full access to host `Documents` | `LCBootstrap.m` (`LiveContainerMain` path), `LCSharedUtils launchToGuestAppWithClassicMode:` | A guest running in the host could read the vault and every private container. Protected mode must forbid in-host guest launches. |
| F11 | `LCLoadTweaksToSelf` loads tweaks into the host UI process | `LCBootstrap.m:941` | Must be disabled while protected mode is on. |

---

## 3. Architecture

```
┌──────────────────────── LiveContainer (host process, trusted) ────────────────────────┐
│ LCVault (new)                                                                          │
│  • keychain group  $(AppIdentifierPrefix)com.kdt.livecontainer.vault  (host-only)      │
│  • item per protected container:  token[32], tokenVersion, bundleId, createdAt         │
│  • optional SE-wrapped (Face ID / passcode gate)                                       │
│ LCProtectionPolicy (new)                                                               │
│  • protected => private app only, LiveProcess only, scoped bookmarks, RO tweaks        │
│  • protected mode ON => refuse in-host guest launch, disable LCLoadTweaksToSelf       │
│ AppSceneViewController (modified)                                                      │
│  • userInfo += { lcProtection: { token, tokenVersion, policy flags } }                 │
└───────────────┬────────────────────────────────────────────────────────────────────────┘
                │ NSExtension request (PlugInKit IPC, delivered only to the spawned appex)
┌───────────────▼──────────── LiveProcess (one per protected container) ─────────────────┐
│ main.m: take token → LCKeyring (mlock'd) → zero token in dict / redact log             │
│ LCBootstrap: if protected → private TMPDIR, LCProtectedKeychain, LCVFS, before guest   │
│   LCKeyring:  K_root = HKDF(token, salt=containerUUID, "lc-root-v1")                   │
│     ├─ K_kc_file  = HKDF(K_root ⊕-combine K_device, "lc-kc-file-v1")                   │
│     ├─ K_kc_item  = HKDF(K_root, "lc-kc-item-v1")                                      │
│     ├─ K_vfs      = HKDF(K_root, "lc-vfs-xts-v1", 64 bytes)                            │
│     └─ K_sqlite   = HKDF(K_root, "lc-sqlite-v1")                                       │
│ LCProtectedKeychain: SecItem* / SecKey* → <container>/SystemData/LCKeychain.lckc      │
│ LCVFS: SQLite default VFS shim | POSIX fd layer | Foundation swizzles | JIT inline     │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Cryptography

### 4.1 Token
- 32 random bytes from `SecRandomCopyBytes`, one per **container** (`dataUUID`), not per bundle. Containers are the unit of data. Several containers of the same app get different tokens.
- `tokenVersion` (u32) lets us rotate the token later (§5.8).

### 4.2 Device key (the first layer of the keychain file, "base" encryption)
- 32 random bytes stored in the **real** keychain under the container's existing LC group (`keychainGroupId`). Attributes: `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, `kSecAttrSynchronizable = false`, service `com.livecontainer.kc-device`, account = `dataUUID`.
- Purpose: binds the keychain file to this device and keychain, so copying the container off-device is useless even if the token leaks. It does **not** protect against other guests, since they hold all 128 groups (F6). The token layer covers that.
- Creation happens inside LiveProcess on first use. If it is missing (for example after a keychain reset) while an `.lckc` file exists, show an "keychain unrecoverable" error and offer a reset.

### 4.3 Key derivation
- HKDF-SHA256 (CryptoKit `HKDF<SHA256>` from Swift, or a CommonCrypto HMAC implementation in ObjC; LiveProcess code is ObjC/C, so we will add a small `lc_hkdf()` in C).
- `K_root = HKDF(ikm = token, salt = UTF8(dataUUID), info = "lc-root-v1" || tokenVersion)`
- `K_kc_file = HKDF(ikm = K_root || K_device, salt = header.salt, info = "lc-kc-file-v1")`. Both keys are required: this is the "additional encryption by passed token".
- `K_kc_item = HKDF(ikm = K_root, salt = item.uuid, info = "lc-kc-item-v1")`. This is computed for each item, lazily.
- `K_vfs = HKDF(K_root, info = "lc-vfs-xts-v1", L = 64)` gives the two AES-256 keys for XTS.
- `K_sqlite = HKDF(K_root, info = "lc-sqlite-v1", L = 32)`.

### 4.4 Primitives
- Keychain file and items: AES-256-GCM (CryptoKit `AES.GCM` via a Swift shim, or `CCCryptorGCMOneshotEncrypt` from CommonCrypto). 96-bit random nonce every time something is sealed.
- VFS: AES-256-XTS, 4096-byte data units, length-preserving (§6.3). This is implemented on top of `CCCrypt(kCCAlgorithmAES, kCCOptionECBMode)` so we don't depend on CommonCrypto's SPI XTS mode. That gives about 40 lines of tested C with IEEE 1619 test vectors.
- Memory hygiene: keys live in one `mlock`'d page (`LCKeyring`), are wiped with `memset_s` on exit, and are never put in `NSString` or `NSData` objects that could be logged.

---

## 5. Host side: vault and launch policy

### 5.1 Entitlement
- Add `$(AppIdentifierPrefix)com.kdt.livecontainer.vault` to `entitlements.xml` (host) and `entitlements.catalyst.xml`. **Do not** add it to `LiveProcess/LiveProcess.entitlements`, `LaunchAppExtension`, or `ShareExtension`.
- Make it the **last** entry, so `SecItemGuestHooksInit`'s default group and the "first group = default" behavior don't change.
- Verify that SideStore, AltStore and the built-in signer (the `Security.framework` signer from commit 0f09479) keep extra keychain groups when re-signing. Free accounts allow `TEAMID.*` keychain groups, so no portal registration should be needed. **Phase 0 check.**
- If the group is missing at runtime (`errSecMissingEntitlement`), the Protected toggle is disabled with an explanation.

### 5.2 `LCVault` (new: `LiveContainerSwiftUI/Utilities/LCVault.{h,m}`)
```objc
@interface LCVault : NSObject
+ (BOOL)isAvailable;                                    // entitlement probe
+ (NSData *)createTokenForContainer:(NSString *)uuid bundleId:(NSString *)bid error:(NSError **)e;
+ (NSData *)copyTokenForContainer:(NSString *)uuid version:(uint32_t *)ver error:(NSError **)e;
+ (BOOL)deleteTokenForContainer:(NSString *)uuid error:(NSError **)e;
+ (BOOL)rotateTokenForContainer:(NSString *)uuid error:(NSError **)e; // §5.8
+ (NSArray<NSString *> *)protectedContainers;
@end
```
- Item: `kSecClassGenericPassword`, group = vault, service `com.kdt.livecontainer.vault.token`, account = `dataUUID`, `kSecAttrLabel` = bundleId, generic attr = `tokenVersion`, accessible `AfterFirstUnlockThisDeviceOnly`, not synchronizable.
- The call must use the **original** `SecItem*` functions. The host process does not install guest hooks, but add an assert in case it ever does.
- Optional **Require Face ID to launch protected apps** setting: wrap the token with a Secure Enclave P-256 key (`kSecAttrTokenIDSecureEnclave`, `kSecAccessControlUserPresence`) using `SecKeyCreateEncryptedData(eciesEncryptionCofactorVariableIVX963SHA256AESGCM)`. The vault then stores the wrapped blob.
- Exclude the vault from the existing keychain cleanup code that deletes items by the `alis` attribute (LCUI container deletion). Audit `LCStorageManagementModel.swift` and `LCContainer.swift`.

### 5.3 Where the protection state lives (host-only, so guests can't tamper with it)
- The per-container "protected" flag is derived from the vault (the token exists), **not** from `LCContainerInfo.plist` or shared defaults, which guests can write.
- The global "Protected mode active" flag = `LCVault.protectedContainers.count > 0`. It is computed in the host and never read from shared storage.
- For UI convenience, mirror the flag into the container's info plist, but treat that copy as advisory. The host decides from the vault.

### 5.4 `LCProtectionPolicy` (new) and launch gating
While at least one container is protected:
1. **No guest runs in the host process.**
   - `launchToGuestAppWithClassicMode:` and the in-host `LCBootstrap` path refuse with "Protected mode: apps can only launch in Multitask."
   - The "Multitask by default" setting is forced on and greyed out.
   - The check lives in host code and reads the vault, so guests can't bypass it.
2. **`LCLoadTweaksToSelf`** is ignored (F11).
3. **Protected containers:**
   - must belong to a **private** app (`isSharedApp == false`). The toggle is disabled for shared apps, with a "Convert to private" action;
   - can't use `LCSharePrivateDataWithLiveProcess`. If that setting is on, protected apps still get scoped bookmarks only;
   - get the Tweaks bookmark **read-only** (`NSURLBookmarkCreationSecurityScopeAllowOnlyReadAccess`, `1<<12`), or none if "Disable tweaks for protected apps" is on (the default);
   - get the app **bundle** bookmark read-only. The app doesn't need to write to its own bundle, and this stops a compromised protected app from persisting into its own binary;
   - get `isolateAppGroup` forced on, so app-group data lands in the container's own `LCAppGroup` folder and not the shared `Data/AppGroup`.
4. **Unprotected private apps** in multitask also get a read-only Tweaks bookmark (F3). Otherwise a malicious private app can plant a dylib that a protected app would load if tweaks were ever re-enabled.

Also audit the other launch entry points so all of them go through the policy:
- `LaunchAppExtension/LaunchAppIntent.swift` (App Intent launch)
- URL scheme launches (`livecontainer://livecontainer-launch?...`) handled in `LCBootstrap.m:860-880` and SwiftUI
- `ShareExtension`
- `NSExtension+GuestHooks.m` helper process launches (§7)

### 5.5 Delivering the token (`AppSceneViewController.m`)
```objc
if (protected) {
    uint32_t ver; NSData *token = [LCVault copyTokenForContainer:_dataUUID version:&ver error:&err];
    if (!token) { fail launch; }
    userInfo[@"lcProtection"] = @{
        @"v": @1,
        @"token": token,               // 32 bytes
        @"tokenVersion": @(ver),
        @"containerUUID": _dataUUID,   // KDF salt; LiveProcess cross-checks vs "selectedContainer"
        @"tweaks": @(allowTweaks),
    };
}
```
- `NSExtensionItem.userInfo` is sent over PlugInKit/ExtensionKit IPC to the spawned extension process only. Other LiveProcess instances can't see it.
- After `beginExtensionRequestWithInputItems:` returns, clear the token from host memory: zero the bytes in a `NSMutableData` copy and drop the dictionary.
- **Never** put the token in `NSUserDefaults`, a URL, or a pasteboard.

### 5.6 UI (`LCAppPreferenceView.swift`, container settings)
- Toggle: **Protect this container (encrypt data and keychain)**. It shows:
  - the requirements (private app, Multitask only, tweaks off by default);
  - what is and isn't protected (a short version of §1);
  - "Requires LiveContainer to stay installed. Deleting LiveContainer or its keychain makes the data unrecoverable."
- Turning it on starts migration (§5.7). Turning it off decrypts everything back to plaintext, after confirmation.
- A badge on the app list for protected containers.

### 5.7 Migration (existing data → protected)
Migration runs **inside a LiveProcess** started in a special `lcProtectionMode = "migrate"` mode. It gets the token and a bookmark for the container and does not run the guest app. Reusing the same code avoids duplicating crypto in the host.
1. Lock the container: the host refuses to launch it during migration.
2. Keychain: enumerate the existing real-keychain items for this container (`alis == dataUUID` in the container's group), import them into `.lckc`, then **delete them from the real keychain**.
3. Files: walk the container. For each regular file covered by the encryption policy (§6.2), write the encrypted copy to `file.lcvfs-tmp`, set the xattr, `fsync`, then `renamex_np(RENAME_SWAP)` and unlink the old one. The process can resume after a crash: a leftover `*.lcvfs-tmp` is redone.
4. Move the old shared-`TMPDIR` contents into the private tmp and delete them from the shared location.
5. Write a `SystemData/LCProtection.plist` marker with `{version, tokenVersion, migratedAt}`.
6. The reverse process (unprotect) runs the same steps in the opposite direction.

### 5.8 Lifecycle
- **Delete container:** delete the vault token *after* the files are deleted (crypto-shredding).
- **Rotate token:** a "migrate" LiveProcess with the old and new token re-encrypts the keychain file (cheap) and VFS files (expensive). Present this as an explicit "Re-encrypt" action, not automatic.
- **Export or backup a container:** offer "Export decrypted" (via a migrate-mode LiveProcess) and "Export encrypted (only restorable on this device)".
- **LiveContainer reinstall:** the vault items survive deletion of the app only if the keychain persists, which iOS does not guarantee. Warn about this in the UI.

---

## 6. LiveProcess side

### 6.1 Reading the token (`LiveProcess/main.m`)
1. Read `appInfo[@"lcProtection"]` and check `containerUUID == appInfo[@"selectedContainer"]`.
2. `LCKeyringInit(token, tokenVersion, containerUUID)` derives `K_root`, then wipes the token (copy it into a mutable buffer first; the original `NSData` is immutable, so release it and drop it from the dict).
3. Replace `appInfo[@"lcProtection"]` with `@{@"enabled": @YES, @"tweaks": …}` before anything else sees it.
4. **Redact the log at `main.m:61`.** Log `appInfo` with the `lcProtection` and `bookmarks` keys removed.
5. If `lcProtection` is missing but the container has an `LCProtection.plist` marker, **refuse to launch** with "This container is protected; launch it from LiveContainer." Never fall back to plaintext.
6. Set the flag that tells `LCBootstrap` to take the protected path. Pass it through a static C variable, not an env var or defaults.

### 6.2 Changes to `LCBootstrap.m` (`LCBootstrapMain`), in order
At the point where `newHomePath` is resolved (around line 511):
1. Create a **private `TMPDIR`**: `<container>/tmp` as a *real* directory, not a symlink to the extension tmp. Set `TMPDIR` to it. Issues #1040, #1125 and #884 came from symlinking, and here tmp is just a directory, so an app deleting it is fine. Recreate it on launch. Also hook `NSTemporaryDirectory`/`confstr(_CS_DARWIN_USER_TEMP_DIR)` to return it.
2. Force `isolateAppGroup = YES` in `NSFMGuestHooksInit`.
3. `LCProtectedKeychainInit()` **instead of** `SecItemGuestHooksInit()` (§6.4).
4. `LCVFSInit(containerRoot)` **before** `NUDGuestHooksInit()` and before any guest initializer runs (§6.5).
5. If `tweaks` is false, skip `TweakLoader` (`dontLoadTweakLoader` behavior) and ignore `guestAppInfo` tweak settings.
6. Make sure `DyldHooksInit`'s `hookDlopen` path can't load dylibs from outside the bundle for protected apps (keep the existing check; add `isProtected` to the condition).

### 6.3 VFS on-disk format (shared by all VFS backends except SQLite)
- **Length-preserving AES-256-XTS**, 4096-byte data units. Ciphertext size equals plaintext size, so `fstat`, `lseek`, `ftruncate` and offsets need no translation.
- Per-file header in an **xattr** `com.livecontainer.vfs` (32 bytes): `magic "LCV1" | flags | keyVersion u32 | fileID 16B random | reserved`.
  - A file **without** the xattr is plaintext and passes through unchanged. This allows migration and leaves files written by out-of-process daemons alone.
  - A new file inside the policy scope that is created empty gets an xattr at `open(O_CREAT)`.
  - `clonefile`, `copyfile(COPYFILE_ALL)`, `rename` and `exchangedata` keep xattrs on APFS. The same `fileID` with the same key stays valid.
- XTS tweak for unit *i* = `fileID[0..7] || le64(i)`.
- **Tail handling** (file length not a multiple of 4096):
  - tail ≥ 16 B: XTS with ciphertext stealing on the partial unit;
  - tail < 16 B: XOR with the keystream `AES_K2(tweak_tail)`. This leaks XOR differences if a tiny tail is rewritten in place; this is documented and acceptable.
- `ftruncate` and append that cross a unit boundary re-encrypt the old tail unit, because the CTS layout depends on length. Done under a per-file lock.
- File names are **not** encrypted (documented).

### 6.4 `LCProtectedKeychain`: a single-file keychain

#### File
`<container>/SystemData/LCKeychain.lckc`, protection class `NSFileProtectionCompleteUntilFirstUserAuthentication`, plus a `LCKeychain.lock` file next to it for `flock`.

```
offset size  field
0      4     magic "LCKC"
4      2     format version (1)
6      2     flags
8      4     tokenVersion
12     32    salt (random, per file write)
44     12    GCM nonce
56     8     generation counter (monotonic)
64     N     AES-256-GCM(K_kc_file, nonce, AAD = bytes[0..63] || UTF8(containerUUID), payload)
64+N   16    GCM tag
```
`payload` = binary plist:
```
{ v: 1, items: [ { u: <uuid16>, c: "genp"|"inet"|"keys"|"cert"|"idnt",
                   a: { <attr dict, plist-safe types only> },
                   s: <sealed value>,       // AES-GCM(K_kc_item(u), nonce, AAD=c||pkHash, value)
                   cd: date, md: date } ] }
```
- **Layer 1** (whole file): `K_kc_file` needs both the device key and the token.
- **Layer 2** (each value): `K_kc_item` needs only the token. Values are unsealed only when the caller asks for `kSecReturnData` or a ref. Decrypted attributes stay in memory; decrypted secrets don't.
- **Writes:** encrypt to `LCKeychain.lckc.tmp`, `fsync`, `rename`. Hold an exclusive `flock` for the whole read-modify-write.
- **Multi-process** (helpers or plug-ins of the same container): before each operation, `stat` the file. If (`ino`, `mtime`, `size`) changed, reload. Take a shared `flock` for reads.
- **Rollback protection (optional, Phase 4):** keep `generation` in the vault and have the host check it at launch. Skipped by default, because the file is protected by the sandbox.

#### API emulation (rebinding the same symbols as `SecItem.m`)
| Function | Behavior |
|---|---|
| `SecItemAdd` | Validate class. Compute the primary key (below). Duplicate → `errSecDuplicateItem`. Store. Honor `kSecReturn*` on the result. |
| `SecItemCopyMatching` | Match all non-control attributes exactly (`kSecMatchCaseInsensitive` for strings). Default `kSecMatchLimitOne`. Supports `kSecMatchLimitAll`, `kSecReturnData`/`Attributes`/`Ref`/`PersistentRef` and combinations (dict or array of dicts per Apple's rules), `kSecValuePersistentRef`, `kSecMatchItemList`, and `kSecAttrSynchronizable = kSecAttrSynchronizableAny`. |
| `SecItemUpdate` | Match, apply attribute changes, re-check primary key uniqueness, re-seal value if `kSecValueData` changes. |
| `SecItemDelete` | Match and remove (all matches; there is no limit in Apple's semantics). |
| `SecKeyCreateRandomKey` | If `kSecAttrIsPermanent`: call the original with permanent = false, `SecKeyCopyExternalRepresentation`, store as a `keys` item, return the key. **Secure Enclave** keys (`kSecAttrTokenIDSecureEnclave`) can't be exported: create them with the original in the real keychain with tag prefix `lc.<dataUUID>.`. Document that other guests could *use* (not extract) them. |
| `SecKeyCreateWithData` | No storage unless permanent. Otherwise like above. |
| `SecKeyGeneratePair` | Same as `CreateRandomKey` for both halves. |
| `SecItemCopyMatching(kSecReturnRef)` on keys | `SecKeyCreateWithData(stored repr, {type, class, size})`. |
| `SecCertificate`/`SecIdentity` | Phase 3: store DER, return with `SecCertificateCreateWithData`. Identity = cert + matching private key. Building a `SecIdentityRef` needs the private `SecIdentityCreate` (resolve with `dlsym`, then feature-detect). |

**Primary keys** (match the schema in Apple's `SecDbItem`):
- `genp`: agrp, acct, svce, sync
- `inet`: agrp, acct, sdmn, srvr, ptcl, atyp, port, path, sync
- `cert`: agrp, ctyp, issr, slnr, sync
- `keys`: agrp, kcls, klbl, atag, crtr, type, bsiz, esiz, sdat, edat, sync

**Access group:** to stay compatible with apps that read back `agrp` to find their team ID (a common pattern), store and report the same group string the current hook uses (`<TEAMID>.com.kdt.livecontainer.shared[.N]`). Treat every group as one namespace inside the file.

**Ignored but stored:** `kSecAttrAccessible`, `kSecAttrAccessControl` (stored as data via `SecAccessControlCreateWithFlags` round-trip flags), `kSecUseAuthenticationContext`, `kSecUseDataProtectionKeychain`. Phase 4 option: enforce biometric `kSecAttrAccessControl` with an `LAContext evaluatePolicy` prompt.

**Unsupported query** → `errSecParam`, plus a log line. **Never fall back to the real keychain** for protected apps.

**Coverage:** the hooks catch calls from the app binary and its embedded frameworks (GOT rebind). Calls that dyld-shared-cache frameworks make to `SecItem*` internally (for example AuthenticationServices or StoreKit) still go to `securityd`. The existing hook didn't cover them either, so nothing regresses.

#### Testing the keychain semantics
A differential test harness: run the same scripted SecItem sequences against (a) the real keychain in a test group and (b) `LCProtectedKeychain`, and compare status codes and results. Include fixtures from popular SDKs: KeychainAccess, SAMKeychain, Firebase Auth, Google Sign-In, AWS SDK, Valet.

### 6.5 `LCVFS`: encryption backends

Scope: paths under `containerRoot` (the data container, including the private `tmp` and `LCAppGroup`), excluding `Library/Preferences` (F8, §6.6), `Library/Caches/com.apple.*`, `SystemData/LCKeychain.*`, and the policy deny list (§6.6).

#### Backend A: SQLite default VFS shim (reliable, no hooks)
- Before the guest runs, use `sqlite3_vfs_find(NULL)` to get the system default (`unix`). Register `lc-enc` as a wrapper with `sqlite3_vfs_register(&lc_enc, 1)` so it becomes the default. CoreData, GRDB, FMDB and raw SQLite (when linked to the system `libsqlite3`) all go through it.
- `iVersion = 2` (no `xFetch`/`xUnfetch`), so SQLite **never mmaps** main database pages and falls back to `xRead`. Set `PRAGMA mmap_size` limits too: hook `sqlite3_file_control(SQLITE_FCNTL_MMAP_SIZE)` → 0.
- Page-level encryption in `xRead` and `xWrite`: SQLite always does I/O in page-size multiples at page-aligned offsets, except for the 100-byte header read at offset 0 before the page size is known. Use **XTS with unit = SQLite page and tweak = page number**, plus the same xattr marker. Encrypt every page, including page 1 with the SQLite header. For a partial `xRead` (such as the 100-byte header probe), read and decrypt the whole page, then copy out the requested range. Store the page size in the xattr so the shim knows the unit size before SQLite does.
- Journal and WAL files: `-wal` frames = 24-byte header + page. Encrypt the page portion of each frame using offset math; encrypt `-journal` the same way. `-shm` (the WAL index) holds only page numbers and checksums, so it stays plaintext through the original `xShmMap`.
- Apps that bundle their **own** SQLite (SQLCipher, statically linked GRDB/SQLite.swift builds) won't use the system VFS. Detect them (the guest binary exports `sqlite3_vfs_register`) and, if the symbol is rebindable, register the shim there too. Otherwise fall back to backend B or C.

#### Backend B: POSIX fd layer (via `litehook_rebind_symbol`, no JIT)
- Rebind in all images: `open`, `openat`, `open_dprotected_np`, `openat_dprotected_np`, `creat`, `close`, `dup`, `dup2`, `fcntl(F_DUPFD*)`, `read`, `readv`, `pread`, `preadv`, `write`, `writev`, `pwrite`, `pwritev`, `ftruncate`, `truncate`, `mmap`, `munmap`, `msync`, `fopen`/`fdopen` (stdio funnels into `read`/`write` inside libc, which may not be interceptable, so hook `fread`, `fwrite`, `fseeko`, `ftello`, and `fclose` at the stdio level too), `sendfile` (return `ENOTSUP` so callers fall back).
- An fd table indexed by fd (`getdtablesize()` entries), filled on open if the path is in scope and the file has (or gets) the xattr. Each entry has `{fileID, rwlock, path}`. `dup` copies the entry.
- `read`/`write` with an implicit offset: `lseek(fd,0,SEEK_CUR)` → `pread`/`pwrite` math → `lseek` to advance. `O_APPEND` writes: `fstat` for size under the per-file lock.
- Partial-unit writes: read-modify-write the 4096-byte unit under the per-file lock (cross-process: `fcntl(F_SETLKW)` byte-range lock on the unit).
- **mmap emulation:**
  - `MAP_PRIVATE` or read-only: allocate anonymous memory and decrypt into it with `pread`. Correct by construction.
  - `MAP_SHARED|PROT_WRITE`: anonymous mapping plus a write-back record. `msync` and `munmap` encrypt and `pwrite` the whole region. This is **not** coherent across processes or with concurrent `write()`. Acceptable for single-process apps; Realm multi-process mode is unsupported (§6.6).
- **Coverage caveat (F7):** this catches I/O made by the app binary and its embedded frameworks (Realm, MMKV, its own SQLite, custom caches). It probably does **not** catch I/O made inside dyld-shared-cache frameworks (Foundation, ImageIO, AVFoundation, CoreData's non-SQLite stores). If such a framework *reads* an encrypted file through an un-hooked path, it gets ciphertext. So backend B is only enabled for files that **in-scope code created**, which is exactly what the xattr marks.

#### Backend C: Foundation-level swizzles (no JIT)
These fill the gap for DSC framework I/O that apps do through Foundation APIs:
- `NSData`: `dataWithContentsOfFile/URL:` (and `options:error:` variants, including `NSDataReadingMappedIfSafe`, which becomes a plain read), `writeToFile/URL:atomically:/options:error:`.
- `NSFileHandle`: `fileHandleForReading/Writing/Updating…`, `readDataOfLength:`, `readDataToEndOfFile`, `writeData:`, and the `…error:` variants. Simplest approach: make `NSFileHandle` use the hooked fd (if it's created with `fileHandleWithFileDescriptor:` from our hooked `open`, reads route through B; verify per iOS version).
- `NSString`/`NSDictionary`/`NSArray` `…contentsOfFile/URL:` and `writeToFile:` (often implemented over `NSData`; verify).
- `NSFileManager createFileAtPath:contents:attributes:`, `contentsAtPath:`.
- `UIImage imageWithContentsOfFile:`/`initWithContentsOfFile:` → read the data via `NSData` (decrypted) → `imageWithData:`.
- **Exports:** `UIActivityViewController`, `UIDocumentInteractionController`, `UIDocumentPickerViewController(forExporting:)`, `NSItemProvider registerFileRepresentation`, `QLPreviewController`, `AVPlayer`/`AVURLAsset` with a file URL, and `WKWebView loadFileURL:`. For an encrypted URL, decrypt it to `<container>/tmp/lc-export/<uuid>/<name>`, pass that URL instead, and delete it when the controller is dismissed or on the next launch. Without this, share sheets and media players get ciphertext.

#### Backend D: JIT available (full coverage)
- When `isJitEnabled`, use `litehook_hook_function` on the `libsystem_kernel` syscall wrappers themselves (`__open`, `__open_nocancel`, `__openat`, `__read`, `__read_nocancel`, `__pread`, `__write`, …, `__mmap`). That catches every in-process caller, including DSC frameworks. Backends B and C turn off to avoid double processing.
- Only offer "Encrypt all files" mode when JIT is on. Without JIT, the policy is backends A + B + C on in-scope files only.

### 6.6 What is left unencrypted (stated in the UI)
| Data | Why | Mitigation |
|---|---|---|
| `Library/Preferences/*.plist` (NSUserDefaults) | cfprefsd writes them out of process (F8) | Phase 5 option: swizzle `CFPrefsPlistSource` into an in-process store (`CFPrefsPlistSource` *direct mode* / custom `NSUserDefaults` backing with encrypted plist). High risk; separate spike. Until then, the protected-app sandbox (Phase 1) is the protection. |
| WebKit website data (cookies, LocalStorage, IndexedDB, cache) | Written by the `com.apple.WebKit.Networking`/WebContent processes | Kernel sandbox only (Phase 1). Recommend `WKWebsiteDataStore.nonPersistent` via an opt-in tweak. |
| `NSURLSession` background downloads | `nsurlsessiond` | Kernel sandbox only |
| Realm in multi-process mode, or anything using `MAP_SHARED` across processes | Can't stay coherent without kernel help | Detect Realm (`realm::` symbols) and show a warning. Exclude `*.realm`, `*.realm.lock`, `*.realm.note` from VFS, or rely on JIT mode. |
| File names, sizes, timestamps | Length-preserving design | None |

---

## 7. Helper processes, extensions and plug-ins of protected apps (F9)
- `NSExtension+GuestHooks.m` (`LCMakeGuestExtensionEnvelope`, around line 59): if the parent is protected, add `lcProtection = { kRootWrapped, tokenVersion, containerUUID }`.
  - We forward **K_root**, not the token, which keeps the child at the same privilege.
  - Child LiveProcesses are spawned by the parent LiveProcess, not the host. The envelope goes over the same PlugInKit or LivePlugIn XPC channel (`LivePlugIn.m`), whose payload is already checked against the expected host PID.
- `LivePlugIn.m retrieveLaunchConfiguration`: the payload is `NSKeyedArchiver` data with `NSData` allowed, so no class changes are needed. Pass it to `LCKeyringInitFromRoot()`.
- Children use the same `.lckc` file with `flock` and the same VFS keys, so it stays consistent.

---

## 8. Phases

### Phase 0: spikes (about 1 week). Go/no-go for each later phase
1. **Signer and entitlement:** build with the vault group. Install via SideStore, AltStore and the built-in signer. Confirm the host can write and read the vault, and that LiveProcess gets `errSecMissingEntitlement`.
2. **Rebinding coverage:** a test guest that calls `[NSData dataWithContentsOfFile:]`, `UIImage imageWithContentsOfFile:`, `fopen`/`fread`, CoreData save, and `AVAudioPlayer(contentsOfURL:)`, with a logging rebind of `open`/`read`. Record which paths are intercepted on iOS 16, 17, 18 and 26, with and without JIT. **This determines how much of backends B and C ship.**
3. **SQLite default VFS:** confirm that `sqlite3_vfs_register(…, 1)` before CoreData init makes `NSPersistentContainer` use it, including WAL mode and the `-wal`/`-shm` files.
4. **Token delivery:** confirm `NSExtensionItem.userInfo` `NSData` arrives intact and isn't logged by PlugInKit at default log levels (check with `log stream --level debug`).
5. **Private multitask sandbox:** from a malicious test guest in LiveProcess #2, try to `open()` LiveProcess #1's private container path and its read-only bundle. Expect `EPERM`.

### Phase 1: launch hardening (no crypto). Ships on its own; biggest security gain
- §5.4 policy (private only, LiveProcess only, read-only bookmarks, no in-host guests, no `LCLoadTweaksToSelf`).
- Private `TMPDIR` (§6.2.1), which also fixes the leak for *all* multitasked private apps.
- Redact the `main.m:61` log.
- Read-only Tweaks bookmark for every multitasked private app.
- **Acceptance:** the attack tests in §9.3 (A1–A5) fail to read or modify protected data.

### Phase 2: vault and token plumbing
- `LCVault`, entitlement, UI toggle (no encryption yet; it just stores a token), token delivery, `LCKeyring` in LiveProcess, refuse-to-launch logic, helper and plug-in forwarding.
- **Acceptance:** the token reaches the right LiveProcess and nowhere else (no logs, no defaults). Deleting the container deletes the token.

### Phase 3: encrypted single-file keychain
- `LCProtectedKeychain` (genp, inet, keys; certs and identities later in the phase), device key, two-layer crypto, file locking, migration from the real keychain, differential test harness.
- **Acceptance:** differential tests pass. Popular SDK fixtures log in and stay logged in across launches. After migration, the real keychain holds no items for the container.

### Phase 4: VFS
- 4a: XTS core + xattr format + unit tests (IEEE 1619 vectors, random-offset fuzzing against a plaintext model).
- 4b: SQLite shim (backend A). Test with CoreData, GRDB and FMDB apps, WAL and rollback journal, crash consistency (kill -9 during commit).
- 4c: fd layer (backend B) and Foundation swizzles (backend C), scoped as the Phase 0.2 results allow. Includes export decryption.
- 4d: JIT backend D.
- 4e: migrate and unmigrate tool.
- **Acceptance:** a test app's DB and documents are ciphertext on disk and the app works normally. Benchmarks are within budget (§9.4).

### Phase 5: optional extras
- Encrypted NSUserDefaults backing (spike first).
- Biometric gate on the vault (SE wrap).
- Rollback counter, token rotation UI, encrypted export.

---

## 9. Testing

### 9.1 Unit tests (new `LCProtectionTests` target, or added to `TestJITLess`)
- HKDF and AES-GCM vectors. XTS IEEE 1619 vectors, including the CTS tail and the <16 B tail.
- `.lckc` round trip, corrupted-tag rejection, wrong token or device key rejection, version mismatch.
- VFS model test: random sequences of `pwrite`/`pread`/`ftruncate`/append at random offsets compared with a plaintext reference.

### 9.2 Integration (on device)
- Test guest apps: CoreData app, Realm app (single process), SQLite-WAL app, keychain SDK app, WKWebView app, an app that shares files through the share sheet.
- Multitask with two protected and one unprotected instance at the same time.
- Helper process and plug-in for a protected app.
- Kill -9 during keychain write, during a SQLite commit, and during migration. Verify there is no corruption and migration resumes.

### 9.3 Attack tests (a malicious guest, `LCAttackProbe.ipa`, kept in-repo for CI on device)
- A1: read the protected container through its absolute path from another LiveProcess. Expect `EPERM` (Phase 1).
- A2: write a dylib into `Documents/Tweaks` from another private app. Expect `EPERM` or never loaded.
- A3: `SecItemCopyMatching` (via `dlsym` original) across all 128 groups. Expect no protected secrets (only the device key, which is useless without the token).
- A4: launch LiveProcess directly with `selected = <protected>`. Expect refusal and no plaintext fallback.
- A5: read the shared extension tmp. Expect no protected temp files.
- A6 (offline): copy the container out through the Files app. Expect ciphertext for DBs, keychain, and covered files.

### 9.4 Performance budget
- Keychain: under 2 ms per `SecItemCopyMatching` with fewer than 500 items (whole file kept decrypted in memory, values unsealed on demand).
- SQLite: under 15% throughput regression on a CoreData insert/fetch benchmark (AES-XTS uses hardware AES; expect about 1–2 GB/s on A14+).
- Cold launch: under 50 ms added (KDF + reading `.lckc`).

---

## 10. Files touched (expected)

| Area | Files |
|---|---|
| Entitlements | `entitlements.xml`, `entitlements.catalyst.xml` (vault group added), `LiveProcess/LiveProcess.entitlements` (unchanged; asserted in CI) |
| Host vault and policy | **new** `LiveContainerSwiftUI/Utilities/LCVault.{h,m}`, **new** `LCProtectionPolicy.{h,m}`, `LiveContainer/LCSharedUtils.m` (`launchToGuestAppWithClassicMode:` gate), `LiveContainer/LCBootstrap.m` (in-host gate, `LCLoadTweaksToSelf`), `LaunchAppExtension/LaunchAppIntent.swift` |
| Launch payload | `LiveContainerSwiftUI/MultitaskSupport/AppSceneViewController.m` (token, read-only bookmarks), `LiveContainer/LivePlugInSupport/NSExtension+GuestHooks.m`, `LiveProcess/LivePlugIn.m` |
| UI | `LiveContainerSwiftUI/Views/AppList/AppSettings/LCAppPreferenceView.swift`, `Models/LCContainer.swift`, `Models/LCAppModel.swift`, `Models/LCStorageManagementModel.swift`, localizations |
| LiveProcess intake | `LiveProcess/main.m` (token intake, log redaction, refuse-to-launch) |
| Bootstrap | `LiveContainer/LCBootstrap.m` (private TMPDIR, init order, tweak gating), `LiveContainer/Tweaks/NSFileManager+GuestHooks.m` (forced `isolateAppGroup`) |
| Crypto core | **new** `LiveContainer/Protection/LCKeyring.{h,c}`, `LCCrypto.{h,c}` (HKDF, GCM, XTS) |
| Keychain | **new** `LiveContainer/Protection/LCProtectedKeychain.{h,m}`, `LiveContainer/Tweaks/SecItem.m` (branch to protected implementation) |
| VFS | **new** `LiveContainer/Protection/VFS/LCVFS.{h,m}`, `LCVFSSQLite.c`, `LCVFSPosix.c`, `LCVFSFoundation.m`, `LCVFSExport.m`, `LCVFSJit.c` |
| Docs | `README.md` Limitations / Protected Apps section |

---

## 11. Risks and open questions
1. **Without JIT, VFS coverage depends on Phase 0.2.** If DSC→libsystem calls can't be intercepted, generic file encryption is limited to app-created files read through hooked paths, and SQLite (backend A) becomes the main value. That is still worthwhile: most sensitive app data lives in SQLite and the keychain.
2. **Signers dropping the vault group.** Without it, the feature is unavailable. There is no fallback to storing tokens in shared groups, because that defeats the purpose.
3. **Correctness risk in the SecItem emulation:** a long tail of attribute and return-type combinations. The differential harness is essential.
4. **Data loss:** if the vault token is lost (LC deleted, keychain reset), protected data is unrecoverable by design. The UI needs clear warnings and an "Export decrypted" path.
5. **Performance on old devices** (A9–A11 with iOS 15/16). Keep the SQLite shim's per-page work minimal and measure.
6. **Maintainers' appetite.** This adds a security promise to a project whose README says "not sandboxed." Phase 1 alone may be what upstream wants. Phases 3–4 could live behind a build flag.
7. **Open:** should a protected container be allowed to enable tweaks at all? Proposal: yes, but only tweaks from its own per-app tweak folder inside the bundle (read-only bookmark), never the global folder.

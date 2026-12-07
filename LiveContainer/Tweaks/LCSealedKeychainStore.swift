import CryptoKit
import Darwin
import Foundation
import Security

/// Owns the authenticated on-disk format. Every transaction takes the same stable
/// lock before reading the latest generation, including transactions from helpers.
@objc(LCSealedKeychainStore)
public final class LCSealedKeychainStore: NSObject {
    private let file: URL
    private let lockFile: URL
    private let temporaryFile: URL
    private let identifier: Data
    private let version: UInt32
    private let root: SymmetricKey
    private let fileSecret: SymmetricKey
    private let cacheLock = NSLock()
    private var cache: (FileStamp, UInt64, NSArray)?

    private struct FileStamp: Equatable {
        let inode: ino_t
        let size: off_t
        let seconds: Int
        let nanos: Int

        init(file: URL) throws {
            var info = stat()
            guard lstat(file.path, &info) == 0 else {
                if errno == ENOENT { throw CocoaError(.fileReadNoSuchFile) }
                throw POSIXError(.EIO)
            }
            try self.init(info: info)
        }

        init(info: stat) throws {
            guard (info.st_mode & S_IFMT) == S_IFREG else { throw POSIXError(.EIO) }
            inode = info.st_ino
            size = info.st_size
            seconds = info.st_mtimespec.tv_sec
            nanos = info.st_mtimespec.tv_nsec
        }
    }

    @objc(initWithFile:lockFile:temporaryFile:containerUUID:secret:derived:version:deviceKey:)
    public init?(file: URL, lockFile: URL, temporaryFile: URL, containerUUID: String, secret: Data, derived: Bool, version: UInt32, deviceKey: Data) {
        guard secret.count == 32, deviceKey.count == 32, version == 1, UUID(uuidString: containerUUID) != nil else { return nil }
        self.file = file
        self.lockFile = lockFile
        self.temporaryFile = temporaryFile
        self.identifier = Data(containerUUID.utf8)
        self.version = version
        var info = Data("lc-root-v1".utf8)
        info.append(contentsOf: Self.bytes(version))
        root = derived ? SymmetricKey(data: secret) : HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: identifier, info: info, outputByteCount: 32)
        fileSecret = root.withUnsafeBytes { SymmetricKey(data: Data($0) + deviceKey) }
    }

    @objc public var childRoot: Data { root.withUnsafeBytes { Data($0) } }

    private static func bytes<T: FixedWidthInteger>(_ value: T) -> Data {
        withUnsafeBytes(of: value.bigEndian) { Data($0) }
    }

    private func fileKey(salt: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: fileSecret, salt: salt, info: Data("lc-kc-file-v1".utf8), outputByteCount: 32)
    }

    private func itemKey(_ id: Data) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: root, salt: id, info: Data("lc-kc-item-v1".utf8), outputByteCount: 32)
    }

    @objc(sealValue:itemID:context:)
    public func sealValue(_ value: Data, itemID: Data, context: Data) -> Data? {
        try? AES.GCM.seal(value, using: itemKey(itemID), authenticating: context).combined
    }

    @objc(openValue:itemID:context:)
    public func openValue(_ ciphertext: Data, itemID: Data, context: Data) -> Data? {
        try? AES.GCM.open(AES.GCM.SealedBox(combined: ciphertext), using: itemKey(itemID), authenticating: context)
    }

    private func withLock(exclusive: Bool, _ body: () throws -> OSStatus) -> OSStatus {
        let lock = open(lockFile.path, O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_RDWR, 0o600)
        guard lock >= 0 else { return errSecIO }
        defer { close(lock) }
        while flock(lock, exclusive ? LOCK_EX : LOCK_SH) != 0 {
            if errno != EINTR { return errSecIO }
        }
        do { return try body() }
        catch is CryptoKitError { return errSecDecode }
        catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSPropertyListReadCorruptError { return errSecDecode }
        catch { return errSecIO }
    }

    @objc public func prepare() -> OSStatus {
        withLock(exclusive: true) {
            do { _ = try load() }
            catch let error as NSError where error.domain == NSCocoaErrorDomain && error.code == NSFileReadNoSuchFileError {
                try save(items: [], generation: 0)
            }
            return errSecSuccess
        }
    }

    @objc(performWrite:operation:)
    public func perform(write: Bool, operation: (NSMutableArray) -> OSStatus) -> OSStatus {
        withLock(exclusive: write) {
            let (generation, items) = try load()
            let status = operation(items)
            if write && status == errSecSuccess {
                guard generation < UInt64.max else { return errSecDecode }
                try save(items: items, generation: generation + 1)
            }
            return status
        }
    }

    private func load() throws -> (UInt64, NSMutableArray) {
        // flock prevents an active writer from replacing the file while checked.
        // A new generation has a new inode. Cached item values remain sealed.
        let stamp = try FileStamp(file: file)
        cacheLock.lock()
        defer { cacheLock.unlock() }
        if let (previous, generation, items) = cache, previous == stamp {
            return (generation, items.mutableCopy() as! NSMutableArray)
        }
        let raw = try Data(contentsOf: file)
        guard raw.count >= 80, raw.prefix(4) == Data("LCKC".utf8),
              raw[4..<8] == Data([0, 1, 0, 0]), raw[8..<12] == Self.bytes(version) else {
            throw CryptoKitError.authenticationFailure
        }
        let header = Data(raw.prefix(64))
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: raw[44..<56]), ciphertext: raw[64..<raw.count-16], tag: raw.suffix(16))
        let plaintext = try AES.GCM.open(box, using: fileKey(salt: Data(raw[12..<44])), authenticating: header + identifier)
        guard let payload = try PropertyListSerialization.propertyList(from: plaintext, options: [], format: nil) as? [String: Any],
              payload["v"] as? Int == 1, let items = payload["items"] as? [[String: Any]] else {
            throw CryptoKitError.authenticationFailure
        }
        let generation = raw[56..<64].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        let snapshot = items as NSArray
        cache = (stamp, generation, snapshot)
        return (generation, snapshot.mutableCopy() as! NSMutableArray)
    }

    private func save(items: NSArray, generation: UInt64) throws {
        let salt = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
        let nonce = AES.GCM.Nonce()
        var header = Data([0x4c, 0x43, 0x4b, 0x43, 0, 1, 0, 0])
        header += Self.bytes(version)
        header += salt
        header += nonce.withUnsafeBytes { Data($0) }
        header += Self.bytes(generation)
        let payload = try PropertyListSerialization.data(fromPropertyList: ["v": 1, "items": items], format: .binary, options: 0)
        let box = try AES.GCM.seal(payload, using: fileKey(salt: salt), nonce: nonce, authenticating: header + identifier)
        let bytes = header + box.ciphertext + box.tag
        let temp = temporaryFile
        // Only the exclusive writer owns the staging name. An interruption
        // before rename leaves the previous authenticated generation intact.
        guard unlink(temp.path) == 0 || errno == ENOENT else { throw POSIXError(.EIO) }
        let fd = open(temp.path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw POSIXError(.EIO) }
        defer { close(fd); unlink(temp.path) }
        #if os(iOS)
        try FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: temp.path)
        #endif
        try bytes.withUnsafeBytes { raw in
            var offset = 0
            while offset < raw.count {
                let n = Darwin.write(fd, raw.baseAddress!.advanced(by: offset), raw.count - offset)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { throw POSIXError(.EIO) }
                offset += n
            }
        }
        guard fsync(fd) == 0, rename(temp.path, file.path) == 0 else { throw POSIXError(.EIO) }
        let dir = open(file.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard dir >= 0 else { throw POSIXError(.EIO) }
        defer { close(dir) }
        guard fsync(dir) == 0 else { throw POSIXError(.EIO) }

        // Keep the committed generation for the next transaction. Callers can
        // supply mutable Foundation attributes, so the cache owns a deep copy.
        // Another process's atomic rename changes the stamp checked by load().
        var committed = stat()
        let stamp = fstat(fd, &committed) == 0 ? try? FileStamp(info: committed) : nil
        let snapshot = CFPropertyListCreateDeepCopy(nil, items, 0) as? NSArray
        cacheLock.lock()
        if let stamp, let snapshot {
            cache = (stamp, generation, snapshot)
        } else {
            cache = nil
        }
        cacheLock.unlock()
    }
}

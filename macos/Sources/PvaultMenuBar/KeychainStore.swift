import Darwin
import Foundation
import Security

/// Single-owner heap buffer for sensitive bytes (e.g. 32-byte approver seed).
/// Zeroed via `memset_s` on `wipe()` and in `deinit`, avoiding Swift Array CoW copies.
final class SeedBuffer: @unchecked Sendable {
    private let storage: UnsafeMutableBufferPointer<UInt8>
    private let lock = NSLock()
    private var wiped = false

    var count: Int { storage.count }

    init(copying bytes: [UInt8]) {
        let ptr = UnsafeMutableBufferPointer<UInt8>.allocate(capacity: bytes.count)
        if !bytes.isEmpty {
            _ = ptr.initialize(from: bytes)
        }
        self.storage = ptr
    }

    init(copying data: Data) {
        let ptr = UnsafeMutableBufferPointer<UInt8>.allocate(capacity: data.count)
        if !data.isEmpty {
            data.copyBytes(to: ptr)
        }
        self.storage = ptr
    }

    func withUnsafeBytes<R>(_ body: (UnsafeBufferPointer<UInt8>) throws -> R) rethrows -> R {
        lock.lock()
        defer { lock.unlock() }
        return try body(UnsafeBufferPointer(storage))
    }

    func wipe() {
        lock.lock()
        defer { lock.unlock() }
        guard !wiped else { return }
        wiped = true
        if let base = storage.baseAddress, storage.count > 0 {
            _ = memset_s(base, storage.count, 0, storage.count)
        }
    }

    deinit {
        wipe()
        storage.deallocate()
    }
}

/// Serialized file-based login Keychain store for the 32-byte ML-DSA-87 approver seed.
///
/// Intentionally omits `kSecUseDataProtectionKeychain`, `kSecAttrAccessible`, and
/// `kSecUseAuthenticationContext` (Apple TN3137: do not mix file-based and Data Protection
/// keychain attributes without a team-signed Keychain Access Groups entitlement).
actor KeychainStore {
    static let service = "com.pentimento.pvault-mac"
    static let account = "approver-seed"
    static let seedLength = 32

    private static let statusInteractionNotAllowed: OSStatus = -25308 // errSecInteractionNotAllowed
    private static let statusInteractionRequired: OSStatus = -25315   // errSecInteractionRequired

    enum LoadResult: Equatable, Sendable {
        case seed([UInt8])
        case keychainLocked
        case keyError(OSStatus)
    }

    struct LoadOutcome: Sendable {
        enum Value: Sendable {
            case seed(SeedBuffer)
            case keychainLocked
            case keyError(OSStatus)
        }

        let value: Value
        let created: Bool
    }

    func loadOrCreate(userInteractionAllowed: Bool) -> LoadResult {
        let outcome = loadOrCreateOutcome(userInteractionAllowed: userInteractionAllowed)
        switch outcome.value {
        case .seed(let buf):
            defer { buf.wipe() }
            return .seed(buf.withUnsafeBytes { Array($0) })
        case .keychainLocked:
            return .keychainLocked
        case .keyError(let status):
            return .keyError(status)
        }
    }

    func loadOrCreateOutcome(userInteractionAllowed: Bool) -> LoadOutcome {
        var previousAllowed = DarwinBoolean(true)
        let savedPrevious = (SecKeychainGetUserInteractionAllowed(&previousAllowed) == errSecSuccess)
        _ = SecKeychainSetUserInteractionAllowed(userInteractionAllowed)
        defer {
            if savedPrevious {
                _ = SecKeychainSetUserInteractionAllowed(previousAllowed.boolValue)
            }
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecReturnData as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)

        switch status {
        case errSecSuccess:
            guard let data = item as? Data, data.count == Self.seedLength else {
                return LoadOutcome(value: .keyError(errSecDecode), created: false)
            }
            return LoadOutcome(value: .seed(SeedBuffer(copying: data)), created: false)

        case errSecItemNotFound:
            var bytes = [UInt8](repeating: 0, count: Self.seedLength)
            defer { Self.zeroBytes(&bytes) }
            let rngStatus = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
            guard rngStatus == errSecSuccess else {
                return LoadOutcome(value: .keyError(rngStatus), created: false)
            }
            let addQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: Self.service,
                kSecAttrAccount as String: Self.account,
                kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
                kSecValueData as String: Data(bytes),
            ]
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            switch addStatus {
            case errSecSuccess:
                return LoadOutcome(value: .seed(SeedBuffer(copying: bytes)), created: true)
            case Self.statusInteractionNotAllowed, Self.statusInteractionRequired:
                return LoadOutcome(value: .keychainLocked, created: false)
            default:
                return LoadOutcome(value: .keyError(addStatus), created: false)
            }

        case Self.statusInteractionNotAllowed, Self.statusInteractionRequired:
            return LoadOutcome(value: .keychainLocked, created: false)

        default:
            // Never regenerate or overwrite on any other Keychain status.
            return LoadOutcome(value: .keyError(status), created: false)
        }
    }

    @discardableResult
    func reset() -> OSStatus {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        return SecItemDelete(query as CFDictionary)
    }

    static func zeroBytes(_ bytes: inout [UInt8]) {
        guard !bytes.isEmpty else { return }
        bytes.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                _ = memset_s(base, raw.count, 0, raw.count)
            }
        }
    }
}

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
    private static let interactionLock = NSLock()

    /// Runs `body` while holding the process-global `SecKeychainSetUserInteractionAllowed`
    /// setting serialized across all Keychain callers.
    nonisolated static func withUserInteractionAllowed<R>(_ allowed: Bool, _ body: () -> R) -> R {
        interactionLock.lock()
        defer { interactionLock.unlock() }
        var previousAllowed = DarwinBoolean(true)
        let savedPrevious = (SecKeychainGetUserInteractionAllowed(&previousAllowed) == errSecSuccess)
        _ = SecKeychainSetUserInteractionAllowed(allowed)
        defer {
            if savedPrevious {
                _ = SecKeychainSetUserInteractionAllowed(previousAllowed.boolValue)
            }
        }
        return body()
    }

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
        Self.withUserInteractionAllowed(userInteractionAllowed) {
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

/// Result of reading a Touch ID-gated vault master password from the local Login Keychain.
enum VaultPasswordLoadResult: Sendable {
    case password(SeedBuffer)
    case notFound
    case cancelled
    case keychainLocked
    case error(OSStatus)
}

/// Persistent per-host vault-password store used only when Touch ID is enabled in the Mac app.
protocol VaultPasswordStoring: Sendable {
    /// Metadata-only existence check (never reads secret bytes or triggers an ACL prompt).
    func hasPassword(for host: String) -> Bool
    /// Loads the saved vault password bytes into a `SeedBuffer` (called only after Touch ID).
    func loadPassword(for host: String, userInteractionAllowed: Bool) async -> VaultPasswordLoadResult
    /// Stores or replaces the vault password for `host`.
    @discardableResult
    func savePassword(_ buffer: SeedBuffer, for host: String) -> OSStatus
    /// Deletes the saved vault password for `host`.
    @discardableResult
    func deletePassword(for host: String) -> OSStatus
    /// Deletes all saved vault passwords across all hosts.
    @discardableResult
    func deleteAllPasswords() -> OSStatus
}

/// No-op store used by default in unit tests so tests never touch the real Login Keychain.
struct NullVaultPasswordStore: VaultPasswordStoring {
    func hasPassword(for host: String) -> Bool { false }
    func loadPassword(for host: String, userInteractionAllowed: Bool) async -> VaultPasswordLoadResult { .notFound }
    @discardableResult
    func savePassword(_ buffer: SeedBuffer, for host: String) -> OSStatus { errSecSuccess }
    @discardableResult
    func deletePassword(for host: String) -> OSStatus { errSecSuccess }
    @discardableResult
    func deleteAllPasswords() -> OSStatus { errSecSuccess }
}

/// File-based local Login Keychain store for per-host vault master passwords unlocked via
/// Touch ID in `PvaultMenuBar.app`.
///
/// Uses a separate service (`com.pentimento.pvault-mac.vault-password`) from the approver
/// seed so resetting the approver key never deletes saved vault passwords and vice versa.
/// Never syncs to iCloud (`kSecAttrSynchronizable = false`) and intentionally omits Data
/// Protection Keychain attributes (Apple TN3137) so self-signed local builds work without a
/// paid Apple Developer Team ID entitlement. Touch ID is enforced by `TouchIDGate` before
/// `loadPassword` is called.
struct KeychainVaultPasswordStore: VaultPasswordStoring {
    static let service = "com.pentimento.pvault-mac.vault-password"

    private static let statusInteractionNotAllowed: OSStatus = -25308 // errSecInteractionNotAllowed
    private static let statusInteractionRequired: OSStatus = -25315   // errSecInteractionRequired
    private static let statusUserCanceled: OSStatus = -128            // errSecUserCanceled
    private static let statusAuthFailed: OSStatus = -25293            // errSecAuthFailed
    private static let maxDeleteIterations = 256

    private static func account(for host: String) -> String {
        "host:\(host)"
    }

    func hasPassword(for host: String) -> Bool {
        guard !host.isEmpty else { return false }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account(for: host),
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecReturnAttributes as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = KeychainStore.withUserInteractionAllowed(false) {
            SecItemCopyMatching(query as CFDictionary, &item)
        }
        return status == errSecSuccess
    }

    func loadPassword(for host: String, userInteractionAllowed: Bool) async -> VaultPasswordLoadResult {
        guard !host.isEmpty else { return .notFound }
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let result = Self.loadPasswordSync(for: host, userInteractionAllowed: userInteractionAllowed)
                continuation.resume(returning: result)
            }
        }
    }

    private static func loadPasswordSync(for host: String, userInteractionAllowed: Bool) -> VaultPasswordLoadResult {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account(for: host),
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecReturnData as String: kCFBooleanTrue as Any,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = KeychainStore.withUserInteractionAllowed(userInteractionAllowed) {
            SecItemCopyMatching(query as CFDictionary, &item)
        }
        switch status {
        case errSecSuccess:
            guard let data = item as? Data, !data.isEmpty else {
                return .error(errSecDecode)
            }
            return .password(SeedBuffer(copying: data))
        case errSecItemNotFound:
            return .notFound
        case Self.statusUserCanceled:
            return .cancelled
        case Self.statusInteractionNotAllowed, Self.statusInteractionRequired:
            return .keychainLocked
        default:
            return .error(status)
        }
    }

    @discardableResult
    func savePassword(_ buffer: SeedBuffer, for host: String) -> OSStatus {
        guard !host.isEmpty, buffer.count > 0 else { return errSecParam }
        var bytes = buffer.withUnsafeBytes { Array($0) }
        defer { KeychainStore.zeroBytes(&bytes) }
        let data = Data(bytes)

        let matchQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account(for: host),
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        let updateAttrs: [String: Any] = [
            kSecValueData as String: data,
        ]
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account(for: host),
            kSecAttrLabel as String: "pvault master password (\(host))",
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecValueData as String: data,
        ]

        return KeychainStore.withUserInteractionAllowed(false) {
            let updateStatus = SecItemUpdate(matchQuery as CFDictionary, updateAttrs as CFDictionary)
            if updateStatus == errSecSuccess {
                return errSecSuccess
            }
            if updateStatus == errSecItemNotFound {
                return SecItemAdd(addQuery as CFDictionary, nil)
            }
            // If a rebuild invalidated the old item's ACL, replace it so the new binary owns it.
            if updateStatus == Self.statusInteractionNotAllowed
                || updateStatus == Self.statusInteractionRequired
                || updateStatus == Self.statusAuthFailed
            {
                _ = SecItemDelete(matchQuery as CFDictionary)
                return SecItemAdd(addQuery as CFDictionary, nil)
            }
            return updateStatus
        }
    }

    @discardableResult
    func deletePassword(for host: String) -> OSStatus {
        guard !host.isEmpty else { return errSecSuccess }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.account(for: host),
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        return KeychainStore.withUserInteractionAllowed(false) {
            let status = SecItemDelete(query as CFDictionary)
            return status == errSecItemNotFound ? errSecSuccess : status
        }
    }

    @discardableResult
    func deleteAllPasswords() -> OSStatus {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
        return KeychainStore.withUserInteractionAllowed(false) {
            for _ in 0..<Self.maxDeleteIterations {
                let status = SecItemDelete(query as CFDictionary)
                if status == errSecItemNotFound {
                    return errSecSuccess
                }
                if status != errSecSuccess {
                    return status
                }
            }
            return errSecSuccess
        }
    }
}

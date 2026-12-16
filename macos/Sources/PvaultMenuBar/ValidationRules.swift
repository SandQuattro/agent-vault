import Combine
import Foundation

/// Canonical validation limits and forbidden child-env patterns exported by
/// `pvault validation-rules` so GUI checks never drift from `pvaultd`.
struct CanonicalValidationRules: Codable, Equatable, Sendable {
    let secretNameMaxLen: Int
    let secretValueMinLen: Int
    let secretValueMaxLen: Int
    let envNameMaxLen: Int
    let approverNameMaxLen: Int
    let forbiddenEnvPatterns: [String]

    enum CodingKeys: String, CodingKey {
        case secretNameMaxLen = "secret_name_max_len"
        case secretValueMinLen = "secret_value_min_len"
        case secretValueMaxLen = "secret_value_max_len"
        case envNameMaxLen = "env_name_max_len"
        case approverNameMaxLen = "approver_name_max_len"
        case forbiddenEnvPatterns = "forbidden_env_patterns"
    }

    /// Compiled-in fallback matching `vault/src/policy/presets.rs` and `vault/src/vault/store.rs`.
    static let fallback = CanonicalValidationRules(
        secretNameMaxLen: 64,
        secretValueMinLen: 8,
        secretValueMaxLen: 65_536,
        envNameMaxLen: 128,
        approverNameMaxLen: 64,
        forbiddenEnvPatterns: [
            "LD_*",
            "DYLD_*",
            "PATH",
            "HOME",
            "SHELL",
            "TMPDIR",
            "USER",
            "LOGNAME",
            "IFS",
            "NODE_OPTIONS",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "NODE_EXTRA_CA_CERTS",
            "PYTHON*",
            "PERL*",
            "RUBY*",
            "BASH_ENV",
            "BASH_FUNC_*",
            "BASHOPTS",
            "SHELLOPTS",
            "PROMPT_COMMAND",
            "PS4",
            "CDPATH",
            "FPATH",
            "ENV",
            "ZDOTDIR",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "GIT_*",
            "PAGER",
            "BROWSER",
            "EDITOR",
            "VISUAL",
            "*_PROXY",
            "*_CA_*",
            "*TLS*",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "REQUESTS_CA_BUNDLE",
            "AWS_*",
            "CLOUDFLARE_*",
            "WRANGLER_*",
            "PG*",
            "PSQLRC",
            "PSQL_PAGER",
            "GH_*",
            "GITHUB_*",
            "STRIPE_*",
        ]
    )

    /// True when `name` matches any forbidden pattern and is not exempt by `allowlist`
    /// (both matched ASCII case-insensitively, matching `presets::is_forbidden_env_name`).
    func isForbiddenEnvName(_ name: String, allowlist: [String] = []) -> Bool {
        if allowlist.contains(where: { asciiEqualCI($0, name) }) {
            return false
        }
        return forbiddenEnvPatterns.contains { globMatchASCII($0, name) }
    }

    static func decode(from data: Data) throws -> CanonicalValidationRules {
        try JSONDecoder().decode(CanonicalValidationRules.self, from: data)
    }

    /// Loads rules synchronously from the bundled `pvault validation-rules` helper,
    /// falling back to `.fallback` if the binary is missing or older.
    static func loadFromBundledBinary(exeURL: URL) -> CanonicalValidationRules {
        guard FileManager.default.isExecutableFile(atPath: exeURL.path) else {
            return .fallback
        }
        let proc = Process()
        proc.executableURL = exeURL
        proc.arguments = ["validation-rules"]
        let outPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
        } catch {
            return .fallback
        }
        try? outPipe.fileHandleForWriting.close()
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        try? outPipe.fileHandleForReading.close()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0,
              let decoded = try? decode(from: outData)
        else {
            return .fallback
        }
        return decoded
    }

    private func asciiEqualCI(_ a: String, _ b: String) -> Bool {
        let ab = Array(a.utf8)
        let bb = Array(b.utf8)
        guard ab.count == bb.count else { return false }
        for i in 0..<ab.count {
            if Self.asciiLower(ab[i]) != Self.asciiLower(bb[i]) {
                return false
            }
        }
        return true
    }

    /// ASCII case-insensitive `*` glob match matching Rust's `glob_match_ci`.
    private func globMatchASCII(_ pattern: String, _ text: String) -> Bool {
        let p = Array(pattern.utf8)
        let t = Array(text.utf8)
        var pi = 0
        var ti = 0
        var star: (Int, Int)?

        while ti < t.count {
            if pi < p.count && p[pi] == UInt8(ascii: "*") {
                pi += 1
                star = (pi, ti)
            } else if pi < p.count && Self.asciiLower(p[pi]) == Self.asciiLower(t[ti]) {
                pi += 1
                ti += 1
            } else if let (sp, st) = star {
                pi = sp
                ti = st + 1
                star = (sp, st + 1)
            } else {
                return false
            }
        }
        while pi < p.count && p[pi] == UInt8(ascii: "*") {
            pi += 1
        }
        return pi == p.count
    }

    private static func asciiLower(_ b: UInt8) -> UInt8 {
        (b >= UInt8(ascii: "A") && b <= UInt8(ascii: "Z")) ? (b + 32) : b
    }
}

/// Process-wide holder for canonical validation rules synced from the bundled `pvault` helper.
@MainActor
final class ValidationRulesStore: ObservableObject {
    static let shared = ValidationRulesStore()

    @Published private(set) var rules: CanonicalValidationRules = .fallback

    func refreshFromBundledHelper(exeURL: URL? = nil) {
        let resolvedURL = exeURL ?? EngineController.pvaultExecutableURL
        DispatchQueue.global(qos: .utility).async {
            let loaded = CanonicalValidationRules.loadFromBundledBinary(exeURL: resolvedURL)
            Task { @MainActor [weak self] in
                self?.rules = loaded
            }
        }
    }
}

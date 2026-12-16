import AppKit
import SwiftUI

// MARK: - Form checks (early feedback only; `pvaultd` is authoritative)

enum PolicyFormChecks {
    static let envNameRule = "Env names must match ^[A-Za-z_][A-Za-z0-9_]{0,127}$"
    static let forbiddenEnvRule = "This environment variable is blocked by pvault's security policy"
    static let secretNameRule = "Secret names must match ^[a-z0-9][a-z0-9._-]{0,63}$"

    /// Tokens are non-empty and NUL-free.
    static func tokenError(_ token: String) -> String? {
        if token.isEmpty {
            return "Entries must not be empty"
        }
        if token.utf8.contains(0) {
            return "Entries must not contain NUL"
        }
        return nil
    }

    /// Splits on ASCII whitespace like `split_prefix` (`str::split_ascii_whitespace`:
    /// space, tab, LF, form feed, CR).
    static func splitPrefix(_ text: String) -> [String] {
        var out: [String] = []
        var current: [UInt8] = []
        for byte in text.utf8 {
            if isASCIIWhitespace(byte) {
                if !current.isEmpty {
                    out.append(String(decoding: current, as: UTF8.self))
                    current.removeAll(keepingCapacity: true)
                }
            } else {
                current.append(byte)
            }
        }
        if !current.isEmpty {
            out.append(String(decoding: current, as: UTF8.self))
        }
        return out
    }

    /// Prefixes need at least one token; every token passes `tokenError`.
    static func prefixError(_ tokens: [String]) -> String? {
        if tokens.isEmpty {
            return "A prefix needs at least one token"
        }
        for token in tokens {
            if let problem = tokenError(token) {
                return problem
            }
        }
        return nil
    }

    /// `^[A-Za-z_][A-Za-z0-9_]{0,127}$`.
    static func isValidEnvName(
        _ name: String,
        rules: CanonicalValidationRules = .fallback
    ) -> Bool {
        let bytes = Array(name.utf8)
        guard let first = bytes.first, bytes.count <= rules.envNameMaxLen else { return false }
        guard isASCIIAlpha(first) || first == UInt8(ascii: "_") else { return false }
        return bytes.dropFirst().allSatisfy { b in
            isASCIIAlpha(b) || isASCIIDigit(b) || b == UInt8(ascii: "_")
        }
    }

    static func envNameError(
        _ name: String,
        rules: CanonicalValidationRules = .fallback,
        allowlist: [String] = []
    ) -> String? {
        if !isValidEnvName(name, rules: rules) {
            return envNameRule
        }
        if rules.isForbiddenEnvName(name, allowlist: allowlist) {
            return forbiddenEnvRule
        }
        return nil
    }

    /// `validate_secret_name`: `^[a-z0-9][a-z0-9._-]{0,63}$`.
    static func isValidSecretName(
        _ name: String,
        rules: CanonicalValidationRules = .fallback
    ) -> Bool {
        let bytes = Array(name.utf8)
        guard let first = bytes.first, bytes.count <= rules.secretNameMaxLen else { return false }
        guard isLowerAlnum(first) else { return false }
        return bytes.dropFirst().allSatisfy { b in
            isLowerAlnum(b) || b == UInt8(ascii: ".") || b == UInt8(ascii: "_") || b == UInt8(ascii: "-")
        }
    }

    /// Suggests a valid secret name for 1-click normalization (e.g. `"GitHub Token"` -> `"github-token"`).
    static func suggestSecretName(
        _ raw: String,
        rules: CanonicalValidationRules = .fallback
    ) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        var out: [UInt8] = []
        var pendingDash = false
        for byte in trimmed.utf8 {
            if isASCIIWhitespace(byte) || byte == UInt8(ascii: "/") {
                if !out.isEmpty {
                    pendingDash = true
                }
                continue
            }
            let lower = (byte >= UInt8(ascii: "A") && byte <= UInt8(ascii: "Z")) ? (byte + 32) : byte
            let allowed = isLowerAlnum(lower)
                || lower == UInt8(ascii: ".")
                || lower == UInt8(ascii: "_")
                || lower == UInt8(ascii: "-")
            guard allowed else { continue }
            if out.isEmpty && !isLowerAlnum(lower) {
                continue
            }
            if pendingDash {
                if out.last != UInt8(ascii: "-") {
                    out.append(UInt8(ascii: "-"))
                }
                pendingDash = false
            }
            out.append(lower)
        }
        if out.count > rules.secretNameMaxLen {
            out = Array(out.prefix(rules.secretNameMaxLen))
        }
        let candidate = String(decoding: out, as: UTF8.self)
        guard !candidate.isEmpty, candidate != raw, isValidSecretName(candidate, rules: rules) else {
            return nil
        }
        return candidate
    }

    /// Suggests a valid env var name for 1-click normalization (e.g. `"api-key"` -> `"API_KEY"`).
    static func suggestEnvName(
        _ raw: String,
        rules: CanonicalValidationRules = .fallback
    ) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        var out: [UInt8] = []
        var pendingUnderscore = false
        for byte in trimmed.utf8 {
            if isASCIIWhitespace(byte) || byte == UInt8(ascii: "-") {
                if !out.isEmpty {
                    pendingUnderscore = true
                }
                continue
            }
            let upper = (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "z")) ? (byte - 32) : byte
            let allowed = isASCIIAlpha(upper) || isASCIIDigit(upper) || upper == UInt8(ascii: "_")
            guard allowed else { continue }
            if pendingUnderscore {
                if out.last != UInt8(ascii: "_") {
                    out.append(UInt8(ascii: "_"))
                }
                pendingUnderscore = false
            }
            if out.isEmpty && upper == UInt8(ascii: "_") {
                out.append(upper)
            } else if out == [UInt8(ascii: "_")] && upper == UInt8(ascii: "_") {
                continue
            } else {
                out.append(upper)
            }
        }
        if out.count > rules.envNameMaxLen {
            out = Array(out.prefix(rules.envNameMaxLen))
        }
        let candidate = String(decoding: out, as: UTF8.self)
        guard !candidate.isEmpty, candidate != raw, isValidEnvName(candidate, rules: rules) else {
            return nil
        }
        return candidate
    }

    /// Absolute, NUL-free, without `.` / `..` components.
    static func workspaceError(_ path: String) -> String? {
        if path.isEmpty {
            return "Workspaces must not be empty"
        }
        if path.utf8.contains(0) {
            return "Workspaces must not contain NUL"
        }
        guard path.utf8.first == UInt8(ascii: "/") else {
            return "Workspaces must be absolute paths"
        }
        for component in path.split(separator: "/", omittingEmptySubsequences: true) {
            if component == "." || component == ".." {
                return "Workspaces must not contain . or .. components"
            }
        }
        return nil
    }

    /// Whole decimal number within `0...UInt32.max`.
    static func parseMaxExtraPositionals(_ text: String) -> UInt32? {
        let bytes = Array(text.utf8)
        guard !bytes.isEmpty, bytes.allSatisfy(isASCIIDigit) else { return nil }
        return UInt32(text)
    }

    private static func isASCIIWhitespace(_ b: UInt8) -> Bool {
        b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0C || b == 0x0D
    }

    private static func isASCIIAlpha(_ b: UInt8) -> Bool {
        (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "z")) || (b >= UInt8(ascii: "A") && b <= UInt8(ascii: "Z"))
    }

    private static func isASCIIDigit(_ b: UInt8) -> Bool {
        b >= UInt8(ascii: "0") && b <= UInt8(ascii: "9")
    }

    private static func isLowerAlnum(_ b: UInt8) -> Bool {
        (b >= UInt8(ascii: "a") && b <= UInt8(ascii: "z")) || isASCIIDigit(b)
    }
}

// MARK: - Env value spelling (`secret:<name>` / `literal:<value>`)

enum EnvValueKind: String, CaseIterable, Hashable {
    case secret
    case literal

    var spellingPrefix: String {
        switch self {
        case .secret:
            return "secret:"
        case .literal:
            return "literal:"
        }
    }
}

enum EnvValueSpelling {
    /// Byte-wise prefix match (no Unicode canonical equivalence surprises).
    static func parse(_ value: String) -> (kind: EnvValueKind, payload: String)? {
        let bytes = Array(value.utf8)
        for kind in EnvValueKind.allCases {
            let prefix = Array(kind.spellingPrefix.utf8)
            if bytes.starts(with: prefix) {
                return (kind, String(decoding: bytes[prefix.count...], as: UTF8.self))
            }
        }
        return nil
    }

    static func make(_ kind: EnvValueKind, _ payload: String) -> String {
        kind.spellingPrefix + payload
    }
}

// MARK: - Shared row pieces

/// Wraps chips onto as many lines as needed (macOS 13 `Layout`).
struct TokenFlowLayout: Layout {
    var spacing: CGFloat = 4
    var lineSpacing: CGFloat = 4

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var x: CGFloat = 0
        var y: CGFloat = 0
        var lineHeight: CGFloat = 0
        var widest: CGFloat = 0
        for subview in subviews {
            let size = fittedSize(subview, maxWidth: maxWidth)
            if x > 0 && x + size.width > maxWidth {
                y += lineHeight + lineSpacing
                x = 0
                lineHeight = 0
            }
            x += size.width + spacing
            lineHeight = max(lineHeight, size.height)
            widest = max(widest, x - spacing)
        }
        return CGSize(width: widest, height: subviews.isEmpty ? 0 : y + lineHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let maxWidth = bounds.width
        var x: CGFloat = 0
        var y: CGFloat = 0
        var lineHeight: CGFloat = 0
        for subview in subviews {
            let size = fittedSize(subview, maxWidth: maxWidth)
            if x > 0 && x + size.width > maxWidth {
                y += lineHeight + lineSpacing
                x = 0
                lineHeight = 0
            }
            subview.place(
                at: CGPoint(x: bounds.minX + x, y: bounds.minY + y),
                anchor: .topLeading,
                proposal: ProposedViewSize(width: size.width, height: size.height)
            )
            x += size.width + spacing
            lineHeight = max(lineHeight, size.height)
        }
    }

    private func fittedSize(_ subview: LayoutSubview, maxWidth: CGFloat) -> CGSize {
        let ideal = subview.sizeThatFits(.unspecified)
        guard maxWidth.isFinite, ideal.width > maxWidth else { return ideal }
        return subview.sizeThatFits(ProposedViewSize(width: maxWidth, height: nil))
    }
}

/// One escaped token. Long tokens wrap instead of being truncated.
struct TokenChip: View {
    let token: String
    var dimmed: Bool = false

    var body: some View {
        Text(verbatim: DisplayEscaping.visible(token))
            .font(.system(.caption, design: .monospaced))
            .foregroundStyle(dimmed ? Color.secondary : Color.primary)
            .padding(.horizontal, 5)
            .padding(.vertical, 2)
            .background(Color.secondary.opacity(dimmed ? 0.08 : 0.16), in: RoundedRectangle(cornerRadius: 4))
            .textSelection(.enabled)
    }
}

struct TokenChips: View {
    let tokens: [String]
    var dimmed: Bool = false

    var body: some View {
        let layout = TokenFlowLayout()
        layout {
            ForEach(Array(tokens.enumerated()), id: \.offset) { _, token in
                TokenChip(token: token, dimmed: dimmed)
            }
        }
    }
}

struct RuleFieldHeader: View {
    let key: String
    let help: String

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(verbatim: key)
                .font(.system(.body, design: .monospaced).weight(.semibold))
            Text(verbatim: help)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// `message` must be a static string or already escaped.
struct FormWarning: View {
    let message: String

    var body: some View {
        Label {
            Text(verbatim: message)
                .fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: "exclamationmark.triangle.fill")
        }
        .font(.caption)
        .foregroundStyle(.orange)
    }
}

struct PresetOriginLabel: View {
    let presetName: String?

    var body: some View {
        Text(verbatim: "from preset " + DisplayEscaping.visible(presetName ?? "?"))
            .font(.caption2)
            .foregroundStyle(.secondary)
    }
}

struct InheritingNote: View {
    let count: Int
    let presetName: String?

    var body: some View {
        let from = presetName.map { " from preset " + DisplayEscaping.visible($0) } ?? ""
        Label {
            Text(verbatim: "inheriting \(count) preset entries" + from + " (adding an entry copies them into this list first)")
                .fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: "arrow.down.right.circle")
        }
        .font(.caption)
        .foregroundStyle(.secondary)
    }
}

struct ListRowControls: View {
    let index: Int
    let count: Int
    let onMove: (Int, Int) -> Void
    let onRemove: (Int) -> Void

    var body: some View {
        HStack(spacing: 2) {
            Button {
                onMove(index, index - 1)
            } label: {
                Image(systemName: "chevron.up")
            }
            .disabled(index == 0)
            .help("Move up")

            Button {
                onMove(index, index + 1)
            } label: {
                Image(systemName: "chevron.down")
            }
            .disabled(index >= count - 1)
            .help("Move down")

            Button {
                onRemove(index)
            } label: {
                Image(systemName: "minus.circle")
            }
            .help("Remove")
        }
        .buttonStyle(.borderless)
    }
}

enum ListEditing {
    static func moved<T>(_ items: [T], from: Int, to: Int) -> [T]? {
        guard items.indices.contains(from), items.indices.contains(to), from != to else { return nil }
        var next = items
        next.swapAt(from, to)
        return next
    }

    static func removed<T>(_ items: [T], at index: Int) -> [T]? {
        guard items.indices.contains(index) else { return nil }
        var next = items
        next.remove(at: index)
        return next
    }

    /// Notice for the first explicit entry under a non-empty preset list (escaped).
    static func copiedNotice(count: Int, key: String, presetName: String?) -> String {
        let preset = DisplayEscaping.visible(presetName ?? "?")
        return "Copied \(count) preset entries from \(preset) into \(key): an explicit list replaces the preset's list"
    }
}

// MARK: - Token list editor

/// Ordered single-token entries (`deny_options`, `workspaces`, `pass_env`, …).
struct TokenListEditor: View {
    let key: String?
    let help: String
    @Binding var tokens: [String]
    var placeholder: String = "Add entry"
    var validate: (String) -> String? = PolicyFormChecks.tokenError
    var presetTokens: [String] = []
    var presetName: String?
    /// The preset list inherited while `tokens` is empty (`leading_options`).
    var inheritFrom: [String] = []
    var onNotice: (String) -> Void = { _ in }

    @State private var draft = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if let key {
                RuleFieldHeader(key: key, help: help)
            }

            if tokens.isEmpty && !inheritFrom.isEmpty {
                InheritingNote(count: inheritFrom.count, presetName: presetName)
            }

            ForEach(Array(tokens.enumerated()), id: \.offset) { index, token in
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    TokenChip(token: token)
                    if let problem = validate(token) {
                        FormWarning(message: problem)
                    }
                    Spacer(minLength: 8)
                    ListRowControls(index: index, count: tokens.count, onMove: move, onRemove: remove)
                }
            }

            ForEach(Array(presetTokens.enumerated()), id: \.offset) { _, token in
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    TokenChip(token: token, dimmed: true)
                    PresetOriginLabel(presetName: presetName)
                    Spacer()
                }
            }

            HStack(spacing: 6) {
                TextField(placeholder, text: $draft)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .onSubmit(add)
                Button("Add", action: add)
                    .disabled(validate(draft) != nil)
            }
            if !draft.isEmpty, let problem = validate(draft) {
                FormWarning(message: problem)
            }
        }
    }

    private func add() {
        let entry = draft
        guard validate(entry) == nil else { return }
        var next = tokens
        if next.isEmpty && !inheritFrom.isEmpty {
            next = inheritFrom
            onNotice(ListEditing.copiedNotice(count: inheritFrom.count, key: key ?? "the list", presetName: presetName))
        }
        next.append(entry)
        tokens = next
        draft = ""
    }

    private func move(_ from: Int, _ to: Int) {
        if let next = ListEditing.moved(tokens, from: from, to: to) {
            tokens = next
        }
    }

    private func remove(_ index: Int) {
        if let next = ListEditing.removed(tokens, at: index) {
            tokens = next
        }
    }
}

// MARK: - Prefix list editor

/// Ordered prefixes, each an ordered token row. New rows split on ASCII whitespace
/// like `split_prefix`, so pasting `git push --force` adds three tokens.
struct PrefixListEditor: View {
    let key: String
    let help: String
    @Binding var prefixes: [[String]]
    var presetPrefixes: [[String]] = []
    var presetName: String?
    /// The preset list inherited while `prefixes` is empty (`allow_prefixes`).
    var inheritFrom: [[String]] = []
    var onNotice: (String) -> Void = { _ in }

    @State private var draft = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            RuleFieldHeader(key: key, help: help)

            if prefixes.isEmpty && !inheritFrom.isEmpty {
                InheritingNote(count: inheritFrom.count, presetName: presetName)
            }

            ForEach(Array(prefixes.enumerated()), id: \.offset) { index, tokens in
                HStack(alignment: .top, spacing: 6) {
                    VStack(alignment: .leading, spacing: 2) {
                        TokenChips(tokens: tokens)
                        if let problem = PolicyFormChecks.prefixError(tokens) {
                            FormWarning(message: problem)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    ListRowControls(index: index, count: prefixes.count, onMove: move, onRemove: remove)
                }
            }

            ForEach(Array(presetPrefixes.enumerated()), id: \.offset) { _, tokens in
                HStack(alignment: .top, spacing: 6) {
                    TokenChips(tokens: tokens, dimmed: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    PresetOriginLabel(presetName: presetName)
                }
            }

            HStack(spacing: 6) {
                TextField("Add prefix (tokens separated by spaces)", text: $draft)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .onSubmit(add)
                Button("Add", action: add)
                    .disabled(PolicyFormChecks.prefixError(PolicyFormChecks.splitPrefix(draft)) != nil)
            }
            if !draft.isEmpty {
                let split = PolicyFormChecks.splitPrefix(draft)
                if let problem = PolicyFormChecks.prefixError(split) {
                    FormWarning(message: problem)
                } else {
                    HStack(alignment: .top, spacing: 6) {
                        Text("Adds:")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        TokenChips(tokens: split)
                    }
                }
            }
        }
    }

    private func add() {
        let tokens = PolicyFormChecks.splitPrefix(draft)
        guard PolicyFormChecks.prefixError(tokens) == nil else { return }
        var next = prefixes
        if next.isEmpty && !inheritFrom.isEmpty {
            next = inheritFrom
            onNotice(ListEditing.copiedNotice(count: inheritFrom.count, key: key, presetName: presetName))
        }
        next.append(tokens)
        prefixes = next
        draft = ""
    }

    private func move(_ from: Int, _ to: Int) {
        if let next = ListEditing.moved(prefixes, from: from, to: to) {
            prefixes = next
        }
    }

    private func remove(_ index: Int) {
        if let next = ListEditing.removed(prefixes, at: index) {
            prefixes = next
        }
    }
}

// MARK: - max_extra_positionals

struct MaxExtraPositionalsEditor: View {
    @Binding var value: UInt32?
    let presetCap: UInt32?
    let presetName: String?

    @State private var text = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            RuleFieldHeader(
                key: "max_extra_positionals",
                help: "Maximum positional arguments after the matched prefix (unset: no limit)."
            )
            HStack(spacing: 8) {
                Toggle("Limit", isOn: limitBinding)
                    .toggleStyle(.checkbox)
                if value != nil {
                    TextField("0", text: $text)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.body, design: .monospaced))
                        .frame(width: 140)
                }
                Spacer()
            }
            if value != nil, PolicyFormChecks.parseMaxExtraPositionals(text) == nil {
                FormWarning(message: "Must be a whole number from 0 to 4294967295")
            }
            if let presetCap {
                HStack(spacing: 6) {
                    TokenChip(token: "at most \(presetCap)", dimmed: true)
                    PresetOriginLabel(presetName: presetName)
                    Text("(the smaller limit applies)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .onAppear {
            text = value.map { String($0) } ?? ""
        }
        .onChange(of: text) { newText in
            guard value != nil, let parsed = PolicyFormChecks.parseMaxExtraPositionals(newText) else { return }
            if value != parsed {
                value = parsed
            }
        }
        .onChange(of: value) { newValue in
            guard let newValue else { return }
            if PolicyFormChecks.parseMaxExtraPositionals(text) != newValue {
                text = String(newValue)
            }
        }
    }

    private var limitBinding: Binding<Bool> {
        Binding(
            get: { value != nil },
            set: { enabled in
                if enabled {
                    let initial = PolicyFormChecks.parseMaxExtraPositionals(text) ?? 0
                    text = String(initial)
                    value = initial
                } else {
                    value = nil
                }
            }
        )
    }
}

// MARK: - Env table

struct SecretNamePicker: View {
    @Binding var name: String
    let secrets: [String]

    @State private var useOther = false

    /// Never a valid secret name (NUL is rejected by `validate_secret_name`).
    private static let otherTag = "\u{0}other"

    var body: some View {
        HStack(spacing: 6) {
            Picker("", selection: selection) {
                ForEach(secrets, id: \.self) { secret in
                    Text(verbatim: DisplayEscaping.visible(secret)).tag(secret)
                }
                Text("Other\u{2026}").tag(Self.otherTag)
            }
            .labelsHidden()
            .frame(minWidth: 160, maxWidth: 240)

            if showsOther {
                TextField("secret name", text: $name)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .frame(minWidth: 160)
            }
        }
    }

    private var showsOther: Bool {
        useOther || !secrets.contains(name)
    }

    private var selection: Binding<String> {
        Binding(
            get: { showsOther ? Self.otherTag : name },
            set: { picked in
                if picked == Self.otherTag {
                    useOther = true
                } else {
                    useOther = false
                    name = picked
                }
            }
        )
    }
}

struct EnvValueWarnings: View {
    let kind: EnvValueKind?
    let payload: String
    let secrets: [String]
    let secretsTruncated: Bool
    var validationRules: CanonicalValidationRules = .fallback
    var onFixSecret: ((String) -> Void)? = nil

    var body: some View {
        switch kind {
        case .some(.secret):
            if !PolicyFormChecks.isValidSecretName(payload, rules: validationRules) {
                HStack(spacing: 6) {
                    FormWarning(message: PolicyFormChecks.secretNameRule)
                    if let onFixSecret,
                       let suggestion = PolicyFormChecks.suggestSecretName(payload, rules: validationRules)
                    {
                        Button {
                            onFixSecret(suggestion)
                        } label: {
                            Text(verbatim: "Use \(suggestion)")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                }
            } else if !secrets.contains(payload) {
                FormWarning(
                    message: "exec will fail with `secret_missing` until the secret exists"
                        + (secretsTruncated ? " (list is partial)" : "")
                )
            }
        case .some(.literal):
            FormWarning(message: "Stored in plain text in policy.toml")
            if payload.utf8.contains(0) {
                FormWarning(message: "Values must not contain NUL")
            }
        case .none:
            FormWarning(message: "Unrecognised value spelling (expected secret:<name> or literal:<value>)")
        }
    }
}

struct EnvRowEditor: View {
    let name: String
    @Binding var value: String
    let secrets: [String]
    let secretsTruncated: Bool
    var validationRules: CanonicalValidationRules = .fallback
    var envAllowlist: [String] = []
    var onCopySecretRef: ((String) -> Void)? = nil
    let onRemove: () -> Void

    var body: some View {
        let parsed = EnvValueSpelling.parse(value)
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Text(verbatim: DisplayEscaping.visible(name))
                    .font(.system(.body, design: .monospaced))
                    .frame(minWidth: 150, alignment: .leading)
                    .textSelection(.enabled)

                if let parsed {
                    Picker("", selection: kindBinding) {
                        Text("secret").tag(EnvValueKind.secret)
                        Text("literal").tag(EnvValueKind.literal)
                    }
                    .labelsHidden()
                    .frame(width: 100)

                    switch parsed.kind {
                    case .secret:
                        SecretNamePicker(name: payloadBinding(.secret), secrets: secrets)
                    case .literal:
                        TextField("value", text: payloadBinding(.literal))
                            .textFieldStyle(.roundedBorder)
                            .font(.system(.body, design: .monospaced))
                    }
                } else {
                    TokenChip(token: value)
                }

                Spacer(minLength: 4)

                if let parsed,
                   parsed.kind == .secret,
                   PolicyFormChecks.isValidSecretName(parsed.payload, rules: validationRules),
                   let onCopySecretRef
                {
                    let ref = EnvValueSpelling.make(.secret, parsed.payload)
                    Button {
                        onCopySecretRef(ref)
                    } label: {
                        Image(systemName: "doc.on.doc")
                    }
                    .buttonStyle(.borderless)
                    .help("Copy \(ref) (reference only, never the secret value)")
                }

                Button(action: onRemove) {
                    Image(systemName: "minus.circle")
                }
                .buttonStyle(.borderless)
                .help("Remove")
            }
            if let envErr = PolicyFormChecks.envNameError(name, rules: validationRules, allowlist: envAllowlist) {
                FormWarning(message: envErr)
            }
            EnvValueWarnings(
                kind: parsed?.kind,
                payload: parsed?.payload ?? "",
                secrets: secrets,
                secretsTruncated: secretsTruncated,
                validationRules: validationRules,
                onFixSecret: parsed?.kind == .secret ? { fixed in
                    value = EnvValueSpelling.make(.secret, fixed)
                } : nil
            )
        }
    }

    private var kindBinding: Binding<EnvValueKind> {
        Binding(
            get: { EnvValueSpelling.parse(value)?.kind ?? .literal },
            set: { kind in
                guard EnvValueSpelling.parse(value)?.kind != kind else { return }
                value = EnvValueSpelling.make(kind, "")
            }
        )
    }

    private func payloadBinding(_ kind: EnvValueKind) -> Binding<String> {
        Binding(
            get: { EnvValueSpelling.parse(value)?.payload ?? "" },
            set: { value = EnvValueSpelling.make(kind, $0) }
        )
    }
}

/// `[tools.<name>.env]`: `secret:<name>` rows pick from the loaded secret names
/// (or "Other…"); `literal:<value>` rows warn about plain-text storage.
struct EnvTableEditor: View {
    @Binding var env: [String: String]
    let secrets: [String]
    let secretsTruncated: Bool
    var validationRules: CanonicalValidationRules = .fallback
    var envAllowlist: [String] = []
    var onCopySecretRef: ((String) -> Void)? = nil

    @State private var newName = ""
    @State private var newKind: EnvValueKind = .secret
    @State private var newSecret = ""
    @State private var newLiteral = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            RuleFieldHeader(
                key: "env",
                help: "Variables set for the tool. Secret values are injected by the daemon and never reach this Mac."
            )
            if secretsTruncated {
                FormWarning(message: "The secret list is partial (more than 4096 secrets); other names can be typed with Other\u{2026}")
            }

            let names = env.keys.sorted()
            if names.isEmpty {
                Text("No env entries.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            ForEach(names, id: \.self) { name in
                EnvRowEditor(
                    name: name,
                    value: valueBinding(for: name),
                    secrets: secrets,
                    secretsTruncated: secretsTruncated,
                    validationRules: validationRules,
                    envAllowlist: envAllowlist,
                    onCopySecretRef: onCopySecretRef,
                    onRemove: { _ = env.removeValue(forKey: name) }
                )
            }

            Divider()

            HStack(spacing: 8) {
                TextField("NAME", text: $newName)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(.body, design: .monospaced))
                    .frame(width: 170)
                Picker("", selection: $newKind) {
                    Text("secret").tag(EnvValueKind.secret)
                    Text("literal").tag(EnvValueKind.literal)
                }
                .labelsHidden()
                .frame(width: 100)
                switch newKind {
                case .secret:
                    SecretNamePicker(name: $newSecret, secrets: secrets)
                case .literal:
                    TextField("value", text: $newLiteral)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(.body, design: .monospaced))
                }
                Button("Add", action: add)
                    .disabled(addProblem != nil)
            }
            if !newName.isEmpty, let problem = addProblem {
                HStack(spacing: 6) {
                    FormWarning(message: problem)
                    if !PolicyFormChecks.isValidEnvName(newName, rules: validationRules),
                       let suggestedEnv = PolicyFormChecks.suggestEnvName(newName, rules: validationRules)
                    {
                        Button {
                            newName = suggestedEnv
                        } label: {
                            Text(verbatim: "Use \(suggestedEnv)")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    } else if newKind == .secret,
                              !PolicyFormChecks.isValidSecretName(newSecret, rules: validationRules),
                              let suggestedSecret = PolicyFormChecks.suggestSecretName(newSecret, rules: validationRules)
                    {
                        Button {
                            newSecret = suggestedSecret
                        } label: {
                            Text(verbatim: "Use \(suggestedSecret)")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                }
            } else if !newName.isEmpty {
                EnvValueWarnings(
                    kind: newKind,
                    payload: newKind == .secret ? newSecret : newLiteral,
                    secrets: secrets,
                    secretsTruncated: secretsTruncated,
                    validationRules: validationRules,
                    onFixSecret: newKind == .secret ? { fixed in
                        newSecret = fixed
                    } : nil
                )
            }
        }
    }

    private var addProblem: String? {
        if let envErr = PolicyFormChecks.envNameError(newName, rules: validationRules, allowlist: envAllowlist) {
            return envErr
        }
        if env[newName] != nil {
            return "This variable already has an entry"
        }
        switch newKind {
        case .secret:
            return PolicyFormChecks.isValidSecretName(newSecret, rules: validationRules) ? nil : PolicyFormChecks.secretNameRule
        case .literal:
            return newLiteral.utf8.contains(0) ? "Values must not contain NUL" : nil
        }
    }

    private func add() {
        guard addProblem == nil else { return }
        let payload = newKind == .secret ? newSecret : newLiteral
        env[newName] = EnvValueSpelling.make(newKind, payload)
        newName = ""
        newSecret = ""
        newLiteral = ""
    }

    private func valueBinding(for name: String) -> Binding<String> {
        Binding(
            get: { env[name] ?? "" },
            set: { env[name] = $0 }
        )
    }
}

// MARK: - Read-only panels

struct ReadOnlyRow<Content: View>: View {
    let key: String
    @ViewBuilder let content: () -> Content

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(verbatim: key)
                .font(.system(.caption, design: .monospaced).weight(.semibold))
                .foregroundStyle(.secondary)
                .frame(width: 170, alignment: .leading)
            content()
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

struct ReadOnlyTokens: View {
    let tokens: [String]

    var body: some View {
        if tokens.isEmpty {
            Text("\u{2014}")
                .font(.caption)
                .foregroundStyle(.secondary)
        } else {
            TokenChips(tokens: tokens)
        }
    }
}

struct ReadOnlyPrefixes: View {
    let prefixes: [[String]]

    var body: some View {
        if prefixes.isEmpty {
            Text("\u{2014}")
                .font(.caption)
                .foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: 3) {
                ForEach(Array(prefixes.enumerated()), id: \.offset) { _, tokens in
                    TokenChips(tokens: tokens)
                }
            }
        }
    }
}

struct ReadOnlyEnv: View {
    let env: [String: String]

    var body: some View {
        let names = env.keys.sorted()
        if names.isEmpty {
            Text("\u{2014}")
                .font(.caption)
                .foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: 3) {
                ForEach(names, id: \.self) { name in
                    TokenChips(tokens: [name, env[name] ?? ""])
                }
            }
        }
    }
}

struct ReadOnlyFlag: View {
    let value: Bool

    var body: some View {
        if value {
            Text("true")
                .font(.system(.caption, design: .monospaced))
        } else {
            Text("false")
                .font(.system(.caption, design: .monospaced))
                .foregroundStyle(.secondary)
        }
    }
}

struct PresetPanel: View {
    let presetName: String?
    let preset: PresetRulesModel?

    var body: some View {
        if let preset {
            VStack(alignment: .leading, spacing: 6) {
                Text(verbatim: "Compiled-in preset " + DisplayEscaping.visible(presetName ?? "?"))
                    .font(.subheadline.weight(.semibold))
                Text("A non-empty explicit allow_prefixes or leading_options replaces the preset's list; deny_*, approve_prefixes, approve_tokens_ci and path_exempt_prefixes are unioned; max_extra_positionals takes the minimum; force_stdin_false overrides stdin.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                // `Group`s keep each builder block within ViewBuilder's 10-child limit.
                Group {
                    ReadOnlyRow(key: "allow_prefixes") { ReadOnlyPrefixes(prefixes: preset.allowPrefixes) }
                    ReadOnlyRow(key: "leading_options") { ReadOnlyTokens(tokens: preset.leadingOptions) }
                    ReadOnlyRow(key: "max_extra_positionals") {
                        ReadOnlyTokens(tokens: preset.maxExtraPositionals.map { [String($0)] } ?? [])
                    }
                    ReadOnlyRow(key: "deny_prefixes") { ReadOnlyPrefixes(prefixes: preset.denyPrefixes) }
                    ReadOnlyRow(key: "deny_options") { ReadOnlyTokens(tokens: preset.denyOptions) }
                    ReadOnlyRow(key: "deny_tokens") { ReadOnlyTokens(tokens: preset.denyTokens) }
                }
                Group {
                    ReadOnlyRow(key: "approve_prefixes") { ReadOnlyPrefixes(prefixes: preset.approvePrefixes) }
                    ReadOnlyRow(key: "approve_tokens_ci") { ReadOnlyTokens(tokens: preset.approveTokensCi) }
                    ReadOnlyRow(key: "path_exempt_prefixes") { ReadOnlyPrefixes(prefixes: preset.pathExemptPrefixes) }
                    ReadOnlyRow(key: "static_env") { ReadOnlyEnv(env: preset.staticEnv) }
                    ReadOnlyRow(key: "required_static_env") { ReadOnlyTokens(tokens: preset.requiredStaticEnv) }
                }
                Group {
                    ReadOnlyRow(key: "immutable_env") { ReadOnlyEnv(env: preset.immutableEnv) }
                    ReadOnlyRow(key: "env_allowlist") { ReadOnlyTokens(tokens: preset.envAllowlist) }
                    ReadOnlyRow(key: "force_stdin_false") { ReadOnlyFlag(value: preset.forceStdinFalse) }
                    ReadOnlyRow(key: "getopt_long") { ReadOnlyFlag(value: preset.getoptLong) }
                }
            }
        } else {
            Text("This tool has no preset.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}

struct EffectivePanel: View {
    let effective: EffectiveRulesModel
    /// `policy-check` failure, already escaped by the model.
    let errorMessage: String?
    let isDraft: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if isDraft {
                Text("Draft merged with the preset by pvault policy-check (advisory; refreshed shortly after each change).")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text("As enforced in Mode H for the loaded policy.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if let errorMessage {
                FormWarning(message: errorMessage)
            }
            Group {
                ReadOnlyRow(key: "allow_prefixes") { ReadOnlyPrefixes(prefixes: effective.allowPrefixes) }
                ReadOnlyRow(key: "sole_options") { ReadOnlyTokens(tokens: effective.soleOptions) }
                ReadOnlyRow(key: "leading_options") { ReadOnlyTokens(tokens: effective.leadingOptions) }
                ReadOnlyRow(key: "deny_prefixes") { ReadOnlyPrefixes(prefixes: effective.denyPrefixes) }
                ReadOnlyRow(key: "deny_options") { ReadOnlyTokens(tokens: effective.denyOptions) }
                ReadOnlyRow(key: "deny_tokens") { ReadOnlyTokens(tokens: effective.denyTokens) }
                ReadOnlyRow(key: "approve_prefixes") { ReadOnlyPrefixes(prefixes: effective.approvePrefixes) }
            }
            Group {
                ReadOnlyRow(key: "approve_tokens") { ReadOnlyTokens(tokens: effective.approveTokens) }
                ReadOnlyRow(key: "approve_tokens_ci") { ReadOnlyTokens(tokens: effective.approveTokensCi) }
                ReadOnlyRow(key: "path_exempt_prefixes") { ReadOnlyPrefixes(prefixes: effective.pathExemptPrefixes) }
                ReadOnlyRow(key: "max_extra_positionals") {
                    ReadOnlyTokens(tokens: effective.maxExtraPositionals.map { [String($0)] } ?? [])
                }
                ReadOnlyRow(key: "deny_shell_meta") { ReadOnlyFlag(value: effective.denyShellMeta) }
                ReadOnlyRow(key: "approve_all") { ReadOnlyFlag(value: effective.approveAll) }
                ReadOnlyRow(key: "stdin_allowed") { ReadOnlyFlag(value: effective.stdinAllowed) }
            }
        }
    }
}

// MARK: - ToolRulesForm

/// The four detail sections of one tool: Arguments, Settings, Preset, Effective.
struct ToolRulesForm: View {
    let tool: PolicyToolView
    @Binding var rules: ToolRules
    let effective: EffectiveRulesModel
    /// Already escaped by the model.
    let effectiveError: String?
    let isDraft: Bool
    let secrets: [String]
    let secretsTruncated: Bool
    let isEditable: Bool
    /// Receives escaped notices.
    let onNotice: (String) -> Void

    private var validationRules: CanonicalValidationRules {
        ValidationRulesStore.shared.rules
    }

    private var presetName: String? {
        tool.fixed.preset
    }

    private var preset: PresetRulesModel? {
        tool.presetRules
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            GroupBox {
                argumentsSection
                    .padding(8)
                    .disabled(!isEditable)
            } label: {
                Text("Arguments")
                    .font(.headline)
            }

            GroupBox {
                settingsSection
                    .padding(8)
                    .disabled(!isEditable)
            } label: {
                Text("Settings")
                    .font(.headline)
            }

            GroupBox {
                PresetPanel(presetName: presetName, preset: preset)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } label: {
                Text("Preset (read-only)")
                    .font(.headline)
            }

            GroupBox {
                EffectivePanel(effective: effective, errorMessage: effectiveError, isDraft: isDraft)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } label: {
                Text("Effective (read-only)")
                    .font(.headline)
            }
        }
    }

    // MARK: Arguments (the 12 `args` keys)

    private var argumentsSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            Group {
                argumentPrefixEditors
                argumentTokenEditors
            }
            Group {
                soleOptionsEditor
                TokenListEditor(
                    key: "leading_options",
                    help: "Options allowed before the subcommand. A non-empty list replaces the preset's list.",
                    tokens: $rules.args.leadingOptions,
                    placeholder: "Add option",
                    presetName: presetName,
                    inheritFrom: preset?.leadingOptions ?? [],
                    onNotice: onNotice
                )
                PrefixListEditor(
                    key: "path_exempt_prefixes",
                    help: "Prefixes whose path arguments skip the workspace check.",
                    prefixes: $rules.args.pathExemptPrefixes,
                    presetPrefixes: preset?.pathExemptPrefixes ?? [],
                    presetName: presetName
                )
                MaxExtraPositionalsEditor(
                    value: $rules.args.maxExtraPositionals,
                    presetCap: preset?.maxExtraPositionals,
                    presetName: presetName
                )
                Toggle(isOn: $rules.args.denyShellMeta) {
                    RuleFieldHeader(key: "deny_shell_meta", help: "Deny arguments containing shell metacharacters.")
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    /// `allow_prefixes`, `approve_prefixes`, `deny_prefixes`.
    @ViewBuilder
    private var argumentPrefixEditors: some View {
        PrefixListEditor(
            key: "allow_prefixes",
            help: "Allowed command prefixes. A non-empty list replaces the preset's list.",
            prefixes: $rules.args.allowPrefixes,
            presetName: presetName,
            inheritFrom: preset?.allowPrefixes ?? [],
            onNotice: onNotice
        )
        PrefixListEditor(
            key: "approve_prefixes",
            help: "Prefixes that need an approval.",
            prefixes: $rules.args.approvePrefixes,
            presetPrefixes: preset?.approvePrefixes ?? [],
            presetName: presetName
        )
        PrefixListEditor(
            key: "deny_prefixes",
            help: "Prefixes that are always denied.",
            prefixes: $rules.args.denyPrefixes,
            presetPrefixes: preset?.denyPrefixes ?? [],
            presetName: presetName
        )
    }

    /// `deny_options`, `deny_tokens`, `approve_tokens`, `approve_tokens_ci`.
    @ViewBuilder
    private var argumentTokenEditors: some View {
        TokenListEditor(
            key: "deny_options",
            help: "Options that are always denied.",
            tokens: $rules.args.denyOptions,
            placeholder: "Add option",
            presetTokens: preset?.denyOptions ?? [],
            presetName: presetName
        )
        TokenListEditor(
            key: "deny_tokens",
            help: "Token globs denied anywhere in argv.",
            tokens: $rules.args.denyTokens,
            placeholder: "Add glob",
            presetTokens: preset?.denyTokens ?? [],
            presetName: presetName
        )
        TokenListEditor(
            key: "approve_tokens",
            help: "Token globs that need an approval anywhere in argv.",
            tokens: $rules.args.approveTokens,
            placeholder: "Add glob"
        )
        TokenListEditor(
            key: "approve_tokens_ci",
            help: "Case-insensitive token globs that need an approval.",
            tokens: $rules.args.approveTokensCi,
            placeholder: "Add glob",
            presetTokens: preset?.approveTokensCi ?? [],
            presetName: presetName
        )
    }

    private var soleOptionsEditor: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .top) {
                RuleFieldHeader(
                    key: "sole_options",
                    help: "Options allowed only as the single argument (unset: the built-in default applies)."
                )
                Spacer()
                Toggle("Set", isOn: soleOptionsSetBinding)
                    .toggleStyle(.checkbox)
            }
            if rules.args.soleOptions != nil {
                TokenListEditor(
                    key: nil,
                    help: "",
                    tokens: soleOptionsBinding,
                    placeholder: "Add option"
                )
            } else {
                Text("Unset")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private var soleOptionsSetBinding: Binding<Bool> {
        Binding(
            get: { rules.args.soleOptions != nil },
            set: { enabled in
                if enabled {
                    if rules.args.soleOptions == nil {
                        rules.args.soleOptions = []
                    }
                } else {
                    rules.args.soleOptions = nil
                }
            }
        )
    }

    private var soleOptionsBinding: Binding<[String]> {
        Binding(
            get: { rules.args.soleOptions ?? [] },
            set: { rules.args.soleOptions = $0 }
        )
    }

    // MARK: Settings

    private var settingsSection: some View {
        VStack(alignment: .leading, spacing: 14) {
            Toggle(isOn: $rules.approveAll) {
                RuleFieldHeader(key: "approve_all", help: "Every call of this tool needs an approval.")
            }
            Toggle(isOn: $rules.allowGitWorkspace) {
                RuleFieldHeader(key: "allow_git_workspace", help: "Allow the git work tree of the agent's cwd as a workspace.")
            }

            HStack(alignment: .top) {
                RuleFieldHeader(key: "home", help: "Child HOME: an isolated directory or the inherited HOME.")
                Spacer()
                Picker("", selection: $rules.home) {
                    Text("isolated").tag(HomeMode.isolated)
                    Text("inherit").tag(HomeMode.inherit)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 200)
            }

            VStack(alignment: .leading, spacing: 3) {
                Toggle(isOn: $rules.stdin) {
                    RuleFieldHeader(key: "stdin", help: "Forward the agent's stdin to the tool.")
                }
                .disabled(forceStdinFalse)
                if forceStdinFalse {
                    Text(verbatim: "Preset " + DisplayEscaping.visible(presetName ?? "?")
                        + " sets force_stdin_false: stdin stays off whatever this setting says.")
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            TokenListEditor(
                key: "workspaces",
                help: "Absolute directories the tool may work in.",
                tokens: $rules.workspaces,
                placeholder: "/absolute/path",
                validate: PolicyFormChecks.workspaceError
            )
            TokenListEditor(
                key: "pass_env",
                help: "Variables passed through from the agent's environment.",
                tokens: $rules.passEnv,
                placeholder: "NAME",
                validate: { PolicyFormChecks.envNameError($0, rules: validationRules) }
            )
            EnvTableEditor(
                env: $rules.env,
                secrets: secrets,
                secretsTruncated: secretsTruncated,
                validationRules: validationRules,
                envAllowlist: preset?.envAllowlist ?? [],
                onCopySecretRef: copySecretReference
            )
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func copySecretReference(_ ref: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        let ok = pb.setString(ref, forType: .string)
        if ok {
            onNotice("Copied " + DisplayEscaping.visible(ref))
        } else {
            onNotice("Could not copy to clipboard")
        }
    }

    private var forceStdinFalse: Bool {
        preset?.forceStdinFalse == true
    }
}

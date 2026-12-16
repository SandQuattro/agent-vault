import SwiftUI

/// The one sheet the Rules window shows at a time, derived from the model.
enum PolicyEditorSheet: String, Identifiable {
    case password
    case review
    case kdfPin
    case promote

    var id: String { rawValue }
}

/// Rules window: sorted tool sidebar, the selected tool's sections and the footer.
///
/// Rendering rule: dynamic strings go through `DisplayEscaping.visible` into
/// `Text(verbatim:)`. `errorMessage`, `notices` and `effectiveErrorByTool` are already
/// escaped by the model and shown as is.
struct PolicyEditorView: View {
    @ObservedObject var model: PolicyEditorModel
    @ObservedObject var cache: PasswordCache

    init(model: PolicyEditorModel) {
        self.model = model
        self.cache = model.cache
    }

    var body: some View {
        VStack(spacing: 0) {
            banners

            NavigationSplitView {
                sidebar
                    .navigationSplitViewColumnWidth(min: 190, ideal: 230, max: 360)
            } detail: {
                detail
            }

            Divider()
            footer
        }
        .frame(minWidth: 900, idealWidth: 1100, maxWidth: .infinity, minHeight: 600, idealHeight: 760, maxHeight: .infinity)
        .sheet(item: sheetBinding) { sheet in
            sheetContent(sheet)
                .interactiveDismissDisabled()
        }
    }

    // MARK: - Sheets

    private var activeSheet: PolicyEditorSheet? {
        switch model.state {
        case .previewing, .reviewing, .committing:
            return .review
        case .locked, .loading, .editing:
            break
        }
        if model.kdfMismatch != nil {
            return .kdfPin
        }
        if model.needsPassword {
            return .password
        }
        // A promote opened while locked waits for the password and the load.
        if model.state == .editing, model.pendingPromote != nil, model.loaded != nil {
            return .promote
        }
        return nil
    }

    /// The model is the source of truth; sheets close through their own buttons.
    private var sheetBinding: Binding<PolicyEditorSheet?> {
        Binding(
            get: { activeSheet },
            set: { _ in }
        )
    }

    @ViewBuilder
    private func sheetContent(_ sheet: PolicyEditorSheet) -> some View {
        switch sheet {
        case .password:
            PasswordPrompt(
                hostLabel: model.hostLabel,
                title: "Unlock vault rules",
                purposeNote: "It never crosses SSH.",
                touchIDNote: "Touch ID is required before the policy is read.",
                warning: nil,
                errorMessage: model.errorMessage,
                touchIDRequired: model.settings.requireTouchID,
                rememberInKeychain: model.settings.isTouchIDPasswordStorageEnabled,
                onSubmit: { buffer in
                    model.submitPassword(buffer)
                },
                onCancel: {
                    model.cancelPasswordPrompt()
                }
            )
        case .review:
            PolicyReviewSheet(model: model)
        case .kdfPin:
            if let info = model.kdfMismatch {
                KdfPinSheet(
                    info: info,
                    hostLabel: model.hostLabel,
                    onCancel: { model.kdfMismatch = nil },
                    onTrust: { model.trustAndRetry() }
                )
            } else {
                EmptyView()
            }
        case .promote:
            if let request = model.pendingPromote {
                PromoteSheet(model: model, request: request)
                    // Fresh stepper/picker state for another approval.
                    .id(request.approvalId)
            } else {
                EmptyView()
            }
        }
    }

    // MARK: - Banners

    @ViewBuilder
    private var banners: some View {
        if let error = model.errorMessage {
            EditorBanner(
                systemImage: "xmark.octagon.fill",
                tint: .red,
                lines: [error],
                onDismiss: { model.errorMessage = nil }
            )
        }
        if !model.notices.isEmpty {
            EditorBanner(
                systemImage: "info.circle.fill",
                tint: .blue,
                lines: model.notices,
                onDismiss: { model.notices = [] }
            )
        }
        if model.state == .locked && model.loaded != nil {
            HStack(spacing: 8) {
                Image(systemName: "lock.fill")
                    .foregroundStyle(.orange)
                Text("Locked. Drafts are kept; unlock to continue editing.")
                    .font(.callout)
                Spacer()
                Button("Unlock\u{2026}") {
                    model.requestLoad()
                }
                .controlSize(.small)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(Color.orange.opacity(0.12))
        }
    }

    // MARK: - Sidebar

    private var toolNames: [String] {
        (model.loaded?.tools.map(\.name) ?? []).sorted()
    }

    private var sidebar: some View {
        let dirty = model.dirtyTools
        return List(toolNames, id: \.self, selection: $model.selectedTool) { name in
            HStack(spacing: 6) {
                Text(verbatim: DisplayEscaping.visible(name))
                    .font(.system(.body, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 4)
                if dirty.contains(name) {
                    Circle()
                        .fill(Color.accentColor)
                        .frame(width: 7, height: 7)
                        .help("Unsaved draft")
                }
            }
        }
        .listStyle(.sidebar)
    }

    // MARK: - Detail

    @ViewBuilder
    private var detail: some View {
        if let name = model.selectedTool,
           let tool = model.loaded?.tools.first(where: { $0.name == name })
        {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    ToolHeader(
                        tool: tool,
                        isDirty: model.dirtyTools.contains(name),
                        canRevert: model.drafts[name] != nil && (model.state == .editing || model.state == .locked),
                        onRevert: { model.revert(tool: name) }
                    )
                    ToolRulesForm(
                        tool: tool,
                        rules: rulesBinding(for: tool),
                        effective: model.effectiveByTool[name] ?? tool.effective,
                        effectiveError: model.effectiveErrorByTool[name],
                        isDraft: model.drafts[name] != nil,
                        secrets: model.loaded?.secrets ?? [],
                        secretsTruncated: model.loaded?.secretsTruncated ?? false,
                        isEditable: model.state == .editing,
                        onNotice: { notice in
                            model.notices.append(notice)
                        }
                    )
                }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            // Fresh per-tool editor state (new-entry fields, pickers).
            .id(name)
        } else {
            placeholder
        }
    }

    private func rulesBinding(for tool: PolicyToolView) -> Binding<ToolRules> {
        Binding(
            get: { model.currentRules(for: tool.name) ?? tool.rules },
            set: { model.updateDraft(tool: tool.name, rules: $0) }
        )
    }

    @ViewBuilder
    private var placeholder: some View {
        VStack(spacing: 10) {
            switch model.state {
            case .loading:
                ProgressView()
                Text("Loading rules\u{2026}")
                    .foregroundStyle(.secondary)
            case .locked where model.loaded == nil:
                Image(systemName: "lock.shield")
                    .font(.system(size: 40))
                    .foregroundStyle(.secondary)
                Text("Tool rules are locked")
                    .font(.title3)
                Text(verbatim: "Unlock with the vault master password of " + model.hostLabel + " to load the signed policy.")
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Button("Unlock\u{2026}") {
                    model.requestLoad()
                }
                .keyboardShortcut(.defaultAction)
            default:
                if model.loaded?.tools.isEmpty == true {
                    Text("The policy defines no tools.")
                        .foregroundStyle(.secondary)
                } else {
                    Text("Select a tool.")
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - Footer

    private var footer: some View {
        let lockHelp: String
        if cache.isWarm {
            lockHelp = "Password cached in memory"
        } else if cache.hasSavedKeychainPassword {
            lockHelp = "Password saved in Login Keychain (Touch ID)"
        } else {
            lockHelp = "No password cached"
        }
        return HStack(spacing: 10) {
            Image(systemName: cache.isWarm ? "lock.open" : (cache.hasSavedKeychainPassword ? "touchid" : "lock"))
                .foregroundStyle(cache.isWarm ? Color.orange : Color.secondary)
                .help(lockHelp)

            Text(verbatim: "Host " + model.hostLabel)
                .font(.caption.monospaced())
                .lineLimit(1)
                .truncationMode(.middle)

            if let loaded = model.loaded {
                Text(verbatim: "Policy v\(loaded.version)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }

            let changed = model.dirtyTools.count
            if changed > 0 {
                Text(verbatim: changed == 1 ? "1 tool changed" : "\(changed) tools changed")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }

            if model.state == .loading {
                ProgressView()
                    .controlSize(.small)
            }

            Spacer()

            Button("Revert") {
                if let selected = model.selectedTool {
                    model.revert(tool: selected)
                }
            }
            .disabled(!canRevertSelected)
            .help("Discard the draft of the selected tool")

            Button("Forget Password") {
                model.forgetPassword()
            }
            .disabled(!cache.isWarm && !cache.hasSavedKeychainPassword && model.state == .locked)
            .help("Wipe the cached and saved vault password")

            if model.state == .locked {
                Button("Unlock\u{2026}") {
                    model.requestLoad()
                }
            } else {
                Button("Reload") {
                    model.reload()
                }
                .disabled(model.state != .editing)
            }

            Button("Review & Sign\u{2026}") {
                model.reviewAndSign()
            }
            .disabled(!model.canReview)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private var canRevertSelected: Bool {
        guard let selected = model.selectedTool else { return false }
        return model.drafts[selected] != nil && (model.state == .editing || model.state == .locked)
    }
}

// MARK: - Pieces

/// `lines` are already escaped (model `errorMessage` / `notices`).
struct EditorBanner: View {
    let systemImage: String
    let tint: Color
    let lines: [String]
    let onDismiss: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: systemImage)
                .foregroundStyle(tint)
            VStack(alignment: .leading, spacing: 2) {
                ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                    Text(verbatim: line)
                        .font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
            }
            Spacer()
            Button {
                onDismiss()
            } label: {
                Image(systemName: "xmark")
            }
            .buttonStyle(.borderless)
            .help("Dismiss")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(tint.opacity(0.1))
    }
}

/// Read-only fixed fields: `exec`, the `sha256` prefix, `interpreter`, `preset`.
struct ToolHeader: View {
    let tool: PolicyToolView
    let isDirty: Bool
    let canRevert: Bool
    let onRevert: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(verbatim: DisplayEscaping.visible(tool.name))
                    .font(.title2.weight(.semibold).monospaced())
                    .textSelection(.enabled)
                if isDirty {
                    Text("Draft")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.accentColor.opacity(0.18), in: Capsule())
                }
                Spacer()
                Button("Revert Tool") {
                    onRevert()
                }
                .disabled(!canRevert)
            }
            FixedFieldRow(label: "exec", value: tool.fixed.exec)
            FixedFieldRow(label: "sha256", value: String(tool.fixed.sha256.prefix(12)), suffix: "\u{2026}")
            if let interpreter = tool.fixed.interpreter {
                FixedFieldRow(label: "interpreter", value: interpreter)
            }
            FixedFieldRow(label: "preset", value: tool.fixed.preset ?? "none")
            FixedFieldRow(label: "mode", value: tool.fixed.mode)
            Text("These fields are fixed; change them on the host with pvault tool.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }
}

struct FixedFieldRow: View {
    let label: String
    let value: String
    var suffix: String = ""

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(verbatim: label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .frame(width: 90, alignment: .leading)
            Text(verbatim: DisplayEscaping.visible(value) + suffix)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// `kdf_pin_mismatch`: Cancel or Trust & Retry (re-run without `--kdf-pin`, re-pin after
/// `ready`). Warns more strongly on a paranoid → vault downgrade.
struct KdfPinSheet: View {
    let info: KdfMismatchInfo
    /// Already escaped.
    let hostLabel: String
    let onCancel: () -> Void
    let onTrust: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label {
                Text("The host's vault KDF parameters changed")
                    .font(.headline)
            } icon: {
                Image(systemName: info.isDowngrade ? "exclamationmark.octagon.fill" : "exclamationmark.triangle.fill")
                    .foregroundStyle(info.isDowngrade ? Color.red : Color.orange)
            }

            Text(verbatim: "The vault on " + hostLabel
                + " reports key-derivation parameters that differ from the ones this Mac pinned on first use.")
                .fixedSize(horizontal: false, vertical: true)

            Text("This is expected after running pvault passwd on the host. If nobody changed the vault password, cancel: the host may not be the vault you trust.")
                .fixedSize(horizontal: false, vertical: true)

            if info.isDowngrade {
                Text("Warning: the KDF strength dropped from paranoid (2) to vault (1). A weaker KDF makes offline guessing of the master password cheaper. Trust this only if you changed it yourself.")
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            VStack(alignment: .leading, spacing: 4) {
                FixedFieldRow(label: "pinned", value: info.pinned.isEmpty ? "none" : info.pinned)
                FixedFieldRow(label: "observed", value: info.observedPin)
            }

            HStack {
                Spacer()
                Button("Cancel", action: onCancel)
                    .keyboardShortcut(.cancelAction)
                Button("Trust & Retry", action: onTrust)
            }
        }
        .padding(20)
        .frame(width: 520)
    }
}

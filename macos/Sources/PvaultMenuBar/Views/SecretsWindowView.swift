import AppKit
import SwiftUI

/// Write-only Secrets Manager window (`Secrets…`):
/// - Add or Rotate secrets (post-quantum E2E `PNAI` v2 direct write when unlocked; `PNAI` v1
///   Sealed Inbox drop when locked).
/// - Review, Accept, or Reject pending Sealed Inbox items with origin & staleness badges.
/// - Browse secret metadata (never values!), copy `secret:<name>` references, Rotate, or Delete.
struct SecretsWindowView: View {
    @ObservedObject var model: SecretsModel
    @ObservedObject var cache: PasswordCache
    @ObservedObject private var validationRules = ValidationRulesStore.shared

    init(model: SecretsModel, cache: PasswordCache) {
        self.model = model
        self.cache = cache
    }

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    bannersSection
                    formCard
                    if !model.inboxItems.isEmpty {
                        pendingInboxSection
                    }
                    savedSecretsSection
                }
                .padding(16)
            }
        }
        .frame(minWidth: 580, minHeight: 500)
        .sheet(isPresented: $model.needsPassword) {
            PasswordPrompt(
                hostLabel: model.hostLabel,
                title: "Vault password",
                purposeNote: "Unlocks an authenticated session to list metadata and seal writes to the vault's public key.",
                touchIDNote: "Touch ID is required before accessing the vault.",
                warning: model.passwordWarning,
                errorMessage: nil,
                touchIDRequired: model.settings.requireTouchID,
                rememberInKeychain: model.settings.isTouchIDPasswordStorageEnabled,
                onSubmit: { buffer in model.submitPassword(buffer) },
                onCancel: { model.cancelPasswordPrompt() }
            )
        }
        .sheet(item: kdfMismatchBinding) { mismatch in
            kdfMismatchSheet(mismatch)
        }
        .sheet(item: ekMismatchBinding) { mismatch in
            ekMismatchSheet(mismatch)
        }
        .alert(
            inboxConfirmTitle,
            isPresented: Binding(
                get: { model.pendingInboxConfirmation != nil },
                set: { if !$0 { model.cancelPendingInboxAccept() } }
            ),
            presenting: model.pendingInboxConfirmation
        ) { _ in
            Button("Cancel", role: .cancel) {
                model.cancelPendingInboxAccept()
            }
            Button(model.pendingInboxConfirmation?.status == .overwrites ? "Overwrite Secret" : "Accept Secret") {
                model.confirmPendingInboxAccept()
            }
        } message: { item in
            Text(verbatim: inboxConfirmMessage(for: item))
        }
        .onExitCommand {
            if model.armedDeleteName != nil {
                model.disarmDelete()
            }
        }
    }

    // MARK: - Header

    private var headerBar: some View {
        HStack(spacing: 10) {
            Image(systemName: "key.fill")
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: "Secrets \u{2014} \(model.hostLabel)")
                    .font(.headline)
                Text("Write-only: stored secret values are never read back or displayed.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            if model.phase.isBusy {
                ProgressView()
                    .controlSize(.small)
            }
            if model.isVaultKnownLocked {
                Label("Vault Locked", systemImage: "lock.fill")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.orange)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.orange.opacity(0.14))
                    .clipShape(Capsule())
            }
            Button("Refresh") {
                model.requestRefresh()
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(model.phase.isBusy)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }

    // MARK: - Banners

    @ViewBuilder
    private var bannersSection: some View {
        if let locked = model.lockedBanner {
            HStack(spacing: 10) {
                Image(systemName: "lock.shield")
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: locked)
                        .font(.subheadline.weight(.medium))
                    if model.canDropToSealedInbox {
                        Text("You can still drop new secrets to the Sealed Inbox using the pinned vault public key, or unlock the vault to manage existing secrets.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Unlock the vault once to pin its public key, then you can also drop secrets while locked.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                Spacer()
                Button("Unlock\u{2026}") {
                    model.requestUnlockFromLockedState()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                Button("Load Secrets") {
                    model.requestRefresh()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.phase.isBusy)
            }
            .padding(10)
            .background(Color.orange.opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }

        if let missing = model.missingDropNotice {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                Text(verbatim: missing)
                    .font(.caption)
                Spacer()
                Button("Dismiss") {
                    model.missingDropNotice = nil
                }
                .buttonStyle(.borderless)
                .font(.caption)
            }
            .padding(8)
            .background(Color.orange.opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 6))
        }

        if let error = model.errorMessage {
            HStack(spacing: 8) {
                Image(systemName: "xmark.octagon.fill")
                    .foregroundStyle(.red)
                Text(verbatim: error)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer()
                if model.secretExistsCollision {
                    Button("Switch to Rotate") {
                        model.switchToRotateAndRetry(rules: validationRules.rules)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }
            }
            .padding(8)
            .background(Color.red.opacity(0.10))
            .clipShape(RoundedRectangle(cornerRadius: 6))
        }

        if let banner = model.noticeBanner {
            HStack(spacing: 8) {
                Image(systemName: banner.isWarning ? "exclamationmark.circle.fill" : "checkmark.circle.fill")
                    .foregroundStyle(banner.isWarning ? .orange : .green)
                Text(verbatim: banner.text)
                    .font(.caption)
                Spacer()
                if let name = banner.copySecretName {
                    Button {
                        model.copySecretReference(name)
                    } label: {
                        Text(verbatim: model.copiedSecretName == name ? "Copied!" : "Copy secret:\(DisplayEscaping.visible(name))")
                            .font(.caption.monospaced())
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .padding(8)
            .background((banner.isWarning ? Color.orange : Color.green).opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 6))
        }
    }

    // MARK: - Add / Rotate / Drop Form Card

    private var formCard: some View {
        let rules = validationRules.rules
        let nameErr = SecretFormChecks.nameError(model.secretName, rules: rules)
        let valErr = SecretFormChecks.valueError(model.secretValue, rules: rules)
        let suggestion = (!model.secretName.isEmpty && nameErr != nil)
            ? PolicyFormChecks.suggestSecretName(model.secretName, rules: rules)
            : nil
        let hasOuterSpace = SecretFormChecks.hasSurroundingWhitespace(model.secretValue)
        let existing = model.matchingExistingSecret
        let isDrop = model.isVaultKnownLocked

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(isDrop ? "Drop to Sealed Inbox (Vault Locked)" : (model.effectivePutMode == .rotate ? "Rotate Secret" : "Add Secret"))
                    .font(.headline)
                Spacer()
                if !isDrop, let existing {
                    Text(verbatim: "Rotates existing \u{00B7} \(existing.rotations) \(existing.rotations == 1 ? "rotation" : "rotations") \u{00B7} tag \(DisplayEscaping.visible(existing.tag))")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.orange)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.orange.opacity(0.14))
                        .clipShape(Capsule())
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("Secret name")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack(spacing: 8) {
                    TextField("github-token", text: $model.secretName)
                        .textFieldStyle(.roundedBorder)
                        .font(.body.monospaced())
                        .disabled(model.phase.isBusy)

                    if let suggestion {
                        Button {
                            model.applySuggestedName(suggestion)
                        } label: {
                            Text(verbatim: "Use \(DisplayEscaping.visible(suggestion))")
                                .font(.caption.monospaced())
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
                if let nameErr {
                    Text(verbatim: nameErr)
                        .font(.caption2)
                        .foregroundStyle(.orange)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text("Secret value")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    let byteCount = model.secretValue.utf8.count
                    if byteCount > 0 {
                        Text(verbatim: "\(byteCount) B")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Button(model.isMultiline ? "Single-line" : "Multiline") {
                        model.isMultiline.toggle()
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                    .disabled(model.phase.isBusy)

                    Button {
                        model.isValueRevealed.toggle()
                    } label: {
                        Image(systemName: model.isValueRevealed ? "eye.slash" : "eye")
                    }
                    .buttonStyle(.borderless)
                    .help(model.isValueRevealed ? "Hide value" : "Reveal while typing")
                    .disabled(model.phase.isBusy)
                }

                if model.isMultiline {
                    SecureMultilineField(
                        text: $model.secretValue,
                        isRevealed: model.isValueRevealed,
                        onSubmit: { model.submitForm(rules: rules) }
                    )
                    .frame(height: 96)
                } else {
                    PasteInterceptingSecureField(
                        placeholder: "Paste API key or token (newlines auto-detected)",
                        text: $model.secretValue,
                        isRevealed: model.isValueRevealed,
                        onSmartPaste: { raw in model.applySmartPaste(raw) },
                        onSubmit: { model.submitForm(rules: rules) }
                    )
                    .frame(height: 24)
                }

                if hasOuterSpace {
                    HStack(spacing: 8) {
                        Text("Value has leading or trailing whitespace.")
                            .font(.caption2)
                            .foregroundStyle(.orange)
                        Button("Trim spaces") {
                            model.trimValueWhitespace()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                }

                if let valErr {
                    Text(verbatim: valErr)
                        .font(.caption2)
                        .foregroundStyle(.red)
                }
            }

            HStack {
                if model.explicitRotateMode && existing == nil {
                    Text("Forced rotate mode")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                } else if model.isMultiline {
                    Text("Press \u{2318}\u{21A9} to submit")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if !model.secretName.isEmpty || !model.secretValue.isEmpty {
                    Button("Clear") {
                        model.secretName = ""
                        model.secretValue = ""
                        model.isValueRevealed = false
                        model.explicitRotateMode = false
                        model.secretExistsCollision = false
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(model.phase.isBusy)
                }
                Button(submitButtonTitle) {
                    model.submitForm(rules: rules)
                }
                .buttonStyle(.borderedProminent)
                .disabled(!model.canSubmitForm(rules: rules))
            }
        }
        .padding(12)
        .background(Color(nsColor: .controlBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(Color.secondary.opacity(0.2), lineWidth: 1)
        )
    }

    private var submitButtonTitle: String {
        if model.isVaultKnownLocked {
            return "Drop to Sealed Inbox"
        }
        return model.effectivePutMode == .rotate ? "Rotate Secret" : "Save Secret"
    }

    // MARK: - Pending Sealed Inbox

    private var pendingInboxSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(verbatim: "Pending Sealed Inbox (\(model.inboxItems.count))")
                    .font(.headline)
                if model.inboxTruncated {
                    Text("Showing first 256 items (truncated)")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                Spacer()
            }

            ForEach(model.inboxItems) { item in
                inboxRow(item)
            }
        }
    }

    @ViewBuilder
    private func inboxRow(_ item: CtlInboxEntryView) -> some View {
        let fromThisMac = model.isFromThisMac(item)
        let canAccept = item.status == .new || item.status == .overwrites

        HStack(alignment: .top, spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(verbatim: DisplayEscaping.visible(item.name ?? "(unreadable)"))
                        .font(.subheadline.weight(.semibold).monospaced())
                    statusBadge(item.status)
                    originBadge(fromThisMac: fromThisMac)
                    if item.olderThanExisting {
                        Text("Older than current")
                            .font(.caption2.weight(.medium))
                            .foregroundStyle(.orange)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.orange.opacity(0.15))
                            .clipShape(Capsule())
                    }
                }
                HStack(spacing: 8) {
                    Text(verbatim: "id \(DisplayEscaping.visible(item.id))")
                    Text(verbatim: "digest \(DisplayEscaping.visible(String(item.digest.prefix(16))))\u{2026}")
                    if let len = item.valueLen {
                        Text(verbatim: "\(len) B")
                    }
                    if let created = item.createdUnix {
                        Text(verbatim: Self.relativeTime(unix: created))
                    }
                }
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
            }

            Spacer()

            HStack(spacing: 6) {
                Button("Accept") {
                    model.requestAcceptInboxItem(item)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(!canAccept || model.phase.isBusy)

                Button("Reject", role: .destructive) {
                    model.rejectInboxItem(item)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.phase.isBusy)
            }
        }
        .padding(10)
        .background(Color(nsColor: .controlBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 6))
        .overlay(
            RoundedRectangle(cornerRadius: 6)
                .stroke(Color.secondary.opacity(0.18), lineWidth: 1)
        )
    }

    @ViewBuilder
    private func statusBadge(_ status: CtlInboxStatus) -> some View {
        let (label, color): (String, Color) = {
            switch status {
            case .new: return ("NEW", .green)
            case .overwrites: return ("OVERWRITES", .orange)
            case .corrupt: return ("CORRUPT", .red)
            case .ekMismatch: return ("EK_MISMATCH", .red)
            }
        }()
        Text(verbatim: label)
            .font(.caption2.weight(.semibold).monospaced())
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.14))
            .clipShape(Capsule())
    }

    @ViewBuilder
    private func originBadge(fromThisMac: Bool) -> some View {
        let label = fromThisMac ? "From this Mac" : "External / unverified"
        let color: Color = fromThisMac ? .blue : .secondary
        Text(verbatim: label)
            .font(.caption2.weight(.medium))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.12))
            .clipShape(Capsule())
    }

    // MARK: - Saved Secrets List

    private var savedSecretsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(verbatim: "Saved Secrets (\(model.secrets.count))")
                    .font(.headline)
                if model.secretsTruncated {
                    Text("List truncated (frame limit)")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                Spacer()
                if model.secrets.count >= 3 {
                    TextField("Filter secrets", text: $model.filterText)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .frame(width: 200)
                }
            }

            if !model.hasLoadedList && !model.isVaultKnownLocked {
                Text("Click Refresh to load secret metadata from the host vault.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 12)
            } else if model.filteredSecrets.isEmpty {
                Text(model.secrets.isEmpty ? "No secrets stored in this vault yet." : "No secrets match the filter.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 12)
            } else {
                ForEach(model.filteredSecrets) { secret in
                    secretRow(secret)
                }
            }
        }
    }

    @ViewBuilder
    private func secretRow(_ secret: CtlSecretMeta) -> some View {
        let isArmed = model.armedDeleteName == secret.name
        let isCopied = model.copiedSecretName == secret.name

        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .center, spacing: 8) {
                Button {
                    model.copySecretReference(secret.name)
                } label: {
                    HStack(spacing: 4) {
                        Text(verbatim: DisplayEscaping.visible(secret.name))
                            .font(.subheadline.weight(.semibold).monospaced())
                        Image(systemName: isCopied ? "checkmark" : "doc.on.doc")
                            .font(.caption2)
                            .foregroundStyle(isCopied ? .green : .secondary)
                    }
                }
                .buttonStyle(.plain)
                .help("Copy secret:\(DisplayEscaping.visible(secret.name))")

                if isCopied {
                    Text("Copied")
                        .font(.caption2)
                        .foregroundStyle(.green)
                }

                if secret.multiline {
                    Text("multiline")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Color.secondary.opacity(0.14))
                        .clipShape(Capsule())
                }

                Spacer()

                Button("Rotate") {
                    model.beginRotate(name: secret.name)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(model.phase.isBusy)

                if isArmed {
                    Button("Confirm Delete", role: .destructive) {
                        model.confirmDelete(name: secret.name)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .controlSize(.small)
                    .disabled(model.phase.isBusy)
                } else {
                    Button("Delete", role: .destructive) {
                        model.armDelete(name: secret.name)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(model.phase.isBusy)
                }
            }

            HStack(spacing: 8) {
                Text(verbatim: "tag \(DisplayEscaping.visible(secret.tag))")
                Text(verbatim: "\u{00B7} \(secret.rotations) \(secret.rotations == 1 ? "rotation" : "rotations")")
                Text(verbatim: "\u{00B7} updated \(Self.relativeTime(unix: secret.updatedUnix))")
            }
            .font(.caption2.monospaced())
            .foregroundStyle(.secondary)

            if !secret.referencedByTools.isEmpty {
                HStack(spacing: 6) {
                    Text("Global policy:")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    ForEach(secret.referencedByTools, id: \.self) { tool in
                        Text(verbatim: DisplayEscaping.visible(tool))
                            .font(.caption2.monospaced())
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Color.accentColor.opacity(0.12))
                            .clipShape(Capsule())
                    }
                }
                .help("Advisory list from cached global policy; project manifests may also reference this secret.")
            }

            if isArmed && !secret.referencedByTools.isEmpty {
                let toolsText = secret.referencedByTools.map { DisplayEscaping.visible($0) }.joined(separator: ", ")
                Text(verbatim: "Referenced by global policy tools: \(toolsText) (project manifests may also reference it). Press Esc or wait to cancel.")
                    .font(.caption2)
                    .foregroundStyle(.red)
            }
        }
        .padding(10)
        .background(Color(nsColor: .controlBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 6))
        .overlay(
            RoundedRectangle(cornerRadius: 6)
                .stroke(isArmed ? Color.red.opacity(0.5) : Color.secondary.opacity(0.18), lineWidth: 1)
        )
    }

    // MARK: - Pin Mismatch Sheets & Alerts

    private struct IdentifiableKdfMismatch: Identifiable {
        let id = "kdf"
        let info: KdfMismatchInfo
    }

    private struct IdentifiableEkMismatch: Identifiable {
        let id = "ek"
        let info: EkMismatchInfo
    }

    private var kdfMismatchBinding: Binding<IdentifiableKdfMismatch?> {
        Binding(
            get: { model.kdfMismatch.map { IdentifiableKdfMismatch(info: $0) } },
            set: { if $0 == nil { model.cancelKdfMismatch() } }
        )
    }

    private var ekMismatchBinding: Binding<IdentifiableEkMismatch?> {
        Binding(
            get: { model.ekMismatch.map { IdentifiableEkMismatch(info: $0) } },
            set: { if $0 == nil { model.cancelEkMismatch() } }
        )
    }

    private func kdfMismatchSheet(_ wrapped: IdentifiableKdfMismatch) -> some View {
        let info = wrapped.info
        return VStack(alignment: .leading, spacing: 12) {
            Label("Host KDF parameters changed", systemImage: "exclamationmark.triangle.fill")
                .font(.headline)
                .foregroundStyle(.orange)
            Text(verbatim: "Expected after running pvault passwd on \(model.hostLabel), otherwise indicates an unexpected host change.")
                .font(.caption)
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: "Pinned: \(DisplayEscaping.visible(info.pinned))")
                Text(verbatim: "Observed: \(DisplayEscaping.visible(info.observedPin))")
            }
            .font(.caption.monospaced())
            if info.isDowngrade {
                Text("Warning: KDF downgraded from paranoid (2) to vault (1).")
                    .font(.caption.bold())
                    .foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button("Cancel") { model.cancelKdfMismatch() }
                Button("Trust & Retry") { model.trustKdfMismatchAndRetry() }
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 460)
    }

    private func ekMismatchSheet(_ wrapped: IdentifiableEkMismatch) -> some View {
        let info = wrapped.info
        return VStack(alignment: .leading, spacing: 12) {
            Label("Vault public key fingerprint changed", systemImage: "exclamationmark.shield.fill")
                .font(.headline)
                .foregroundStyle(.red)
            Text(verbatim: "The ML-KEM-1024 public key on \(model.hostLabel) does not match the pinned fingerprint. Only trust this if you intentionally re-initialized or restored a different vault.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: "Pinned:   \(EkFingerprintFormat.dashed(info.pinned))")
                Text(verbatim: "Observed: \(EkFingerprintFormat.dashed(info.observed))")
            }
            .font(.caption.monospaced())
            .textSelection(.enabled)
            HStack {
                Spacer()
                Button("Cancel") { model.cancelEkMismatch() }
                Button("Trust & Retry") { model.trustEkMismatchAndRetry() }
                    .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 480)
    }

    private var inboxConfirmTitle: String {
        guard let item = model.pendingInboxConfirmation else { return "Accept Inbox Secret?" }
        return item.status == .overwrites ? "Overwrite Existing Secret?" : "Accept External Inbox Secret?"
    }

    private func inboxConfirmMessage(for item: CtlInboxEntryView) -> String {
        let name = DisplayEscaping.visible(item.name ?? item.id)
        let origin = model.isFromThisMac(item) ? "dropped from this Mac" : "from an external or unverified source"
        if item.status == .overwrites {
            let older = item.olderThanExisting ? " Warning: its creation timestamp is OLDER than the current secret." : ""
            return "Overwrite \"\(name)\" with pending inbox entry \(DisplayEscaping.visible(item.id)) (\(origin))?\(older)"
        }
        return "Import new secret \"\(name)\" from inbox entry \(DisplayEscaping.visible(item.id)) (\(origin))?"
    }

    private static func relativeTime(unix: UInt64) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(unix))
        let fmt = RelativeDateTimeFormatter()
        fmt.unitsStyle = .abbreviated
        return fmt.localizedString(for: date, relativeTo: Date())
    }
}

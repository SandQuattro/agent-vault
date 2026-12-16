import SwiftUI

struct SettingsView: View {
    @ObservedObject var model: AppModel
    @ObservedObject var settings: AppSettings
    @ObservedObject var engine: EngineController
    @ObservedObject var cache: PasswordCache

    @State private var showResetConfirm = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Connection")
                    .font(.headline)

                VStack(alignment: .leading, spacing: 8) {
                    labeledField(
                        title: "SSH target",
                        placeholder: "me@devbox",
                        text: $settings.sshTarget,
                        isValid: Validation.isValidSSHTarget(settings.sshTarget),
                        hint: "Non-empty SSH host/alias, no leading '-' or spaces."
                    )

                    labeledField(
                        title: "Remote pvault binary",
                        placeholder: "pvault",
                        text: $settings.remoteBin,
                        isValid: Validation.isValidRemoteBin(settings.remoteBin),
                        hint: "Allowed characters: A-Z, a-z, 0-9, _ . / ~ + -"
                    )

                    labeledField(
                        title: "Approver name",
                        placeholder: "macbook",
                        text: $settings.approverName,
                        isValid: Validation.isValidApproverName(settings.approverName),
                        hint: "Must match ^[a-z0-9][a-z0-9_-]{0,63}$"
                    )
                }

                Divider()

                Text("Security & Startup")
                    .font(.headline)

                Toggle("Require Touch ID (approve, vault control, secrets, audit and rules)", isOn: $settings.requireTouchID)
                Text("Approve, Unlock, +TTL, managing or dropping secrets, reading or verifying the audit log, and reading, previewing and signing rules need Touch ID. Deny, Lock and Status never do. Never falls back to the account password. Turning it off wipes the cached and saved vault password.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                Toggle("Remember vault password in Keychain for Touch ID", isOn: $settings.rememberPasswordWithTouchID)
                    .disabled(!settings.requireTouchID)
                Text("After a successful unlock in this app, saves the vault password for the current host in this Mac's local Login Keychain (never iCloud) so future Unlock, +TTL, Secrets, Audit and Rules actions only need Touch ID. CLI tools and agents on the host still ask for the password as usual. Turning this off deletes all saved vault passwords.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                if cache.hasSavedKeychainPassword || cache.isWarm {
                    HStack(spacing: 8) {
                        Button("Forget Saved Password") {
                            cache.wipe(.forgetPassword)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        Text(verbatim: cache.hasSavedKeychainPassword ? "Saved for this host (Touch ID)" : "Cached in memory")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                HStack(spacing: 8) {
                    Button("Forget host pins") {
                        settings.forgetAllHostPins()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!settings.hasAnyHostPinsOrReceipts)

                    let pinCount = settings.pinnedHostCount
                    Text(verbatim: pinCount == 1 ? "1 host pinned" : "\(pinCount) hosts pinned")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Text("Each host keeps independent KDF and vault public-key pins (plus local Sealed Inbox drop receipts), saved on first authenticated use; you are asked before new values are trusted.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                Toggle("Launch at Login", isOn: $settings.launchAtLogin)
                if let err = settings.launchAtLoginError {
                    Text(verbatim: err)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                } else if let warning = settings.ephemeralBundleWarning {
                    Text(verbatim: warning)
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Divider()

                Text("Notifications")
                    .font(.headline)

                Text(verbatim: model.notificationStatus)
                    .font(.caption)
                    .foregroundStyle(.secondary)

                HStack(spacing: 8) {
                    Button("Test Toast") {
                        model.sendTestNotification()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button("Request Permission") {
                        model.requestNotificationPermission()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button("System Settings\u{2026}") {
                        model.openSystemNotificationSettings()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }

                Divider()

                Text("Approver Key")
                    .font(.headline)

                if let fp = model.currentFingerprint, !fp.isEmpty {
                    Text(verbatim: fp)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }

                HStack(spacing: 8) {
                    Button("Copy Public Key (.ppk)") {
                        if let ppk = model.currentPublicKeyPPK {
                            model.copyToPasteboard(ppk, label: "Copied .ppk")
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(model.currentPublicKeyPPK == nil)

                    Button("Reset Key\u{2026}", role: .destructive) {
                        showResetConfirm = true
                    }
                    .buttonStyle(.bordered)
                }
                .alert("Reset Approver Key?", isPresented: $showResetConfirm) {
                    Button("Cancel", role: .cancel) {}
                    Button("Reset Key", role: .destructive) {
                        model.resetKey()
                    }
                } message: {
                    Text("The existing key will be deleted from Keychain and a new one generated. The server registration stops working until you register the new public key.")
                }

                Divider()

                HStack {
                    Text("Diagnostics")
                        .font(.headline)
                    Spacer()
                    Button("Copy Log") {
                        let joined = engine.stderrTail.joined(separator: "\n")
                        model.copyToPasteboard(joined, label: "Copied diagnostics")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(engine.stderrTail.isEmpty)
                }

                if engine.stderrTail.isEmpty {
                    Text("No diagnostic output.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ScrollView {
                        Text(verbatim: engine.stderrTail.joined(separator: "\n"))
                            .font(.system(size: 10, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(6)
                    }
                    .frame(height: 120)
                    .background(Color(nsColor: .textBackgroundColor))
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                }
            }
            .padding(12)
        }
    }

    @ViewBuilder
    private func labeledField(
        title: String,
        placeholder: String,
        text: Binding<String>,
        isValid: Bool,
        hint: String
    ) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: title)
                .font(.caption)
                .foregroundStyle(.secondary)
            TextField(placeholder, text: text)
                .textFieldStyle(.roundedBorder)
                .font(.body.monospaced())
            if !isValid {
                Text(verbatim: hint)
                    .font(.caption2)
                    .foregroundStyle(.orange)
            }
        }
    }
}

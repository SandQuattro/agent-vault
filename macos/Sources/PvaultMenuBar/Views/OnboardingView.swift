import SwiftUI

struct OnboardingView: View {
    @ObservedObject var model: AppModel
    @ObservedObject var settings: AppSettings

    private var isNameValid: Bool {
        Validation.isValidApproverName(settings.approverName)
    }

    private func registrationSnippet(name: String, ppk: String) -> String {
        """
        pvault approver add \(name) --pubkey - <<'EOF'
        \(ppk)
        EOF
        """
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Approver Key Setup")
                    .font(.headline)

                if !settings.isEngineConfigValid {
                    HStack {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        Text("Configure SSH settings")
                            .font(.subheadline)
                        Spacer()
                        Button("Open Settings") {
                            model.activeTab = .settings
                        }
                        .buttonStyle(.bordered)
                    }
                    .padding(8)
                    .background(Color.orange.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                }

                switch model.keyState {
                case .loading:
                    ProgressView("Loading approver key from Keychain\u{2026}")

                case .keychainLocked:
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Login Keychain is locked. Unlock your Mac or click Retry.")
                            .font(.subheadline)
                        Button("Retry") {
                            model.retryKeyLoad()
                        }
                        .buttonStyle(.borderedProminent)
                    }

                case .keyError(let status):
                    VStack(alignment: .leading, spacing: 8) {
                        Text(verbatim: "Keychain error \(status)")
                            .font(.subheadline)
                            .foregroundStyle(.red)
                        Text("The existing key was not overwritten. Click Retry to unlock or grant Keychain access.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Button("Retry") {
                            model.retryKeyLoad()
                        }
                        .buttonStyle(.borderedProminent)
                    }

                case .helperError(let msg):
                    VStack(alignment: .leading, spacing: 8) {
                        Text(verbatim: msg)
                            .font(.caption.monospaced())
                            .foregroundStyle(.red)
                        Button("Retry") {
                            model.retryKeyLoad()
                        }
                        .buttonStyle(.bordered)
                    }

                case .ready(let ppk, let fingerprint):
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Fingerprint")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(verbatim: fingerprint.isEmpty ? "(unavailable)" : fingerprint)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)

                        HStack {
                            Text("Public Key (.ppk)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button("Copy Public Key") {
                                model.copyToPasteboard(ppk, label: "Copied .ppk")
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        ScrollView(.horizontal) {
                            Text(verbatim: ppk)
                                .font(.system(size: 10, design: .monospaced))
                                .textSelection(.enabled)
                                .padding(6)
                        }
                        .frame(maxHeight: 110)
                        .background(Color(nsColor: .textBackgroundColor))
                        .clipShape(RoundedRectangle(cornerRadius: 6))

                        Divider()

                        Text("Register on your daemon host:")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        if isNameValid {
                            let cmd = registrationSnippet(name: settings.approverName, ppk: ppk)
                            HStack {
                                Spacer()
                                Button("Copy Command") {
                                    model.copyToPasteboard(cmd, label: "Copied command")
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)
                            }
                            ScrollView(.horizontal) {
                                Text(verbatim: cmd)
                                    .font(.system(size: 10, design: .monospaced))
                                    .textSelection(.enabled)
                                    .padding(6)
                            }
                            .frame(maxHeight: 130)
                            .background(Color(nsColor: .textBackgroundColor))
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                        } else {
                            Text("Approver name is invalid. Set a valid name matching ^[a-z0-9][a-z0-9_-]{0,63}$ in Settings first.")
                                .font(.caption)
                                .foregroundStyle(.red)
                        }

                        Divider()

                        Text("Quick Host Commands")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)

                        quickCopyRow(
                            title: "Add ~/.pvault/bin to PATH",
                            command: "pvault shell-hook install",
                            copiedLabel: "Copied shell-hook command"
                        )
                        quickCopyRow(
                            title: "Launch agent with shims",
                            command: "pvault agent-launch -- claude",
                            copiedLabel: "Copied agent-launch command"
                        )
                    }
                }
            }
            .padding(12)
        }
    }

    @ViewBuilder
    private func quickCopyRow(title: String, command: String, copiedLabel: String) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: title)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Text(verbatim: command)
                    .font(.system(size: 11, design: .monospaced))
                    .textSelection(.enabled)
                    .lineLimit(1)
            }
            Spacer()
            Button("Copy") {
                model.copyToPasteboard(command, label: copiedLabel)
            }
            .buttonStyle(.bordered)
            .controlSize(.mini)
        }
        .padding(6)
        .background(Color(nsColor: .textBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 6))
    }
}

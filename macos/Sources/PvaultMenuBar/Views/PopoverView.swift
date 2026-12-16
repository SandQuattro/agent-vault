import AppKit
import SwiftUI

struct PopoverView: View {
    @ObservedObject var model: AppModel
    @ObservedObject var settings: AppSettings
    @ObservedObject var engine: EngineController

    init(model: AppModel) {
        self.model = model
        self.settings = model.settings
        self.engine = model.engine
    }

    var body: some View {
        VStack(spacing: 0) {
            statusBar
            Divider()

            VaultControlSection(
                model: model.vaultControl,
                cache: model.passwordCache,
                engine: model.engine,
                canControl: model.canOpenPolicyEditor
            )
            Divider()

            Picker("", selection: $model.activeTab) {
                Text("Approvals").tag(PopoverTab.approvals)
                Text("Onboarding").tag(PopoverTab.onboarding)
                Text("Settings").tag(PopoverTab.settings)
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, 12)
            .padding(.vertical, 8)

            if let copied = model.copiedBanner {
                Text(verbatim: copied)
                    .font(.caption)
                    .foregroundStyle(model.copiedBannerIsError ? .red : .green)
                    .padding(.bottom, 4)
            }

            Divider()

            Group {
                switch model.activeTab {
                case .approvals:
                    approvalsTab
                case .onboarding:
                    OnboardingView(model: model, settings: settings)
                case .settings:
                    SettingsView(model: model, settings: settings, engine: engine, cache: model.passwordCache)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()

            HStack {
                if let info = engine.approver {
                    let scope = info.tools.isEmpty ? "*" : info.tools.joined(separator: ",")
                    let modeTag = info.notifyOnly ? "notify-only" : "approve"
                    Text(verbatim: "\(info.name) \u{00B7} \(modeTag) \u{00B7} tools: \(scope)")
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
                Button("Rules\u{2026}") {
                    model.openPolicyEditor(promote: nil)
                }
                .buttonStyle(.borderless)
                .font(.caption)
                .disabled(!model.canOpenPolicyEditor)
                .help("Edit tool rules of the vault policy on the SSH host")
                Button("Secrets\u{2026}") {
                    model.openSecrets()
                }
                .buttonStyle(.borderless)
                .font(.caption)
                .disabled(!model.canOpenPolicyEditor)
                .help("Write-only secrets manager and Sealed Inbox on the SSH host")
                Button("Audit\u{2026}") {
                    model.openAudit()
                }
                .buttonStyle(.borderless)
                .font(.caption)
                .disabled(!model.canOpenPolicyEditor)
                .help("Read and verify the vault audit log on the SSH host")
                Button("Quit") {
                    NSApp.terminate(nil)
                }
                .buttonStyle(.borderless)
                .font(.caption)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
        }
        .frame(width: 460, height: 620)
    }

    private var statusBar: some View {
        HStack(alignment: .center, spacing: 8) {
            Circle()
                .fill(statusColor)
                .frame(width: 8, height: 8)

            VStack(alignment: .leading, spacing: 2) {
                let targetText = settings.sshTarget.isEmpty ? "SSH not configured" : settings.sshTarget
                Text(verbatim: targetText)
                    .font(.subheadline.weight(.medium).monospaced())
                    .lineLimit(1)

                Text(verbatim: statusSummary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            Spacer()

            Button("Reconnect") {
                if case .ready = model.keyState {
                    if engine.isProcessRunning {
                        engine.reconnect()
                    } else {
                        engine.resetBackoff()
                        model.loadKeyAndStartEngine(userInteractionAllowed: false, openOnboardingIfNew: false)
                    }
                } else {
                    model.retryKeyLoad()
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(!settings.isEngineConfigValid && model.keyState != .keychainLocked)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private var approvalsTab: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    keyStatusBanner

                    if !settings.isEngineConfigValid {
                        HStack {
                            Image(systemName: "gearshape")
                                .foregroundStyle(.orange)
                            Text("Configure SSH settings")
                                .font(.subheadline)
                            Spacer()
                            Button("Settings") {
                                model.activeTab = .settings
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        .padding(8)
                        .background(Color.orange.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                    }

                    if let actionErr = engine.lastActionError {
                        Text(verbatim: actionErr)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .padding(6)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.red.opacity(0.1))
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                    }

                    if engine.sortedPending.isEmpty {
                        VStack(spacing: 6) {
                            Image(systemName: "checkmark.shield")
                                .font(.title2)
                                .foregroundStyle(.secondary)
                            Text("No pending approvals")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 28)
                    } else {
                        ForEach(engine.sortedPending) { view in
                            ApprovalCard(
                                view: view,
                                notifyOnly: engine.approver?.notifyOnly ?? false,
                                isEngineReady: engine.isReady,
                                isInFlight: engine.inFlightIds.contains(view.id),
                                isHighlighted: model.focusedApprovalId == view.id,
                                touchIDError: model.touchIDErrorByApprovalId[view.id],
                                canEditRules: model.canOpenPolicyEditor,
                                onApprove: { model.approve(view: view) },
                                onDeny: { model.deny(id: view.id) },
                                onEditRule: { model.openPolicyEditor(promote: PromoteRequest(view: view)) }
                            )
                            .id(view.id)
                        }
                    }

                    if !engine.history.isEmpty {
                        Divider()
                            .padding(.top, 4)
                        Text("Recent History")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)

                        VStack(alignment: .leading, spacing: 4) {
                            ForEach(engine.history) { item in
                                historyRow(item)
                            }
                        }
                    }
                }
                .padding(12)
            }
            .onChange(of: model.focusedApprovalId) { targetId in
                if let targetId {
                    withAnimation {
                        proxy.scrollTo(targetId, anchor: .top)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var keyStatusBanner: some View {
        switch model.keyState {
        case .loading, .ready:
            EmptyView()
        case .keychainLocked:
            HStack {
                Text("Keychain locked or access required \u{2014} unlock your Mac or click Retry")
                    .font(.caption)
                Spacer()
                Button("Retry") {
                    model.retryKeyLoad()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(8)
            .background(Color.orange.opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 6))

        case .keyError(let status):
            HStack {
                Text(verbatim: "Keychain error \(status)")
                    .font(.caption)
                    .foregroundStyle(.red)
                Spacer()
                Button("Retry") {
                    model.retryKeyLoad()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(8)
            .background(Color.red.opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 6))

        case .helperError(let msg):
            HStack {
                Text(verbatim: msg)
                    .font(.caption)
                    .foregroundStyle(.red)
                Spacer()
                Button("Retry") {
                    model.retryKeyLoad()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(8)
            .background(Color.red.opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 6))
        }
    }

    @ViewBuilder
    private func historyRow(_ item: ResolvedRecord) -> some View {
        let toolPart = item.tool.map { "\($0) " } ?? ""
        let byPart = item.resolvedBy.map { " by \($0)" } ?? ""
        let line = "\(toolPart)\(item.approvalId) \u{00B7} \(item.outcome.rawValue)\(byPart)"
        HStack(spacing: 6) {
            Circle()
                .fill(outcomeColor(item.outcome))
                .frame(width: 6, height: 6)
            Text(verbatim: line)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Spacer()
        }
    }

    private func outcomeColor(_ outcome: ApprovalOutcome) -> Color {
        switch outcome {
        case .approved: return .green
        case .denied: return .red
        case .timeout: return .orange
        case .cancelled: return .gray
        }
    }

    private var statusColor: Color {
        guard case .ready = model.keyState, settings.isEngineConfigValid else {
            return .gray
        }
        switch engine.state {
        case .ready:
            return engine.pending.isEmpty ? .green : .orange
        case .connecting, .locked, .none:
            return .gray
        case .disconnected, .authFailed:
            return .red
        }
    }

    private var statusSummary: String {
        switch model.keyState {
        case .loading:
            return "Loading key\u{2026}"
        case .keychainLocked:
            return "Keychain locked"
        case .keyError(let status):
            return "Keychain error \(status)"
        case .helperError(let msg):
            return msg
        case .ready:
            break
        }

        if !settings.isEngineConfigValid {
            return "Configure SSH settings"
        }

        switch engine.state {
        case .none:
            return "Idle"
        case .connecting:
            return "Connecting\u{2026}"
        case .locked:
            return "Vault locked"
        case .ready(_, let stateTTL):
            let ttl = engine.status?.ttl ?? stateTTL
            let locked = engine.status?.locked ?? false
            if locked {
                return "Vault locked"
            }
            if let ttl {
                return "Ready \u{00B7} unlocked (TTL \(TTLFormat.short(ttl)))"
            }
            return "Ready \u{00B7} unlocked"
        case .disconnected(let reason, let retry):
            return "Disconnected: \(reason) (retry in \(retry)s)"
        case .authFailed(let reason, let retry):
            return "Auth failed: \(reason) (retry in \(retry)s)"
        }
    }
}

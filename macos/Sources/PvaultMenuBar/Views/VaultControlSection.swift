import SwiftUI

/// The popover Vault strip: status, Unlock… / +TTL / Lock, Details and the cached-password
/// line. Every dynamic string comes from `VaultControlModel` already escaped and is shown
/// with `Text(verbatim:)`.
struct VaultControlSection: View {
    @ObservedObject var model: VaultControlModel
    @ObservedObject var cache: PasswordCache
    /// Observed so the live approver-stream status (`displayedLocked`, TTL) re-renders.
    @ObservedObject var engine: EngineController
    let canControl: Bool

    @State private var showDetails = false

    private var isIdle: Bool {
        model.phase == .idle
    }

    /// Unlock and +TTL may preempt a status refresh (the model stops it), not an action.
    private var canStartAction: Bool {
        model.phase == .idle || model.phase == .fetching
    }

    private var canUnlock: Bool {
        canControl && model.displayedLocked != false && canStartAction
    }

    private var canExtend: Bool {
        canControl && model.displayedLocked == false && canStartAction
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text("Vault")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Text(verbatim: model.statusLine)
                    .font(.caption.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                if !isIdle {
                    ProgressView()
                        .controlSize(.small)
                }
                Button {
                    model.userRefresh()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.borderless)
                .disabled(!canControl || !isIdle)
                .help("Refresh vault status")
            }

            HStack(spacing: 8) {
                Menu("Unlock\u{2026}") {
                    Button("15 min") {
                        model.requestUnlock(ttlSecs: 900)
                    }
                    Button("1 hour") {
                        model.requestUnlock(ttlSecs: 3600)
                    }
                    Button("8 hours") {
                        model.requestUnlock(ttlSecs: 28800)
                    }
                }
                .fixedSize()
                .controlSize(.small)
                .disabled(!canUnlock)
                .help("Unlock the vault on the SSH host (sends a derived key through the host relay)")

                Menu("+TTL") {
                    Button("Keep unlocked 15 min") {
                        model.requestExtend(ttlSecs: 900)
                    }
                    Button("Keep unlocked 1 hour") {
                        model.requestExtend(ttlSecs: 3600)
                    }
                    Button("Keep unlocked 8 hours") {
                        model.requestExtend(ttlSecs: 28800)
                    }
                }
                .fixedSize()
                .controlSize(.small)
                .disabled(!canExtend)
                .help("Set how long the vault stays unlocked (clamped by the host cap)")

                Button("Lock") {
                    model.requestLock()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(!canControl)
                .help("Lock the vault on the SSH host")

                Spacer()
            }

            DisclosureGroup(isExpanded: $showDetails) {
                VStack(alignment: .leading, spacing: 2) {
                    if model.detailLines.isEmpty {
                        Text("No status yet")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(Array(model.detailLines.enumerated()), id: \.offset) { _, line in
                            Text(verbatim: line)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            } label: {
                Text("Details")
                    .font(.caption)
            }

            if cache.isWarm {
                TimelineView(.periodic(from: Date(), by: 30)) { context in
                    HStack(spacing: 6) {
                        if let line = model.cacheLine(now: context.date) {
                            Text(verbatim: line)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Button("Forget") {
                            model.forgetPassword()
                        }
                        .buttonStyle(.borderless)
                        .font(.caption)
                        .help("Wipe the cached vault password from this Mac")
                        Spacer()
                    }
                }
            }

            if let error = model.errorMessage {
                Text(verbatim: error)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if let notice = model.notice {
                Text(verbatim: notice)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
    }
}

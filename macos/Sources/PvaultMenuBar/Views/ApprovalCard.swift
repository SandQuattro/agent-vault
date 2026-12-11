import SwiftUI

struct ApprovalCard: View {
    let view: ApprovalView
    let notifyOnly: Bool
    let isEngineReady: Bool
    let isInFlight: Bool
    let isHighlighted: Bool
    let touchIDError: String?
    /// The Rules window can be opened (valid SSH target and remote binary).
    let canEditRules: Bool
    let onApprove: () -> Void
    let onDeny: () -> Void
    /// "Edit Rule…": opens the Rules window with this approval pre-filled. It never
    /// approves or denies the request.
    let onEditRule: () -> Void

    private var truncated: Bool {
        view.isDaemonTruncated
    }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1.0)) { context in
            let nowUnix = UInt64(max(0, context.date.timeIntervalSince1970))
            let remaining = view.deadlineUnix > nowUnix ? view.deadlineUnix - nowUnix : 0

            VStack(alignment: .leading, spacing: 8) {
                headerRow(remainingSecs: remaining)

                Divider()

                VStack(alignment: .leading, spacing: 4) {
                    fieldRow(label: "exec", value: view.exec)
                    fieldRow(label: "rule", value: view.matchedRule)

                    if view.argv.isEmpty {
                        HStack(alignment: .top, spacing: 6) {
                            Text("argv")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .frame(width: 78, alignment: .trailing)
                            Text("(none)")
                                .font(.caption.monospaced())
                                .italic()
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        ForEach(Array(view.argv.enumerated()), id: \.offset) { idx, token in
                            HStack(alignment: .top, spacing: 6) {
                                Text(verbatim: "argv[\(idx)]")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .frame(width: 78, alignment: .trailing)
                                if token.isEmpty {
                                    Text("(empty)")
                                        .font(.caption.monospaced())
                                        .italic()
                                        .foregroundStyle(.secondary)
                                } else {
                                    Text(verbatim: token)
                                        .font(.caption.monospaced())
                                        .textSelection(.enabled)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                            }
                        }
                    }

                    fieldRow(label: "cwd", value: view.cwd)
                    fieldRow(label: "workspace", value: view.workspace)
                    fieldRow(label: "socket", value: view.socket)
                    fieldRow(label: "peer", value: peerDescription)

                    if !view.envSecrets.isEmpty {
                        ForEach(Array(view.envSecrets.enumerated()), id: \.offset) { _, ref in
                            fieldRow(
                                label: "env",
                                value: "\(ref.variable)=secret:\(ref.secret)"
                            )
                        }
                    }

                    if !view.configDigests.isEmpty {
                        ForEach(Array(view.configDigests.enumerated()), id: \.offset) { _, cfg in
                            configDigestRow(cfg)
                        }
                    }
                }

                if truncated {
                    let note = "Details truncated by daemon \u{2014} approve locally with pvault approve \(view.id) if trusted, otherwise Deny"
                    Text(verbatim: note)
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.orange.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                }

                if let touchIDError {
                    Text(verbatim: touchIDError)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if !notifyOnly {
                    HStack(spacing: 8) {
                        Button(action: onApprove) {
                            Text("Approve")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.green)
                        .disabled(truncated || isInFlight || !isEngineReady)

                        Button(role: .destructive, action: onDeny) {
                            Text("Deny")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .disabled(isInFlight || !isEngineReady)
                    }
                    .padding(.top, 2)
                }

                HStack(spacing: 8) {
                    if notifyOnly {
                        Text("Notify-only session")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Edit Rule\u{2026}", action: onEditRule)
                        .buttonStyle(.borderless)
                        .font(.caption)
                        .disabled(!canEditRules)
                        .help("Turn this request into a tool rule in the Rules window (nothing is signed until Review & Sign)")
                }
            }
            .padding(10)
            .background(
                RoundedRectangle(cornerRadius: 8)
                    .fill(Color(nsColor: .controlBackgroundColor))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8)
                    .stroke(isHighlighted ? Color.orange : Color.secondary.opacity(0.25), lineWidth: isHighlighted ? 2 : 1)
            )
        }
    }

    @ViewBuilder
    private func headerRow(remainingSecs: UInt64) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(verbatim: view.tool)
                .font(.headline.monospaced())
            Text(verbatim: view.id)
                .font(.caption.monospaced())
                .padding(.horizontal, 5)
                .padding(.vertical, 2)
                .background(Color.secondary.opacity(0.15))
                .clipShape(RoundedRectangle(cornerRadius: 4))
            Spacer()
            let countdown = remainingSecs > 0 ? "\(remainingSecs)s left" : "Expiring"
            Text(verbatim: countdown)
                .font(.caption.monospacedDigit())
                .foregroundStyle(remainingSecs <= 15 ? .red : .secondary)
        }
    }

    @ViewBuilder
    private func fieldRow(label: String, value: String) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text(verbatim: label)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .frame(width: 78, alignment: .trailing)
            Text(verbatim: value)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    @ViewBuilder
    private func configDigestRow(_ cfg: ConfigDigestView) -> some View {
        let digestPrefix: String = {
            if let digest = cfg.digest {
                return String(digest.prefix(16))
            }
            return "absent"
        }()

        HStack(alignment: .top, spacing: 6) {
            Text("config")
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .frame(width: 78, alignment: .trailing)
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(verbatim: "\(cfg.path)  \(digestPrefix)")
                    .font(.caption.monospaced())
                    .textSelection(.enabled)
                if cfg.changedSinceLastApproval {
                    Text("CHANGED")
                        .font(.caption2.bold().monospaced())
                        .foregroundStyle(.white)
                        .padding(.horizontal, 4)
                        .padding(.vertical, 1)
                        .background(Color.red)
                        .clipShape(RoundedRectangle(cornerRadius: 3))
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var peerDescription: String {
        var parts = ["uid=\(view.peer.uid)"]
        if let pid = view.peer.pid {
            parts.append("pid=\(pid)")
        }
        if let exe = view.peer.exe {
            parts.append("exe=\(exe)")
        }
        return parts.joined(separator: " ")
    }
}

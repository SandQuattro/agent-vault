import SwiftUI

/// Review & Sign: the daemon-rendered diff, warnings, the new version and the approval
/// cancellation notice. Sign is disabled 300 s after `ready` or once the session ended.
struct PolicyReviewSheet: View {
    @ObservedObject var model: PolicyEditorModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header

            switch model.state {
            case .previewing:
                progress(label: "Preparing the preview on the host\u{2026}")
            case .committing:
                progress(label: "Signing on the host\u{2026}")
            default:
                previewContent
            }

            if let error = model.errorMessage {
                // Already escaped by the model.
                Label {
                    Text(verbatim: error)
                        .fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: "xmark.octagon.fill")
                }
                .font(.callout)
                .foregroundStyle(.red)
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 6))
            }

            Label {
                Text(verbatim: cancellationNotice)
                    .fixedSize(horizontal: false, vertical: true)
            } icon: {
                Image(systemName: "exclamationmark.triangle.fill")
            }
            .font(.callout)
            .foregroundStyle(.orange)

            footer
        }
        .padding(20)
        .frame(minWidth: 720, idealWidth: 820, maxWidth: .infinity, minHeight: 520, idealHeight: 640, maxHeight: .infinity)
    }

    /// Names every promoted approval the changes include (ids escaped).
    private var cancellationNotice: String {
        var notice = "Signing cancels all pending approvals (\(model.pendingApprovalCount) visible here); agents must retry."
        for id in model.promotedApprovalIdsInChanges {
            notice += " This includes approval " + DisplayEscaping.visible(id) + "."
        }
        return notice
    }

    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Review & Sign")
                .font(.title3.weight(.semibold))
            Text(verbatim: "Host " + model.hostLabel)
                .font(.subheadline.monospaced())
                .foregroundStyle(.secondary)
        }
    }

    private func progress(label: String) -> some View {
        HStack(spacing: 8) {
            ProgressView()
                .controlSize(.small)
            Text(verbatim: label)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder
    private var previewContent: some View {
        if let preview = model.preview {
            HStack(spacing: 16) {
                Text(verbatim: "New version v\(preview.version)")
                    .font(.headline)
                Text(verbatim: "baseline " + DisplayEscaping.visible(preview.baseline))
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                Text(verbatim: "digest " + DisplayEscaping.visible(String(preview.digest.prefix(16))) + "\u{2026}")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }

            Text("Changes (rendered by the daemon)")
                .font(.subheadline.weight(.semibold))

            ScrollView([.vertical, .horizontal]) {
                LazyVStack(alignment: .leading, spacing: 1) {
                    if preview.diff.isEmpty {
                        Text("No line changes.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    ForEach(Array(preview.diff.enumerated()), id: \.offset) { _, line in
                        Text(verbatim: DisplayEscaping.visibleDiff(line))
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(Self.diffColor(line))
                            .fixedSize(horizontal: true, vertical: false)
                    }
                }
                .padding(8)
                .textSelection(.enabled)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 6))

            if !preview.warnings.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Warnings")
                        .font(.subheadline.weight(.semibold))
                    ForEach(Array(preview.warnings.enumerated()), id: \.offset) { _, warning in
                        FormWarning(message: DisplayEscaping.visible(warning))
                    }
                }
            }
        } else {
            Text("No preview is available. Re-run the preview to start a new session.")
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var footer: some View {
        TimelineView(.periodic(from: Date(), by: 1)) { context in
            HStack(spacing: 10) {
                sessionStatus(at: context.date)
                Spacer()
                Button("Cancel") {
                    model.cancelReview()
                }
                .keyboardShortcut(.cancelAction)
                .disabled(model.state == .committing)

                Button("Re-run preview") {
                    model.rerunPreview()
                }
                .disabled(model.state == .committing)

                Button("Sign") {
                    model.sign()
                }
                .disabled(model.signDisabled)
            }
        }
    }

    @ViewBuilder
    private func sessionStatus(at date: Date) -> some View {
        if model.sessionExpired {
            Text("The signing session expired; re-run the preview.")
                .font(.caption)
                .foregroundStyle(.red)
        } else if model.state == .reviewing, let readyAt = model.readyAt {
            let remaining = Int(PolicyEditorModel.sessionMaxSecs - date.timeIntervalSince(readyAt))
            if remaining > 0 {
                let touch = model.settings.requireTouchID ? " (Touch ID required)" : ""
                Text(verbatim: "Sign available for " + Self.formatRemaining(remaining) + touch)
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            } else {
                Text("The signing session expired; re-run the preview.")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        }
    }

    static func formatRemaining(_ secs: Int) -> String {
        let m = secs / 60
        let s = secs % 60
        return s < 10 ? "\(m):0\(s)" : "\(m):\(s)"
    }

    static func diffColor(_ line: String) -> Color {
        guard let first = line.utf8.first else { return .primary }
        switch first {
        case UInt8(ascii: "+"):
            return .green
        case UInt8(ascii: "-"):
            return .red
        case UInt8(ascii: "@"):
            return .secondary
        default:
            return .primary
        }
    }
}

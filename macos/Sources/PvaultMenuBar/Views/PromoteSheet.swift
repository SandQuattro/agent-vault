import SwiftUI

/// "Edit Rule…" from an approval card: turns the request's leading subcommand tokens into
/// an allow / approve / deny prefix of the tool's draft.
///
/// Staging only changes the draft. Nothing is signed or sent to the daemon until the
/// normal Review & Sign flow, and the pending approval is never approved or denied here.
///
/// Rendering rule: request strings go through `DisplayEscaping.visible` into
/// `Text(verbatim:)`; `promoteVerdict` is already escaped by the model.
struct PromoteSheet: View {
    @ObservedObject var model: PolicyEditorModel
    let request: PromoteRequest

    @State private var length: Int
    @State private var target: PromoteTarget = .deny
    @State private var removeApproveRule = false

    init(model: PolicyEditorModel, request: PromoteRequest) {
        self.model = model
        self.request = request
        _length = State(initialValue: PromotePlanner.defaultLength(PromotePlanner.leadingPath(request.argv)))
    }

    private var path: [String] {
        PromotePlanner.leadingPath(request.argv)
    }

    private var range: ClosedRange<Int>? {
        PromotePlanner.stepperRange(path)
    }

    private var prefix: [String] {
        guard let range else { return [] }
        let n = min(max(length, range.lowerBound), range.upperBound)
        return Array(path.prefix(n))
    }

    /// The selected tokens, each escaped and quoted (a token may contain spaces).
    private var prefixDisplay: String {
        let quoted: [String] = prefix.map { (token: String) -> String in
            "\u{201C}" + DisplayEscaping.visible(token) + "\u{201D}"
        }
        return "Prefix: " + quoted.joined(separator: " ")
    }

    private var block: PromoteBlock? {
        PromotePlanner.block(
            request: request,
            tool: model.promoteToolView,
            prefix: prefix,
            effective: model.promoteEffectiveRules
        )
    }

    private var approveMatch: ApproveRuleMatch {
        guard let tool = model.promoteToolView,
              let rules = model.currentRules(for: tool.name)
        else {
            return .none
        }
        return PromotePlanner.ownApproveRuleMatch(matchedRule: request.matchedRule, draft: rules)
    }

    private var isRemovable: Bool {
        if case .removable = approveMatch {
            return true
        }
        return false
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header

            Divider()

            requestDetails

            if let range {
                prefixControls(range: range)
            }

            VStack(alignment: .leading, spacing: 4) {
                Picker("Add the prefix to", selection: $target) {
                    ForEach(PromoteTarget.allCases, id: \.self) { t in
                        Text(verbatim: t.label).tag(t)
                    }
                }
                .pickerStyle(.segmented)
                Text(verbatim: "Appends to " + target.fieldName + " of the tool's draft.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if let block {
                FormWarning(message: block.displayMessage)
            }

            approveRuleSection

            if let notice = model.promoteNotice {
                Label {
                    Text(verbatim: notice)
                        .fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: "info.circle")
                }
                .font(.callout)
                .foregroundStyle(.blue)
            }

            if let verdict = model.promoteVerdict {
                // Already escaped by the model.
                Label {
                    Text(verbatim: verdict)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                } icon: {
                    Image(systemName: "checkmark.shield")
                }
                .font(.callout)
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.secondary.opacity(0.1), in: RoundedRectangle(cornerRadius: 6))
            }

            Text("Nothing is signed until you use Review & Sign. This approval stays pending; signing cancels it, so the agent must retry.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            HStack {
                Spacer()
                Button("Close") {
                    model.dismissPromote()
                }
                .keyboardShortcut(.cancelAction)

                Button("Stage") {
                    model.stagePromote(
                        length: prefix.count,
                        target: target,
                        removeApproveRule: removeApproveRule && isRemovable
                    )
                }
                .keyboardShortcut(.defaultAction)
                .disabled(block != nil || model.state != .editing)
            }
        }
        .padding(20)
        .frame(width: 600)
    }

    // MARK: - Pieces

    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Promote Approval to a Rule")
                .font(.title3.weight(.semibold))
            Text(verbatim: "Approval " + DisplayEscaping.visible(request.approvalId)
                + " \u{00B7} tool " + DisplayEscaping.visible(request.tool))
                .font(.subheadline.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
        }
    }

    private var requestDetails: some View {
        VStack(alignment: .leading, spacing: 4) {
            FixedFieldRow(label: "matched_rule", value: request.matchedRule)
            if request.argv.isEmpty {
                FixedFieldRow(label: "argv", value: "(none)")
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(request.argv.enumerated()), id: \.offset) { idx, token in
                            argvRow(index: idx, token: token)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 160)
            }
        }
    }

    private func argvRow(index: Int, token: String) -> some View {
        let selected = index < prefix.count
        return HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(verbatim: "argv[\(index)]")
                .font(.caption.weight(.semibold).monospaced())
                .foregroundStyle(.secondary)
                .frame(width: 90, alignment: .leading)
            Text(verbatim: token.isEmpty ? "(empty)" : DisplayEscaping.visible(token))
                .font(.caption.monospaced())
                .foregroundStyle(token.isEmpty ? Color.secondary : Color.primary)
                .padding(.horizontal, 4)
                .background(selected ? Color.accentColor.opacity(0.18) : Color.clear, in: RoundedRectangle(cornerRadius: 3))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func prefixControls(range: ClosedRange<Int>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Stepper(value: $length, in: range) {
                Text(verbatim: "Prefix length " + String(prefix.count) + " of " + String(range.upperBound))
            }
            Text(verbatim: prefixDisplay)
                .font(.caption.monospaced())
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    @ViewBuilder
    private var approveRuleSection: some View {
        switch approveMatch {
        case .removable:
            Toggle("Also remove this approve rule", isOn: $removeApproveRule)
                .toggleStyle(.checkbox)
        case .ambiguous:
            VStack(alignment: .leading, spacing: 2) {
                Toggle("Also remove this approve rule", isOn: .constant(false))
                    .toggleStyle(.checkbox)
                    .disabled(true)
                Text("Several entries match this approve rule, or it contains spaces or escapes; remove it manually in the tool's rules.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        case .notOwn:
            Text("The matched approve rule comes from the preset or a project manifest and cannot be removed here.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        case .approveAll:
            Text("This tool requires approval for every call (approve_all). Turn off approve_all in the tool's Settings section to change that.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        case .none:
            EmptyView()
        }
    }
}

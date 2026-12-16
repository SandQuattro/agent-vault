import SwiftUI

/// The one sheet the Audit window shows at a time, derived from the model.
enum AuditWindowSheet: String, Identifiable {
    case password
    case kdfPin

    var id: String { rawValue }
}

/// Audit window: search and pickers, Refresh / Verify Chain, banners and the entry list.
///
/// Rendering rule: dynamic strings go through `DisplayEscaping.visible` into
/// `Text(verbatim:)`. `errorMessage`, `lockedBanner` and the `AuditBanner.verify` text are
/// already escaped by the model and shown as is. Raw lines are selectable but never
/// written to the pasteboard by the app.
struct AuditWindowView: View {
    @ObservedObject var model: AuditViewerModel
    @ObservedObject var cache: PasswordCache

    /// Characters of an unparsed line shown in its collapsed label.
    private static let rawPrefixLength = 160

    var body: some View {
        VStack(spacing: 0) {
            toolbar
                .padding(.horizontal, 12)
                .padding(.vertical, 8)

            Divider()

            banners
                .padding(.horizontal, 12)
                .padding(.vertical, 6)

            Divider()

            entries
        }
        .frame(minWidth: 760, idealWidth: 1000, maxWidth: .infinity, minHeight: 480, idealHeight: 680, maxHeight: .infinity)
        .sheet(item: sheetBinding) { sheet in
            sheetContent(sheet)
                .interactiveDismissDisabled()
        }
    }

    // MARK: - Toolbar

    private var toolbar: some View {
        HStack(spacing: 10) {
            HStack(spacing: 4) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                TextField("Search", text: $model.filter.search)
                    .textFieldStyle(.roundedBorder)
                    .frame(minWidth: 140, idealWidth: 200, maxWidth: 260)
            }

            facetPicker("Event", selection: $model.filter.event, values: model.facets.events)
            facetPicker("Tool", selection: $model.filter.tool, values: model.facets.tools)
            facetPicker("Outcome", selection: $model.filter.outcome, values: model.facets.outcomes)

            Picker("Lines", selection: $model.lineCount) {
                ForEach(AuditViewerModel.lineChoices, id: \.self) { count in
                    Text(verbatim: String(count)).tag(count)
                }
            }
            .fixedSize()

            Spacer(minLength: 0)

            if model.isBusy {
                ProgressView()
                    .controlSize(.small)
            }

            Button("Refresh") {
                model.refresh()
            }
            .disabled(model.isBusy)

            Button("Verify Chain") {
                model.verifyChain()
            }
            .disabled(model.isBusy)
        }
    }

    /// "All" plus the loaded values. A selection no longer among them (after a reload)
    /// stays listed so the picker never shows a blank value.
    private func facetPicker(_ title: LocalizedStringKey, selection: Binding<String?>, values: [String]) -> some View {
        var options = values
        if let selected = selection.wrappedValue, !options.contains(selected) {
            options.append(selected)
        }
        return Picker(title, selection: selection) {
            Text("All").tag(String?.none)
            ForEach(options, id: \.self) { value in
                Text(verbatim: DisplayEscaping.visible(value)).tag(String?.some(value))
            }
        }
        .frame(maxWidth: 200)
    }

    // MARK: - Banners

    @ViewBuilder
    private var banners: some View {
        VStack(alignment: .leading, spacing: 4) {
            verifyBanner

            if let tail = model.tail {
                Label {
                    Text(verbatim: tail.countBanner)
                } icon: {
                    Image(systemName: tail.truncated ? "exclamationmark.triangle.fill" : "list.bullet")
                        .foregroundStyle(tail.truncated ? Color.orange : Color.secondary)
                }
                .font(.callout)
            }

            if let locked = model.lockedBanner {
                HStack(spacing: 8) {
                    Label {
                        Text(verbatim: locked)
                    } icon: {
                        Image(systemName: "lock.fill")
                            .foregroundStyle(.orange)
                    }
                    Button("Unlock\u{2026}") {
                        model.requestUnlock()
                    }
                }
                .font(.callout)
            }

            if let error = model.errorMessage {
                Label {
                    Text(verbatim: error)
                        .fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: "xmark.octagon.fill")
                        .foregroundStyle(.red)
                }
                .font(.callout)
                .foregroundStyle(.red)
            }

            Text(verbatim: cache.isWarm
                ? "Password cached on this Mac"
                : (cache.hasSavedKeychainPassword ? "Password saved in Login Keychain (Touch ID)" : "Password not cached"))
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder
    private var verifyBanner: some View {
        if let result = model.verify, let at = model.verifiedAt {
            let banner = AuditBanner.verify(result, at: at)
            VStack(alignment: .leading, spacing: 2) {
                Label {
                    Text(verbatim: banner.text)
                        .fixedSize(horizontal: false, vertical: true)
                } icon: {
                    Image(systemName: banner.ok ? "checkmark.seal.fill" : "xmark.seal.fill")
                }
                .foregroundStyle(banner.ok ? Color.green : Color.red)
                .font(.callout.weight(.medium))

                Text(verbatim: AuditBanner.verifyCaveat)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else {
            Label {
                Text(verbatim: AuditBanner.notVerified)
            } icon: {
                Image(systemName: "questionmark.circle")
            }
            .font(.callout)
            .foregroundStyle(.secondary)
        }
    }

    // MARK: - Entries

    private var entries: some View {
        // Filtered once per body pass (the search field re-renders on every keystroke).
        let visible = model.visibleRows
        return List(visible) { row in
            DisclosureGroup {
                Text(verbatim: DisplayEscaping.visible(row.raw))
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .fixedSize(horizontal: false, vertical: true)
            } label: {
                Text(verbatim: Self.summary(row))
                    .font(.system(.body, design: .monospaced))
                    .foregroundStyle(row.record == nil ? Color.secondary : Color.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
        }
        .overlay {
            if visible.isEmpty {
                Text(verbatim: model.rows.isEmpty ? "No entries loaded" : "No entries match the filters")
                    .foregroundStyle(.secondary)
            }
        }
    }

    /// `seq  ts  event  tool  outcome  argv` (escaped), or `unparsed  <raw prefix>`.
    private static func summary(_ row: AuditRow) -> String {
        guard let record = row.record else {
            return "unparsed  " + DisplayEscaping.visible(String(row.raw.prefix(rawPrefixLength)))
        }
        let dash = "\u{2014}"
        let fields: [String] = [
            record.seq.map { String($0) } ?? dash,
            record.ts ?? dash,
            record.event ?? dash,
            record.tool ?? dash,
            record.outcome,
            (record.argv ?? []).joined(separator: " "),
        ]
        return fields.map { DisplayEscaping.visible($0) }.joined(separator: "  ")
    }

    // MARK: - Sheets

    private var activeSheet: AuditWindowSheet? {
        if model.kdfMismatch != nil {
            return .kdfPin
        }
        if model.needsPassword {
            return .password
        }
        return nil
    }

    /// The model is the source of truth; sheets close through their own buttons.
    private var sheetBinding: Binding<AuditWindowSheet?> {
        Binding(
            get: { activeSheet },
            set: { _ in }
        )
    }

    @ViewBuilder
    private func sheetContent(_ sheet: AuditWindowSheet) -> some View {
        switch sheet {
        case .password:
            PasswordPrompt(
                hostLabel: model.hostLabel,
                title: AuditViewerModel.passwordTitle,
                purposeNote: AuditViewerModel.purposeNote,
                touchIDNote: AuditViewerModel.touchIDNote,
                warning: nil,
                errorMessage: model.errorMessage,
                touchIDRequired: model.settings.requireTouchID,
                rememberInKeychain: model.settings.isTouchIDPasswordStorageEnabled,
                onSubmit: { buffer in
                    model.submitPassword(buffer)
                },
                onCancel: {
                    model.cancelPassword()
                }
            )
        case .kdfPin:
            if let info = model.kdfMismatch {
                KdfPinSheet(
                    info: info,
                    hostLabel: model.hostLabel,
                    onCancel: { model.cancelKdfMismatch() },
                    onTrust: { model.trustAndRetry() }
                )
            } else {
                EmptyView()
            }
        }
    }
}

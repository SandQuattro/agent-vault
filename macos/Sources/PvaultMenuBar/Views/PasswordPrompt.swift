import AppKit
import SwiftUI

/// Owns the `NSSecureTextField` behind `SecurePasswordField` so the prompt's buttons can
/// submit or clear it.
@MainActor
final class SecurePasswordFieldController: ObservableObject {
    @Published private(set) var hasText = false
    private weak var field: NSSecureTextField?

    func attach(_ field: NSSecureTextField) {
        self.field = field
    }

    func textDidChange() {
        hasText = !(field?.stringValue.isEmpty ?? true)
    }

    /// Copies the typed password once into a `SeedBuffer`, zeroes the temporary byte array
    /// and clears the field. Returns `nil` when the field is empty.
    ///
    /// AppKit may keep transient `NSString` copies of the typed text that cannot be zeroed.
    func takeBuffer() -> SeedBuffer? {
        guard let field else { return nil }
        var bytes = Array(field.stringValue.utf8)
        let buffer: SeedBuffer? = bytes.isEmpty ? nil : SeedBuffer(copying: bytes)
        KeychainStore.zeroBytes(&bytes)
        field.stringValue = ""
        hasText = false
        return buffer
    }

    func clear() {
        field?.stringValue = ""
        hasText = false
    }

    func focus() {
        guard let field, let window = field.window else { return }
        window.makeFirstResponder(field)
    }
}

/// Takes first responder as soon as it is in a window (the prompt is a sheet).
final class PasswordTextField: NSSecureTextField {
    private var didAutoFocus = false

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        guard !didAutoFocus, let window else { return }
        didAutoFocus = true
        window.makeFirstResponder(self)
    }
}

/// `NSSecureTextField` (secure event input while focused). Return submits.
@MainActor
struct SecurePasswordField: NSViewRepresentable {
    let placeholder: String
    let controller: SecurePasswordFieldController
    let onSubmit: (SeedBuffer) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(controller: controller, onSubmit: onSubmit)
    }

    func makeNSView(context: Context) -> NSSecureTextField {
        let field = PasswordTextField(frame: .zero)
        field.placeholderString = placeholder
        field.isBezeled = true
        field.bezelStyle = .roundedBezel
        field.usesSingleLineMode = true
        field.lineBreakMode = .byClipping
        field.cell?.isScrollable = true
        field.cell?.wraps = false
        field.delegate = context.coordinator
        controller.attach(field)
        return field
    }

    func updateNSView(_ nsView: NSSecureTextField, context: Context) {
        context.coordinator.onSubmit = onSubmit
        controller.attach(nsView)
    }

    static func dismantleNSView(_ nsView: NSSecureTextField, coordinator: Coordinator) {
        nsView.stringValue = ""
    }

    final class Coordinator: NSObject, NSTextFieldDelegate {
        let controller: SecurePasswordFieldController
        var onSubmit: (SeedBuffer) -> Void

        init(controller: SecurePasswordFieldController, onSubmit: @escaping (SeedBuffer) -> Void) {
            self.controller = controller
            self.onSubmit = onSubmit
        }

        func controlTextDidChange(_ obj: Notification) {
            MainActor.assumeIsolated {
                controller.textDidChange()
            }
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy commandSelector: Selector) -> Bool {
            guard commandSelector == #selector(NSResponder.insertNewline(_:)) else { return false }
            MainActor.assumeIsolated {
                if let buffer = controller.takeBuffer() {
                    onSubmit(buffer)
                }
            }
            return true
        }
    }
}

/// The vault-password prompt (Rules sheet, vault-control panel, Audit sheet).
struct PasswordPrompt: View {
    /// The shared RAM-only note shown by every caller before its `purposeNote` when Touch ID
    /// Keychain storage is off.
    static let ramNote = "The password stays in this Mac's memory only, for at most 10 minutes from entry. It is wiped on sleep, screen lock, Lock, Forget, a wrong password, turning off Touch ID, changing the host, closing the last Rules, Audit or Secrets window and quitting, and is never written to the Keychain, disk, logs or the pasteboard. AppKit may keep transient copies of the typed text that the app cannot zero."

    /// Shown instead of `ramNote` when Touch ID + Keychain password storage is enabled.
    static let keychainNote = "After authentication succeeds, the password is saved in this Mac's local Login Keychain (not synced to iCloud) for this host so future Unlock, +TTL, Audit, Rules and Secrets actions only need Touch ID. RAM is still wiped after 10 minutes, sleep, screen lock, Lock or closing windows; turning off Touch ID, clicking Forget, or a wrong password deletes the Keychain copy. CLI tools and agents on the host never see it."

    /// Already escaped (`PolicyEditorModel.hostLabel`).
    let hostLabel: String
    /// Static per caller ("Unlock vault rules", "Vault password", "Unlock vault").
    let title: String
    /// What happens to the password for this operation; shown after `ramNote`.
    let purposeNote: String
    /// Shown when `touchIDRequired`.
    let touchIDNote: String
    /// Bold red warning above the notes (already escaped by the caller), or `nil`.
    let warning: String?
    /// Already escaped by the model.
    let errorMessage: String?
    let touchIDRequired: Bool
    var rememberInKeychain: Bool = false
    let onSubmit: (SeedBuffer) -> Void
    let onCancel: () -> Void

    @StateObject private var field = SecurePasswordFieldController()

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label {
                Text(verbatim: title)
                    .font(.headline)
            } icon: {
                Image(systemName: "lock.shield")
            }

            Text(verbatim: "Vault master password for " + hostLabel)
                .font(.subheadline)

            SecurePasswordField(
                placeholder: "Vault password",
                controller: field,
                onSubmit: onSubmit
            )
            .frame(width: 360)

            if let errorMessage {
                Text(verbatim: errorMessage)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if let warning {
                Text(verbatim: warning)
                    .font(.caption.bold())
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Text(verbatim: rememberInKeychain ? Self.keychainNote : Self.ramNote)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            Text(verbatim: purposeNote)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if touchIDRequired {
                Text(verbatim: touchIDNote)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                Spacer()
                Button("Cancel") {
                    field.clear()
                    onCancel()
                }
                .keyboardShortcut(.cancelAction)

                Button("Unlock") {
                    if let buffer = field.takeBuffer() {
                        onSubmit(buffer)
                    }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(!field.hasText)
            }
        }
        .padding(20)
        .frame(width: 460)
        .onAppear {
            Task { @MainActor in
                field.focus()
            }
        }
        .onDisappear {
            field.clear()
        }
    }
}

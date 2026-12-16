import AppKit
import SwiftUI

// MARK: - Single-line paste-intercepting secret field

/// Custom field editor that intercepts `paste(_:)` / `pasteAsPlainText(_:)` *before*
/// AppKit's single-line `NSSecureTextField` strips newlines, so pasting a multi-line PEM
/// key switches cleanly to multiline mode while pasting a token with a trailing newline
/// trims only the trailing newline.
private final class PasteInterceptingFieldEditor: NSTextView {
    var onSmartPaste: ((String) -> Void)?

    override func paste(_ sender: Any?) {
        if let raw = NSPasteboard.general.string(forType: .string), let onSmartPaste {
            onSmartPaste(raw)
            return
        }
        super.paste(sender)
    }

    override func pasteAsPlainText(_ sender: Any?) {
        paste(sender)
    }
}

private final class PasteInterceptingSecureCell: NSSecureTextFieldCell {
    let customEditor = PasteInterceptingFieldEditor()

    override func fieldEditor(for controlView: NSView) -> NSTextView? {
        customEditor.isFieldEditor = true
        customEditor.allowsUndo = false
        customEditor.isAutomaticQuoteSubstitutionEnabled = false
        customEditor.isAutomaticDashSubstitutionEnabled = false
        customEditor.isAutomaticTextReplacementEnabled = false
        customEditor.isContinuousSpellCheckingEnabled = false
        customEditor.isGrammarCheckingEnabled = false
        customEditor.isAutomaticSpellingCorrectionEnabled = false
        return customEditor
    }
}

private final class PasteInterceptingPlainCell: NSTextFieldCell {
    let customEditor = PasteInterceptingFieldEditor()

    override func fieldEditor(for controlView: NSView) -> NSTextView? {
        customEditor.isFieldEditor = true
        customEditor.allowsUndo = false
        customEditor.isAutomaticQuoteSubstitutionEnabled = false
        customEditor.isAutomaticDashSubstitutionEnabled = false
        customEditor.isAutomaticTextReplacementEnabled = false
        customEditor.isContinuousSpellCheckingEnabled = false
        customEditor.isGrammarCheckingEnabled = false
        customEditor.isAutomaticSpellingCorrectionEnabled = false
        return customEditor
    }
}

private final class PasteInterceptingSecureNSField: NSSecureTextField {
    override class var cellClass: AnyClass? {
        get { PasteInterceptingSecureCell.self }
        set {}
    }

    var onSmartPaste: ((String) -> Void)? {
        didSet {
            (cell as? PasteInterceptingSecureCell)?.customEditor.onSmartPaste = onSmartPaste
        }
    }
}

private final class PasteInterceptingPlainNSField: NSTextField {
    override class var cellClass: AnyClass? {
        get { PasteInterceptingPlainCell.self }
        set {}
    }

    var onSmartPaste: ((String) -> Void)? {
        didSet {
            (cell as? PasteInterceptingPlainCell)?.customEditor.onSmartPaste = onSmartPaste
        }
    }
}

/// Single-line secret input with smart paste interception (`NSSecureTextField` when masked,
/// `NSTextField` when revealed). `Return` invokes `onSubmit`.
@MainActor
struct PasteInterceptingSecureField: NSViewRepresentable {
    let placeholder: String
    @Binding var text: String
    let isRevealed: Bool
    let onSmartPaste: (String) -> Void
    let onSubmit: () -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(text: $text, onSubmit: onSubmit)
    }

    func makeNSView(context: Context) -> NSView {
        let container = NSView(frame: .zero)
        let field = makeField(revealed: isRevealed, coordinator: context.coordinator)
        embed(field, in: container)
        context.coordinator.currentField = field
        context.coordinator.isRevealed = isRevealed
        return container
    }

    func updateNSView(_ container: NSView, context: Context) {
        context.coordinator.text = $text
        context.coordinator.onSubmit = onSubmit
        if context.coordinator.isRevealed != isRevealed {
            let wasFocused = container.window?.firstResponder === context.coordinator.currentField?.currentEditor()
            context.coordinator.currentField?.stringValue = ""
            context.coordinator.currentField?.removeFromSuperview()
            let replacement = makeField(revealed: isRevealed, coordinator: context.coordinator)
            embed(replacement, in: container)
            context.coordinator.currentField = replacement
            context.coordinator.isRevealed = isRevealed
            if wasFocused {
                container.window?.makeFirstResponder(replacement)
            }
        }
        guard let field = context.coordinator.currentField else { return }
        if field.stringValue != text {
            field.stringValue = text
        }
        if let secure = field as? PasteInterceptingSecureNSField {
            secure.onSmartPaste = onSmartPaste
        } else if let plain = field as? PasteInterceptingPlainNSField {
            plain.onSmartPaste = onSmartPaste
        }
    }

    static func dismantleNSView(_ container: NSView, coordinator: Coordinator) {
        coordinator.currentField?.stringValue = ""
        coordinator.currentField = nil
    }

    private func makeField(revealed: Bool, coordinator: Coordinator) -> NSTextField {
        let field: NSTextField
        if revealed {
            let plain = PasteInterceptingPlainNSField(frame: .zero)
            plain.onSmartPaste = onSmartPaste
            field = plain
        } else {
            let secure = PasteInterceptingSecureNSField(frame: .zero)
            secure.onSmartPaste = onSmartPaste
            field = secure
        }
        field.placeholderString = placeholder
        field.stringValue = text
        field.font = NSFont.monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
        field.isBezeled = true
        field.bezelStyle = .roundedBezel
        field.usesSingleLineMode = true
        field.lineBreakMode = .byClipping
        field.cell?.isScrollable = true
        field.cell?.wraps = false
        field.delegate = coordinator
        return field
    }

    private func embed(_ field: NSTextField, in container: NSView) {
        field.translatesAutoresizingMaskIntoConstraints = false
        container.addSubview(field)
        NSLayoutConstraint.activate([
            field.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            field.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            field.topAnchor.constraint(equalTo: container.topAnchor),
            field.bottomAnchor.constraint(equalTo: container.bottomAnchor),
        ])
    }

    final class Coordinator: NSObject, NSTextFieldDelegate {
        var text: Binding<String>
        var onSubmit: () -> Void
        var currentField: NSTextField?
        var isRevealed: Bool = false

        init(text: Binding<String>, onSubmit: @escaping () -> Void) {
            self.text = text
            self.onSubmit = onSubmit
        }

        func controlTextDidChange(_ obj: Notification) {
            MainActor.assumeIsolated {
                guard let field = obj.object as? NSTextField else { return }
                if text.wrappedValue != field.stringValue {
                    text.wrappedValue = field.stringValue
                }
            }
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy commandSelector: Selector) -> Bool {
            guard commandSelector == #selector(NSResponder.insertNewline(_:)) else { return false }
            MainActor.assumeIsolated {
                onSubmit()
            }
            return true
        }
    }
}

// MARK: - Hardened multiline secret field

/// `NSTextView` subclass hardened for multiline secrets (PEM keys, certificates, JSON):
/// - `allowsUndo = false` (no plaintext retained in `NSUndoManager` / `⌘Z`).
/// - Disables substitutions, spellcheck, grammar, autocorrect, and macOS 15 Writing Tools.
/// - While masked (`isMasked == true`), raw characters are kept out of `textStorage` (only
///   bullets + newlines are rendered), and copy/cut/drag/Services/context-menu/Accessibility
///   value exposure are blocked.
/// - `⌘↵` invokes `onSubmit`.
private final class HardenedSecretTextView: NSTextView {
    var isMasked: Bool = true
    var backingText: String = ""
    var onBackingTextChanged: ((String) -> Void)?
    var onSubmit: (() -> Void)?

    private var isSyncingDisplay = false

    func configureHardening() {
        isRichText = false
        importsGraphics = false
        allowsUndo = false
        isAutomaticQuoteSubstitutionEnabled = false
        isAutomaticDashSubstitutionEnabled = false
        isAutomaticTextReplacementEnabled = false
        isContinuousSpellCheckingEnabled = false
        isGrammarCheckingEnabled = false
        isAutomaticSpellingCorrectionEnabled = false
        isAutomaticDataDetectionEnabled = false
        isAutomaticLinkDetectionEnabled = false
        smartInsertDeleteEnabled = false
        font = NSFont.monospacedSystemFont(ofSize: NSFont.smallSystemFontSize, weight: .regular)
        #if compiler(>=6.0)
        if #available(macOS 15.0, *) {
            writingToolsBehavior = .none
        }
        #endif
    }

    /// Renders either bullets (preserving line breaks) when masked, or `backingText` when revealed.
    func syncDisplayFromBacking() {
        let desired = isMasked ? Self.maskPreservingNewlines(backingText) : backingText
        guard string != desired else { return }
        let prevSelection = selectedRange()
        isSyncingDisplay = true
        string = desired
        let maxLoc = (desired as NSString).length
        let clampedLoc = min(prevSelection.location, maxLoc)
        let clampedLen = min(prevSelection.length, maxLoc - clampedLoc)
        setSelectedRange(NSRange(location: clampedLoc, length: clampedLen))
        isSyncingDisplay = false
    }

    static func maskPreservingNewlines(_ text: String) -> String {
        var out = String()
        out.reserveCapacity(text.count)
        for ch in text {
            if ch == "\n" || ch == "\r" || ch == "\r\n" {
                out.append(ch)
            } else {
                out.append("\u{2022}")
            }
        }
        return out
    }

    override func shouldChangeText(in affectedCharRange: NSRange, replacementString: String?) -> Bool {
        if isSyncingDisplay {
            return true
        }
        guard let replacement = replacementString else { return false }
        let nsBacking = backingText as NSString
        guard affectedCharRange.location != NSNotFound,
              affectedCharRange.location + affectedCharRange.length <= nsBacking.length
        else {
            return false
        }
        backingText = nsBacking.replacingCharacters(in: affectedCharRange, with: replacement)
        onBackingTextChanged?(backingText)

        if isMasked {
            let maskedReplacement = Self.maskPreservingNewlines(replacement)
            isSyncingDisplay = true
            textStorage?.beginEditing()
            textStorage?.replaceCharacters(in: affectedCharRange, with: maskedReplacement)
            textStorage?.endEditing()
            let newCursor = affectedCharRange.location + (maskedReplacement as NSString).length
            setSelectedRange(NSRange(location: newCursor, length: 0))
            isSyncingDisplay = false
            return false
        }
        return true
    }

    override func keyDown(with event: NSEvent) {
        if event.modifierFlags.contains(.command) && (event.keyCode == 36 || event.keyCode == 76) {
            onSubmit?()
            return
        }
        super.keyDown(with: event)
    }

    // Block clipboard exfiltration, Services, drag-out, context menu, and Accessibility while masked.
    override func copy(_ sender: Any?) {
        if isMasked { NSSound.beep(); return }
        super.copy(sender)
    }

    override func cut(_ sender: Any?) {
        if isMasked { NSSound.beep(); return }
        super.cut(sender)
    }

    override var writablePasteboardTypes: [NSPasteboard.PasteboardType] {
        isMasked ? [] : super.writablePasteboardTypes
    }

    override func validRequestor(
        forSendType sendType: NSPasteboard.PasteboardType?,
        returnType: NSPasteboard.PasteboardType?
    ) -> Any? {
        if isMasked { return nil }
        return super.validRequestor(forSendType: sendType, returnType: returnType)
    }

    override func menu(for event: NSEvent) -> NSMenu? {
        if isMasked { return nil }
        return super.menu(for: event)
    }

    override func accessibilityValue() -> String? {
        isMasked ? "" : super.accessibilityValue()
    }

    override func accessibilitySelectedText() -> String? {
        isMasked ? "" : super.accessibilitySelectedText()
    }

    override func accessibilityString(for range: NSRange) -> String? {
        isMasked ? "" : super.accessibilityString(for: range)
    }
}

/// Hardened multiline secret editor (`NSViewRepresentable` wrapping `HardenedSecretTextView`).
@MainActor
struct SecureMultilineField: NSViewRepresentable {
    @Binding var text: String
    let isRevealed: Bool
    let onSubmit: () -> Void

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView(frame: .zero)
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = false
        scroll.borderType = .bezelBorder
        scroll.drawsBackground = true

        let tv = HardenedSecretTextView(frame: NSRect(x: 0, y: 0, width: 400, height: 96))
        tv.configureHardening()
        tv.minSize = NSSize(width: 0, height: 84)
        tv.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        tv.isVerticallyResizable = true
        tv.isHorizontallyResizable = false
        tv.autoresizingMask = [.width]
        tv.textContainer?.widthTracksTextView = true
        tv.textContainer?.containerSize = NSSize(width: scroll.contentSize.width, height: CGFloat.greatestFiniteMagnitude)
        tv.textContainerInset = NSSize(width: 4, height: 6)

        tv.isMasked = !isRevealed
        tv.backingText = text
        let textBinding = $text
        tv.onBackingTextChanged = { updated in
            if textBinding.wrappedValue != updated {
                textBinding.wrappedValue = updated
            }
        }
        tv.onSubmit = onSubmit
        tv.syncDisplayFromBacking()

        scroll.documentView = tv
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let tv = scroll.documentView as? HardenedSecretTextView else { return }
        let textBinding = $text
        tv.onBackingTextChanged = { updated in
            if textBinding.wrappedValue != updated {
                textBinding.wrappedValue = updated
            }
        }
        tv.onSubmit = onSubmit
        let wantMasked = !isRevealed
        if tv.isMasked != wantMasked {
            tv.isMasked = wantMasked
            tv.syncDisplayFromBacking()
        }
        if tv.backingText != text {
            tv.backingText = text
            tv.syncDisplayFromBacking()
        }
    }

    static func dismantleNSView(_ scroll: NSScrollView, coordinator: ()) {
        if let tv = scroll.documentView as? HardenedSecretTextView {
            tv.backingText = ""
            tv.string = ""
        }
    }
}

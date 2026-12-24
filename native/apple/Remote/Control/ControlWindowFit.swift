#if os(macOS)
import AppKit
import ApplicationServices
import Foundation

/// The frontmost app's main window, for app fit: instead of a
/// shrunken desktop, the phone gets just the app the Mac is working in,
/// captured from that window's rect on the display. Reads the same
/// Accessibility attributes a window mover would use; Covee never moves or
/// resizes the window, it only aims the capture at it.
enum ControlWindowFit {
    struct Front {
        let rect: CGRect
        let title: String
    }

    /// The focused window of the frontmost app, clamped to the given display
    /// (global points). Nil when the app has no visible window there, is
    /// Covee itself, or Accessibility is not granted — the caller falls back
    /// to the whole display.
    static func front(on displayRect: CGRect) -> Front? {
        guard AXIsProcessTrusted(),
              let app = NSWorkspace.shared.frontmostApplication,
              app.processIdentifier != ProcessInfo.processInfo.processIdentifier else { return nil }
        let element = AXUIElementCreateApplication(app.processIdentifier)
        // The focused window is the usual answer; a few apps only expose the
        // main window, and some only the window list.
        var window: AXUIElement?
        for attribute in [kAXFocusedWindowAttribute, kAXMainWindowAttribute] {
            var value: CFTypeRef?
            if AXUIElementCopyAttributeValue(element, attribute as CFString, &value) == .success,
               let value, CFGetTypeID(value) == AXUIElementGetTypeID() {
                window = (value as! AXUIElement)
                break
            }
        }
        if window == nil {
            var value: CFTypeRef?
            if AXUIElementCopyAttributeValue(element, kAXWindowsAttribute as CFString, &value) == .success,
               let windows = value as? [AXUIElement], let first = windows.first {
                window = first
            }
        }
        guard let window else { return nil }

        var position = CGPoint.zero
        var size = CGSize.zero
        var value: CFTypeRef?
        if AXUIElementCopyAttributeValue(window, kAXPositionAttribute as CFString, &value) == .success,
           let value, CFGetTypeID(value) == AXValueGetTypeID() {
            AXValueGetValue(value as! AXValue, .cgPoint, &position)
        }
        value = nil
        if AXUIElementCopyAttributeValue(window, kAXSizeAttribute as CFString, &value) == .success,
           let value, CFGetTypeID(value) == AXValueGetTypeID() {
            AXValueGetValue(value as! AXValue, .cgSize, &size)
        }
        let rect = CGRect(origin: position, size: size)
        let visible = rect.intersection(displayRect)
        // Mostly-offscreen windows would stream mostly desktop; only fit
        // when the majority of the window lives on this display.
        guard !visible.isNull, size.width > 0, size.height > 0,
              visible.width * visible.height >= rect.width * rect.height * 0.5 else { return nil }

        var title = app.localizedName ?? "the front app"
        value = nil
        if AXUIElementCopyAttributeValue(window, kAXTitleAttribute as CFString, &value) == .success,
           let text = value as? String, !text.isEmpty {
            title = text
        }
        return Front(rect: visible, title: title)
    }
}
#endif
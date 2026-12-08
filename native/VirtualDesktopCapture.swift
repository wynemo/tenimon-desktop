import AppKit
import CoreGraphics
import ScreenCaptureKit

// Resolve mirrored coordinates for remote input and ordinary screen sharing.
// Virtual desktop capture must keep its own display ID, even in a mirror set.
func captureSourceID(_ display: CGDirectDisplayID) -> CGDirectDisplayID {
    let source = CGDisplayMirrorsDisplay(display)
    return source == kCGNullDirectDisplay ? display : source
}

@available(macOS 13.0, *)
func virtualCaptureDisplay(_ id: CGDirectDisplayID, in content: SCShareableContent) throws -> SCDisplay {
    guard CGDisplayVendorNumber(id) == 0x5949, CGDisplayIsOnline(id) != 0,
          let display = content.displays.first(where: { $0.displayID == id }) else {
        let available = content.displays.map { String($0.displayID) }.joined(separator: ",")
        throw CaptureFailure(message: "ScreenCaptureKit cannot capture the iPad virtual display \(id) (mirror source: \(CGDisplayMirrorsDisplay(id)); available displays: \(available)). Physical display capture was not started.")
    }
    return display
}

// The listener owns the virtual display. Its capture child only follows that
// display's dimensions; it never configures a physical display.
@available(macOS 13.0, *)
final class VirtualDesktopCapture {
    private var pending: Task<Void, Never>?
    private var lastRequest = ""

    @MainActor func request(width: Int, height: Int, scale: Int) {
        guard (320...1920).contains(width), (320...1920).contains(height),
              (100...400).contains(scale) else { return }
        let key = "\(width)x\(height)@\(scale)"
        guard key != lastRequest else { return }
        lastRequest = key
        scheduleRefresh()
    }

    @MainActor func displayConfigurationChanged() {
        // ScreenCaptureKit display/filter snapshots can outlive a layout change
        // even when the resulting stream dimensions are unchanged.
        lastRequest = ""
        scheduleRefresh()
    }

    @MainActor private func scheduleRefresh() {
        pending?.cancel()
        pending = Task { @MainActor in
            // A layout change settles asynchronously, and unlock recovery can
            // replace the stream mid-refresh. Retry a few times instead of
            // silently leaving the filter pointing at the pre-layout desktop.
            for attempt in 0..<10 {
                do { try await Task.sleep(nanoseconds: 200_000_000) } catch { return }
                guard !stopping, sessionLockState() == 0 else { return }
                if await refresh() { return }
                if attempt == 9 { return }
                lastRequest = ""
            }
        }
    }

    // Returns whether the stream now watches the settled desktop. A replaced
    // stream or a not-yet-settled layout means "retry", not "give up".
    @MainActor private func refresh() async -> Bool {
        guard !stopping, sessionLockState() == 0,
              let capture = activeCapture as? Capture, capture.isVirtualDisplay,
              let id = capture.displayID, CGDisplayVendorNumber(id) == 0x5949,
              let configuration = capture.configuration, let stream = capture.stream else { return true }
        releasePointer(capture)
        do {
            // Enumerate every window, not just on-screen ones: during a mirror
            // layout change the Dock desktop layer can be transiently absent
            // from the on-screen list, and the rebuilt filter then omits it.
            let sources = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: false)
            guard !Task.isCancelled, !stopping else { return true }
            let source = try virtualCaptureDisplay(id, in: sources)
            let filter = fullDisplayFilter(source)
            let w: Double, h: Double
            if #available(macOS 14.0, *) {
                w = filter.contentRect.width * Double(filter.pointPixelScale)
                h = filter.contentRect.height * Double(filter.pointPixelScale)
            } else {
                guard let mode = CGDisplayCopyDisplayMode(id) else { return false }
                w = Double(mode.pixelWidth); h = Double(mode.pixelHeight)
            }
            guard w > 0, h > 0, w <= 3840, h <= 3840 else {
                throw CaptureFailure(message: "Virtual display exceeds the capture memory budget")
            }
            guard !Task.isCancelled, !stopping, !capture.sessionPaused,
                  capture.stream === stream else { return false }
            // Refresh the complete desktop compositor even for an unchanged
            // output size. Dock and menu surfaces can change independently
            // of the dimensions; skipping this leaves an old display filter.
            try await stream.updateContentFilter(filter)
            guard !Task.isCancelled, !stopping, !capture.sessionPaused,
                  capture.stream === stream else { return false }
            if configuration.width != Int(w) || configuration.height != Int(h) {
                configuration.width = Int(w); configuration.height = Int(h)
                try await stream.updateConfiguration(configuration)
            }
            capture.sourceAspect = w / h
            let message = "Tenimon: refreshed full desktop capture display=\(id) pixels=\(Int(w))x\(Int(h))\n"
            FileHandle.standardError.write(Data(message.utf8))
            return true
        } catch {
            if !Task.isCancelled {
                reportFailure("Could not update iPad virtual display capture: \(error.localizedDescription)")
            }
            return true
        }
    }

    func cancel() { pending?.cancel(); pending = nil }
}

@_cdecl("tenimon_capture_resize_desktop")
public func resizeDesktop(_ width: Int32, _ height: Int32, _ scale: Int32) {
    DispatchQueue.main.async {
        guard #available(macOS 13.0, *), let capture = activeCapture as? Capture,
              capture.isVirtualDisplay else { return }
        capture.virtualDesktopCapture.request(width: Int(width), height: Int(height), scale: Int(scale))
    }
}

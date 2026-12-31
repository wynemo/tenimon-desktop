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

// WindowServer can report the new geometry before its compositor has moved
// all desktop surfaces. Record the actual owned display's mode, not the
// requested viewer size (the helper may choose a different supported mode).
private struct VirtualCaptureMode: Equatable {
    let bounds: CGRect
    let pixelWidth: Int
    let pixelHeight: Int
    let mainDisplay: CGDirectDisplayID

    init?(_ id: CGDirectDisplayID) {
        guard CGDisplayVendorNumber(id) == 0x5949, CGDisplayIsOnline(id) != 0,
              CGDisplayIsActive(id) != 0, CGDisplayMirrorsDisplay(id) == kCGNullDirectDisplay,
              let mode = CGDisplayCopyDisplayMode(id) else { return nil }
        bounds = CGDisplayBounds(id)
        pixelWidth = mode.pixelWidth; pixelHeight = mode.pixelHeight
        mainDisplay = CGMainDisplayID()
        guard !bounds.isEmpty, pixelWidth > 0, pixelHeight > 0,
              pixelWidth <= 3840, pixelHeight <= 3840 else { return nil }
    }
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
        lastRequest = ""
        scheduleRefresh()
    }

    @MainActor private func scheduleRefresh() {
        guard !stopping, let capture = activeCapture as? Capture,
              capture.isVirtualDisplay, !capture.sessionPaused else { return }
        let previous = pending
        previous?.cancel()
        pending = Task { @MainActor in
            // Do not overlap ScreenCaptureKit stream starts/stops, even if a
            // newer resize arrives while an older async API call is in flight.
            await previous?.value
            guard !Task.isCancelled else { return }
            var observed: VirtualCaptureMode?
            var stableSamples = 0
            // Wait for matching mode/layout observations before binding a
            // fresh full-display stream. A successful in-place filter update
            // is not enough to prove compositor surfaces have settled.
            for attempt in 0..<15 {
                do { try await Task.sleep(nanoseconds: 200_000_000) } catch { return }
                guard !stopping, !capture.sessionPaused, sessionLockState() == 0,
                      activeCapture === capture, let id = capture.displayID else { return }
                guard let mode = VirtualCaptureMode(id) else {
                    observed = nil; stableSamples = 0
                    continue
                }
                stableSamples = observed == mode ? stableSamples + 1 : 1
                observed = mode
                guard stableSamples >= 4 else { continue }
                if await refresh(capture, id: id, mode: mode, allowMetadataMismatch: attempt >= 12) { return }
                if Task.isCancelled { return }
            }
            lastRequest = ""
            log("virtual display compositor reconciliation did not settle; preserving the last capture")
        }
    }

    // A refresh is successful only after the fresh stream is started and
    // still matches the observed owned display. Keep the old stream available
    // if a new mode, lock or transient ScreenCaptureKit failure interrupts it.
    @MainActor private func refresh(_ capture: Capture, id: CGDirectDisplayID,
                                    mode: VirtualCaptureMode, allowMetadataMismatch: Bool) async -> Bool {
        guard !Task.isCancelled, !stopping, !capture.sessionPaused,
              sessionLockState() == 0, let retired = capture.stream else { return false }
        do {
            let sources = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: false)
            guard !Task.isCancelled, !stopping, !capture.sessionPaused,
                  sessionLockState() == 0, capture.stream === retired,
                  VirtualCaptureMode(id) == mode else { return false }
            let display = try virtualCaptureDisplay(id, in: sources)
            let filter = fullDisplayFilter(display)
            if #available(macOS 14.0, *) {
                let width = filter.contentRect.width * Double(filter.pointPixelScale)
                let height = filter.contentRect.height * Double(filter.pointPixelScale)
                // SCDisplay snapshots can still describe the previous mode
                // even after CoreGraphics reports the new one.
                if abs(width - Double(mode.pixelWidth)) > 2 || abs(height - Double(mode.pixelHeight)) > 2 {
                    guard allowMetadataMismatch else { return false }
                    log("virtual capture metadata lagging: filter=\(width)x\(height), mode=\(mode.pixelWidth)x\(mode.pixelHeight); rebinding owned display")
                }
            }
            let config = captureConfiguration(width: mode.pixelWidth, height: mode.pixelHeight,
                                              maxWidth: capture.maxCaptureWidth, fps: capture.captureFPS,
                                              control: capture.controlEnabled)
            // Keep the live stream's geometry correct even on systems that
            // cannot temporarily start a second SCStream. A new stream still
            // follows to recover desktop surfaces retained by the old one.
            do {
                try await retired.updateContentFilter(filter)
                guard !Task.isCancelled, !stopping, !capture.sessionPaused,
                      sessionLockState() == 0, capture.stream === retired,
                      VirtualCaptureMode(id) == mode else { return false }
                if capture.configuration?.width != config.width || capture.configuration?.height != config.height {
                    try await retired.updateConfiguration(config)
                    capture.configuration = config
                }
                capture.sourceAspect = Double(mode.pixelWidth) / Double(mode.pixelHeight)
            } catch {
                if !Task.isCancelled { log("live virtual capture update failed: \(error.localizedDescription)") }
            }
            guard !Task.isCancelled, !stopping, !capture.sessionPaused,
                  sessionLockState() == 0, capture.stream === retired,
                  VirtualCaptureMode(id) == mode else { return false }
            let replacement = SCStream(filter: filter, configuration: config, delegate: capture)
            try replacement.addStreamOutput(capture, type: .screen, sampleHandlerQueue: capture.queue)
            releasePointer(capture)
            capture.replacementStream = replacement
            capture.replacementError = nil
            defer {
                capture.replacementStream = nil
                capture.replacementError = nil
            }
            capture.queue.sync {
                capture.outputStream = replacement
                capture.outputReceivedFrame = false
            }
            do {
                try await replacement.startCapture()
                for _ in 0..<10 {
                    if capture.queue.sync(execute: { capture.outputReceivedFrame }) { break }
                    if let error = capture.replacementError { throw error }
                    try await Task.sleep(nanoseconds: 100_000_000)
                }
                if let error = capture.replacementError { throw error }
                guard capture.queue.sync(execute: { capture.outputReceivedFrame }) else {
                    throw CaptureFailure(message: "replacement virtual stream has not delivered a complete frame")
                }
            } catch {
                capture.queue.sync { capture.outputStream = retired }
                try? await replacement.stopCapture()
                try? replacement.removeStreamOutput(capture, type: .screen)
                throw error
            }
            guard !Task.isCancelled, !stopping, !capture.sessionPaused,
                  sessionLockState() == 0, capture.stream === retired,
                  VirtualCaptureMode(id) == mode else {
                capture.queue.sync { capture.outputStream = retired }
                try? await replacement.stopCapture()
                try? replacement.removeStreamOutput(capture, type: .screen)
                return false
            }
            // Promote the new stream before stopping the old one so retired
            // callbacks cannot fail or overwrite the replacement.
            capture.stream = replacement
            capture.replacementStream = nil
            capture.configuration = config
            capture.sourceAspect = Double(mode.pixelWidth) / Double(mode.pixelHeight)
            try? await retired.stopCapture()
            try? retired.removeStreamOutput(capture, type: .screen)
            let dockWindows = sources.windows.filter {
                $0.owningApplication?.bundleIdentifier == "com.apple.dock"
            }
            let visibleDockWindows = dockWindows.filter { $0.isOnScreen }.count
            log("rebuilt virtual capture display=\(id) main=\(mode.mainDisplay) mode=\(mode.pixelWidth)x\(mode.pixelHeight) output=\(config.width)x\(config.height) dock-windows=\(dockWindows.count) onscreen=\(visibleDockWindows)")
            return true
        } catch {
            if !Task.isCancelled {
                log("virtual capture refresh will retry: \(error.localizedDescription)")
            }
            return false
        }
    }

    private func log(_ message: String) {
        FileHandle.standardError.write(Data("Tenimon: \(message)\n".utf8))
    }

    // Both lock recovery and teardown drain this task before retiring a stream.
    @MainActor func cancelAndWait() async {
        let task = pending
        task?.cancel()
        await task?.value
        pending = nil
        lastRequest = ""
    }
}

@_cdecl("tenimon_capture_resize_desktop")
public func resizeDesktop(_ width: Int32, _ height: Int32, _ scale: Int32) {
    DispatchQueue.main.async {
        guard #available(macOS 13.0, *), let capture = activeCapture as? Capture,
              capture.isVirtualDisplay else { return }
        capture.virtualDesktopCapture.request(width: Int(width), height: Int(height), scale: Int(scale))
    }
}

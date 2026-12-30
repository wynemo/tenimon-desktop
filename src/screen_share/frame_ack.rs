//! Sequence accounting shared by both screen-sharing hosts.
//! A replay-only or placement-only update must not consume an upload ACK slot.

#[derive(Default)]
pub(super) struct FrameAckWindow {
    sequence: usize,
    baseline: usize,
}

impl FrameAckWindow {
    pub(super) fn reset_baseline(&mut self) {
        self.baseline = self.sequence;
    }

    pub(super) fn outstanding(&self, acknowledged: usize) -> usize {
        self.sequence.saturating_sub(acknowledged.max(self.baseline))
    }

    pub(super) fn blocked(&self, acknowledged: usize) -> bool {
        self.outstanding(acknowledged) >= 2
    }

    /// Record a completed update. Return a sequence only when it uploaded pixels.
    pub(super) fn record_update(&mut self, uploaded: bool) -> Option<usize> {
        if !uploaded {
            return None;
        }
        self.sequence = self.sequence.wrapping_add(1);
        Some(self.sequence)
    }
}

#[cfg(test)]
mod tests {
    use super::FrameAckWindow;

    #[test]
    fn two_unacknowledged_uploads_apply_backpressure_until_ack() {
        let mut window = FrameAckWindow::default();
        assert!(!window.blocked(0));
        assert_eq!(window.record_update(true), Some(1));
        assert!(!window.blocked(0));
        assert_eq!(window.record_update(true), Some(2));
        assert!(window.blocked(0));
        assert_eq!(window.outstanding(0), 2);

        // A slow viewer finishes the first real upload. The next can proceed.
        assert!(!window.blocked(1));
        assert_eq!(window.record_update(true), Some(3));
        assert!(window.blocked(1));
        assert!(!window.blocked(3));
    }

    #[test]
    fn renegotiation_preserves_sequence_without_counting_previous_uploads() {
        let mut window = FrameAckWindow::default();
        assert_eq!(window.record_update(true), Some(1));
        assert_eq!(window.record_update(true), Some(2));
        assert!(window.blocked(0));

        window.reset_baseline();
        assert!(!window.blocked(0));
        assert_eq!(window.record_update(false), None);
        assert_eq!(window.record_update(true), Some(3));
        assert_eq!(window.outstanding(1), 1);
        assert_eq!(window.record_update(true), Some(4));
        // An old ACK must not unblock two new uploads.
        assert!(window.blocked(2));
        assert!(!window.blocked(3));
    }
}

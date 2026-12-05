//! Deterministic FIFO storage shared by the screen sender and viewer.
//! Reads never affect eviction order, so references need no eviction ACKs.
use std::collections::VecDeque;

pub const SLOTS: u16 = 512;
pub const BYTE_LIMIT: usize = 32 * 1024 * 1024;

pub struct ReplayStore<T> {
    entries: VecDeque<(u16, usize, T)>,
    bytes: usize,
}

impl<T> ReplayStore<T> {
    pub fn new() -> Self {
        Self { entries: VecDeque::new(), bytes: 0 }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
    }

    pub fn get(&self, token: u16) -> Option<&T> {
        self.entries.iter().find(|entry| entry.0 == token).map(|entry| &entry.2)
    }

    pub fn find(&self, matches: impl Fn(&T) -> bool) -> Option<u16> {
        self.entries.iter().find(|entry| matches(&entry.2)).map(|entry| entry.0)
    }

    pub fn insert(&mut self, token: u16, w: usize, h: usize, value: T) -> bool {
        let Some(cost) = w.checked_mul(h).and_then(|pixels| pixels.checked_mul(4)) else { return false };
        if token == 0 || token > SLOTS || cost == 0 || cost > BYTE_LIMIT { return false; }
        if let Some(index) = self.entries.iter().position(|entry| entry.0 == token) {
            self.bytes -= self.entries.remove(index).unwrap().1;
        }
        while self.bytes + cost > BYTE_LIMIT || self.entries.len() >= usize::from(SLOTS) {
            let Some((_, bytes, _)) = self.entries.pop_front() else { break };
            self.bytes -= bytes;
        }
        self.entries.push_back((token, cost, value));
        self.bytes += cost;
        true
    }
}

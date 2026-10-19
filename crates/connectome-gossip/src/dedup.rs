//! Seen-ids (spec §5.1): LRU over event ids. A duplicate is not
//! re-relayed and not delivered twice.

use std::collections::HashSet;
use std::collections::VecDeque;

/// LRU set of event ids. Capacity is a config concern (plan 5); default
/// 65536 here.
pub struct SeenIds {
    cap: usize,
    ring: VecDeque<[u8; 32]>,
    set: HashSet<[u8; 32]>,
}

impl SeenIds {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            ring: VecDeque::with_capacity(cap),
            set: HashSet::new(),
        }
    }

    /// true = first sight (proceed); false = duplicate (drop, but touch
    /// its LRU position — a repeatedly-seen event is hot and must not be
    /// evicted while still circulating).
    pub fn insert(&mut self, id: &[u8; 32]) -> bool {
        if self.set.contains(id) {
            // Move to back (most recent).
            if let Some(pos) = self.ring.iter().position(|x| x == id) {
                self.ring.remove(pos);
                self.ring.push_back(*id);
            }
            return false;
        }
        while self.ring.len() >= self.cap {
            if let Some(old) = self.ring.pop_front() {
                self.set.remove(&old);
            }
        }
        self.ring.push_back(*id);
        self.set.insert(*id);
        true
    }
}

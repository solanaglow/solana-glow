use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Anomaly {
    pub kind: String,
    pub detail: String,
}

pub struct OtsWatcher {
    seen: HashSet<(u64, [u8; 32], u16)>,
}

impl Default for OtsWatcher {
    fn default() -> Self {
        Self {
            seen: HashSet::new(),
        }
    }
}

impl OtsWatcher {
    pub fn observe(&mut self, epoch: u64, identity: [u8; 32], index: u16) -> Option<Anomaly> {
        if !self.seen.insert((epoch, identity, index)) {
            return Some(Anomaly {
                kind: "ots_reuse".into(),
                detail: format!("epoch={epoch} index={index}"),
            });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_reuse() {
        let mut w = OtsWatcher::default();
        let id = [0u8; 32];
        assert!(w.observe(1, id, 3).is_none());
        assert_eq!(w.observe(1, id, 3).unwrap().kind, "ots_reuse");
    }
}

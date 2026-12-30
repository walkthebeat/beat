//! What is wrong with one thing over time, for a source that says so: said once for each way it is wrong, and once when
//! all of it is over.

use std::collections::BTreeSet;

/// The word for a thing with nothing wrong.
pub const FINE: &str = "fine";

/// One fault, from the first thing that was wrong until all has been well for a while. Faults of a service come and go
/// while they last: each request that hangs is given up in the end, and the next one hangs. A service that dies at
/// every start is up for a moment each time.
#[derive(Clone, Debug, Default)]
pub struct Fault {
    told: BTreeSet<String>,
    /// Since when something was wrong, and since when all is well again.
    first: u64,
    well: Option<u64>,
}

impl Fault {
    /// It is `state` at `t`, and has been `since`. Returns how long, if that has not been said of this fault.
    pub fn saw(&mut self, state: &str, t: u64, since: u64) -> Option<u64> {
        if state == FINE {
            if !self.told.is_empty() {
                self.well.get_or_insert(t);
            }
            return None;
        }
        self.well = None;
        let since = since.min(t);
        self.first = if self.told.is_empty() { since } else { self.first.min(since) };
        self.told.insert(state.into()).then(|| t - since)
    }

    /// When it will be over, if nothing more is wrong: once all has been well for `settle` seconds.
    pub fn over_at(&self, settle: u64) -> Option<u64> {
        self.well.map(|w| w + settle)
    }

    /// Whether it is over at `t`, and then how long it lasted.
    pub fn over(&mut self, t: u64, settle: u64) -> Option<u64> {
        let well = self.well.filter(|w| t >= w + settle)?;
        let lasted = well.saturating_sub(self.first);
        *self = Fault::default();
        Some(lasted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is said of what is seen, (time, state, since), asking at every second: (time, change, how long).
    fn said(seen: &[(u64, &str, u64)]) -> Vec<(u64, String, u64)> {
        let (mut f, mut out) = (Fault::default(), Vec::new());
        for t in 0..1000 {
            assert_eq!(f.over_at(60).is_some_and(|at| at <= t), f.clone().over(t, 60).is_some());
            out.extend(f.over(t, 60).map(|by| (t, "back".to_string(), by)));
            for (_, state, since) in seen.iter().filter(|(at, ..)| *at == t) {
                out.extend(f.saw(state, t, *since).map(|by| (t, state.to_string(), by)));
            }
        }
        out
    }

    fn hits(of: &[(u64, &str, u64)]) -> Vec<(u64, String, u64)> {
        of.iter().map(|(t, c, by)| (*t, c.to_string(), *by)).collect()
    }

    #[test]
    fn a_fault_is_said_once_and_is_over_when_all_stays_well() {
        assert_eq!(said(&[(5, "fine", 5)]), hits(&[]));
        assert_eq!(said(&[(40, "closed", 10), (100, "fine", 100)]), hits(&[(40, "closed", 30), (160, "back", 90)]));
        // Each request hangs for 5 s and is given up, and the next one hangs: one fault.
        let hangs: Vec<_> = (100..200).step_by(10).flat_map(|t| [(t, "silent", t - 3), (t + 3, "fine", t + 3)]).collect();
        assert_eq!(said(&hangs), hits(&[(100, "silent", 3), (253, "back", 96)]));
    }

    #[test]
    fn each_way_it_is_wrong_is_said_and_one_end() {
        assert_eq!(said(&[(40, "failing", 30), (50, "absent", 20), (60, "failing", 30), (90, "fine", 90)]),
                   hits(&[(40, "failing", 10), (50, "absent", 30), (150, "back", 70)]));
    }
}

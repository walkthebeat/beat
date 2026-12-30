//! One key's state over time, for a source that says which state a thing is in: when it has lasted long enough to be
//! said, and when it is over.

/// `wanted` are the states that a watchpoint names, `hold` how long one must last, and `settle` how long a state that
/// comes and goes must stay away, all in seconds.
#[derive(Clone, Copy, Debug)]
pub struct Rule<'a> {
    pub wanted: &'a [String],
    pub hold: u64,
    pub settle: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Lasting {
    /// The state it is in, and since when.
    now: Option<(String, u64)>,
    /// Whether the state is of the oldest of many connections. Then it comes and goes while one fault lasts: each
    /// request that hangs is given up in the end, and the next one hangs. It is over once it stays away.
    of_many: bool,
    /// When it was last seen. Of many, only a look can say that one has lasted: a request that waited at the last look
    /// may have been answered since.
    seen: u64,
    told: Option<Told>,
    /// Since when the state that was told has been away.
    away: Option<u64>,
}

#[derive(Clone, Debug)]
struct Told {
    state: String,
    first: u64,
    of_many: bool,
}

impl Lasting {
    /// It is in `state`, since `since` or else since it was first seen in it.
    pub fn saw(&mut self, state: &str, t: u64, since: Option<u64>) {
        (self.of_many, self.seen) = (since.is_some(), t);
        match (&mut self.now, since) {
            (Some((s, _)), None) if s == state => {}
            (now, since) => *now = Some((state.into(), since.unwrap_or(t).min(t))),
        }
    }

    /// What there is to say at `t`: a state, or `back`, each with how long it lasted.
    pub fn step(&mut self, t: u64, rule: Rule) -> Vec<(String, u64)> {
        let mut out = Vec::new();
        let named = self.now.as_ref().filter(|(s, _)| rule.wanted.contains(s));
        if let Some((state, since)) = named.filter(|(_, since)| if self.of_many { self.seen } else { t } >= since + rule.hold) {
            self.away = None;
            if self.told.as_ref().is_none_or(|told| told.state != *state) {
                out.push((state.clone(), t - since));
                let first = self.told.as_ref().map_or(*since, |told| told.first);
                self.told = Some(Told { state: state.clone(), first, of_many: self.of_many });
            }
        } else if let Some(told) = &self.told {
            if !told.of_many && named.is_some() {
                return out; // from one state to another, which has not lasted yet
            }
            let away = *self.away.get_or_insert(t);
            if !told.of_many || t >= away + rule.settle {
                out.push(("back".into(), away.saturating_sub(told.first)));
                (self.told, self.away) = (None, None);
            }
        }
        out
    }

    /// When `step` will next have something to do, if nothing is seen before.
    pub fn next(&self, rule: Rule) -> Option<u64> {
        let said = |s: &String| self.away.is_none() && self.told.as_ref().is_some_and(|told| told.state == *s);
        let lasts = self.now.as_ref().filter(|(s, _)| !self.of_many && rule.wanted.contains(s) && !said(s)).map(|(_, since)| since + rule.hold);
        [lasts, self.away.map(|a| a + rule.settle)].into_iter().flatten().min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs what is seen, (time, state, since), asking at every second, and returns what is said: (time, change, how long).
    fn said(wanted: &[&str], hold: u64, seen: &[(u64, &str, Option<u64>)], end: u64) -> Vec<(u64, String, u64)> {
        let wanted: Vec<String> = wanted.iter().map(|s| s.to_string()).collect();
        let rule = Rule { wanted: &wanted, hold, settle: 60 };
        let (mut l, mut out) = (Lasting::default(), Vec::new());
        for t in 0..end {
            for (_, state, since) in seen.iter().filter(|(at, ..)| *at == t) {
                l.saw(state, t, *since);
            }
            let next = l.next(rule);
            let now = l.step(t, rule);
            assert!(now.is_empty() || seen.iter().any(|(at, ..)| *at == t) || next.is_some_and(|n| n <= t), "said at {t}, expected at {next:?}");
            assert!(l.next(rule).is_none_or(|n| n > t), "asked again at once: {:?} at {t}", l.next(rule));
            out.extend(now.into_iter().map(|(c, by)| (t, c, by)));
        }
        out
    }

    fn hits(of: &[(u64, &str, u64)]) -> Vec<(u64, String, u64)> {
        of.iter().map(|(t, c, by)| (*t, c.to_string(), *by)).collect()
    }

    #[test]
    fn a_state_of_one_thing_ends_when_it_ends() {
        let port = |seen: &[(u64, &str, Option<u64>)]| said(&["closed", "full"], 30, seen, 400);
        assert_eq!(port(&[(0, "listening", None), (10, "closed", None), (39, "listening", None)]), hits(&[]));
        assert_eq!(port(&[(10, "closed", None), (100, "listening", None)]), hits(&[(40, "closed", 30), (100, "back", 90)]));
        // From one named state to another: said again once the second has lasted, and over when both are.
        assert_eq!(port(&[(10, "full", None), (100, "closed", None), (200, "listening", None)]),
                   hits(&[(40, "full", 30), (130, "closed", 30), (200, "back", 190)]));
    }

    #[test]
    fn a_state_of_many_connections_ends_when_it_stays_away() {
        let db = |hold, seen: &[(u64, &str, Option<u64>)]| said(&["silent"], hold, seen, 600);
        // A busy, healthy service: some request is always under way, and none takes long.
        let busy: Vec<_> = (0..500u64).step_by(5).map(|t| (t, "silent", Some(t.saturating_sub(1)))).collect();
        assert_eq!(db(2, &busy), hits(&[]));
        // Every request hangs for 5 s and is given up. Between two of them none is old enough: still one fault.
        let mut stuck = Vec::new();
        for t in (100..200u64).step_by(10) {
            stuck.extend([(t, "silent", Some(t - 3)), (t + 5, "silent", Some(t + 5))]);
        }
        stuck.push((200, "fine", None));
        assert_eq!(db(3, &stuck), hits(&[(100, "silent", 3), (255, "back", 98)]));
    }
}

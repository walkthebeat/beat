//! A week of hourly means per counter, in a fixed ring of 168 slots (672 bytes). It stays on the host: it answers
//! the agent's question about a counter's recent shape, and will seed a model that replaces another.

const SLOTS: u64 = 168;

pub(crate) struct Hourly {
    slots: [f32; SLOTS as usize],
    /// The hour being summed (hours since the epoch), or None before the first sample.
    hour: Option<u64>,
    sum: f64,
    n: u32,
}

impl Hourly {
    pub(crate) fn new() -> Self {
        Hourly { slots: [f32::NAN; SLOTS as usize], hour: None, sum: 0.0, n: 0 }
    }

    pub(crate) fn add(&mut self, t: u64, x: f64) {
        let h = t / 3600;
        match self.hour {
            Some(cur) if h > cur => {
                self.slots[(cur % SLOTS) as usize] = (self.sum / self.n as f64) as f32;
                for gap in (cur + 1..h).take(SLOTS as usize) {
                    self.slots[(gap % SLOTS) as usize] = f32::NAN; // hours without samples
                }
                (self.hour, self.sum, self.n) = (Some(h), 0.0, 0);
            }
            Some(_) => {}
            None => self.hour = Some(h),
        }
        self.sum += x;
        self.n += 1;
    }

    /// The completed hours of the last week, oldest first: (the hour's start, the mean).
    pub(crate) fn history(&self) -> Vec<(u64, f64)> {
        let Some(cur) = self.hour else { return Vec::new() };
        (cur.saturating_sub(SLOTS - 1)..cur)
            .map(|h| (h * 3600, self.slots[(h % SLOTS) as usize] as f64))
            .filter(|(_, m)| !m.is_nan())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::Hourly;

    #[test]
    fn keeps_a_week_of_hourly_means() {
        let mut h = Hourly::new();
        for minute in 0..(10 * 24 * 60) {
            h.add(minute * 60, (minute / 60) as f64); // each hour's mean is its own number
        }
        let hist = h.history();
        assert_eq!(hist.len(), 167); // the current hour is not complete
        assert_eq!(hist.first().unwrap(), &((240 - 168) * 3600, 72.0));
        assert_eq!(hist.last().unwrap(), &(238 * 3600, 238.0));
    }

    #[test]
    fn hours_without_samples_are_left_out() {
        let mut h = Hourly::new();
        h.add(0, 1.0);
        h.add(5 * 3600, 2.0);
        assert_eq!(h.history(), vec![(0, 1.0)]);
    }
}

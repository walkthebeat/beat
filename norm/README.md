# norm

norm learns what normal looks like for each counter and event the sensor is told to watch, and says when something
departs from it. It never says whether a departure matters: that is for the agent, which investigates what the
departures add up to.

It is a library the sensor will link. It has no dependencies, reads no clock and does no I/O: observations come in
with their time, signals go out. That is what lets the same code run in the sensor and on simulated series.

## What goes in and what comes out

| in | out |
| --- | --- |
| `counter(t, name, value)`: one sample an interval (CPU, pressure, log lines per level, ...) | `Up` / `Down`: by how much, from what baseline, and a score |
| `event(t, key)`: one occurrence (a login, a program run, a file written) | `New`: an event key never seen before |
| `interval(t)`: closes the interval; each event key's count goes through its rate counter | `Back`: the departure ended, with its peak and duration |
| the order: settings, and a floor per counter, and whether the counter may adopt a new level | `NewNormal`: the departure lasted and became the baseline |
| | `Model`: the model a counter uses was chosen, and why |

Nothing is new, and nothing departs, during the first `warmup` intervals: norm is learning.

An event key keeps when it was last seen (the last 8 times) and how often. Its rate is a counter like any other,
named `rate <key>`.

An order also has bounds (`bounds.rs`): how many watchpoints, keys and hits, how long it may live, and which sources
and fields exist. They are the sensor's, and it refuses an order outside them. `docs/security.md` says why.

## The models

Each counter starts by learning for `warmup` samples, then gets a model. Both are constant space.

- **Level:** a moving mean and variance. A sample departs when it is more than `k` standard deviations away, and
  more than the counter's floor. While it departs, the baseline holds still. It is back when within half of that.
  After `adopt_after_s`, the departure becomes the new normal, unless the order says the counter may not adopt.
- **Sparse count:** for counters that were zero at least 90% of the warm-up (restarts, OOM kills). Each interval's
  count is judged as a Poisson draw at the learned rate: it departs when its chance is below 10^-4, and always on
  the first occurrence. A counter that appears after warm-up starts here, so its first value is a change.
- **Seasonal,** when the order gives the counter a rhythm (a period and a slot width): Holt-Winters with a seasonal
  deviation per slot and a failure window, as Brutlag (2000) describes and RRDtool implements. The band is the
  forecast plus or minus 2 seasonal deviations; a departure is 7 violations in the last 9 samples. The model learns
  from each sample clipped to the band (robust Holt-Winters, Gelper, Fried & Croux 2010), so the samples before an
  alarm cannot drag it. Phase I is the first period.

Each counter also keeps a week of hourly means (168 slots, `history`). They stay on the host. They answer a
question about a counter's recent shape, and will seed a model that replaces another.

Not yet: robust level, trend (growth and a projection to a bound), shift (CUSUM, for small lasting shifts), the
Poisson CUSUM for a rise in a rare rate, switching models by their own diagnostics, RRD-style archives, saving and
loading state.

## Tests on simulated series

`tests/common/sim.rs` builds a week of minutes per series, with what should fire written first. `cargo run
--example score` prints the table; the tests assert it.

| series | what | level and sparse count |
| --- | --- | --- |
| flat | a week of noise around a steady level | quiet |
| step | a 20-minute dip, then a lasting step down | 4 of 4: down, back, down, new normal |
| first | a counter that was always zero counts one | fires at that minute |
| burst | a rare count (twice a day) bursts to 5 in one minute | fires at the burst, not at the rare counts |
| restart-loop | a zero counter goes to 1 a minute and stays there | fires, then new normal after 30 minutes |
| new-event | an hourly job all week, and one login never seen before | `New` for the login only |
| daily | a smooth daily rhythm, and an off-hours burst | catches the burst; 1 false departure in a week |
| nightly | a 20-minute job at 02:00 every night | **fires every night**: the case for the seasonal model |
| nightly-hw | the same job on the seasonal model; one night missing, one off-hours burst | quiet every other night; Down on the missing night, Up on the burst |

The level model's memory is about 20 minutes (alpha 0.05). It follows a smooth daily rhythm, so a slow rise and
fall is not what defeats it: a sharp, regular job is.

## False alarms and detection delay

`cargo run --release --example arl` scores each model the way change detection is scored in the literature:
**ARL₀**, the average number of samples between false alarms on a healthy series, and **detection delay** after a
step of a given size. Each is printed next to the theoretical value for the textbook chart with known parameters.
At one sample a minute, ARL₀ = 10,080 is one false alarm per counter per week. About 25 seconds.

## Standing orders

Standing orders (an order, in code) are the sensor's instructions as data: a list of watchpoints, each the same
pipeline with every stage from a closed list (`src/order.rs`):

```
source → key → measure → model → trigger → hit
```

- **key:** the source's fields that split observations into series (`level`, `path`, `unit`).
- **measure:** `count`, `value`, `ratio` (the share matching some fields: the error ratio), `first_seen`, `each`.
  A ratio is judged as a p-chart with exact binomial limits: the chance of that many matches out of that many
  observations, so 1 error in 15 requests at night is not a 7% spike.
- **model:** `auto`, `level`, `sparse`, `seasonal`.
- **trigger:** `new`, `always`, `departure` (k, floor, adopt), `above`, `below`.

A hit says where (watchpoint and key), when, which trigger and by how much. Whether it matters is decided by
whoever receives it (dispatch). `cargo run --release --example run -- order.json observations.jsonl` prints the
hits of an order over recorded or simulated observations.

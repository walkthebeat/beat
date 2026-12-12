//! The models against simulated series: each should fire where written, and nowhere else.

#[path = "common/sim.rs"]
mod sim;

use sim::Series;

fn check(series: Series) {
    let score = sim::run(&series);
    assert!(score.missed.is_empty(), "{}: missed {:#?}", series.name, score.missed);
    assert!(score.false_.is_empty(), "{}: fired without cause {:#?}", series.name, score.false_);
    assert!(score.wrong_models.is_empty(), "{}: models {:?}", series.name, score.wrong_models);
}

#[test]
fn flat_stays_quiet() {
    check(sim::flat());
}

#[test]
fn step_fires_comes_back_and_adopts() {
    check(sim::step());
}

#[test]
fn first_occurrence_fires() {
    check(sim::first());
}

#[test]
fn burst_fires_and_rare_counts_do_not() {
    check(sim::burst());
}

#[test]
fn restart_loop_fires_then_becomes_normal() {
    check(sim::restart_loop());
}

#[test]
fn new_event_key_fires_once() {
    check(sim::new_event());
}

#[test]
fn smooth_daily_rhythm_burst_fires() {
    let score = sim::run(&sim::daily());
    assert!(score.missed.is_empty(), "missed {:#?}", score.missed);
    assert!(score.false_.len() <= 2, "fired without cause {:#?}", score.false_);
}

/// Not a goal: the level model on a sharp nightly rhythm. It fires every night; the seasonal model is to fix that.
#[test]
fn nightly_job_defeats_the_level_model() {
    let score = sim::run(&sim::nightly());
    assert!(score.false_.len() >= 12, "level fired only {} times on a nightly job", score.false_.len());
}

#[test]
fn nightly_job_on_holt_winters_is_quiet_and_catches_a_missing_night() {
    check(sim::nightly_seasonal());
}

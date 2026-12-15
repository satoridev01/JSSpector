//! The startup budget of the candidate being verified.
//!
//! The online controller's watchdog stops a whole verification when one candidate's app has not
//! answered within its startup budget, and every candidate still queued behind it is lost with it.
//! The verifier keeps the same clock, a little shorter (the controller sets it through
//! [`STARTUP_BUDGET_ENV`]), and bounds each step of a launch by what is left of it: the image build,
//! each wait for a sidecar or for the app to listen, and every relaunch. A launch that runs out of
//! time ends with an error that its candidate reports as the skip reason, so the verification moves
//! on to the next candidate instead of being killed. Unset, launches are bounded only by their own
//! fixed waits, as before.

use std::time::{Duration, Instant};

/// Seconds a candidate's app may take from the start of the candidate until it answers.
pub(super) const STARTUP_BUDGET_ENV: &str = "JSS_VERIFY_STARTUP_BUDGET_S";

#[derive(Clone, Copy)]
struct Clock {
    deadline: Option<Instant>,
    budget: Duration,
}

thread_local! {
    // Candidates are verified one at a time on one thread, and the clock follows the progress
    // events the controller's watchdog follows, so the two agree on when a launch's time is up.
    static CLOCK: std::cell::Cell<Clock> = const {
        std::cell::Cell::new(Clock {
            deadline: None,
            budget: Duration::ZERO,
        })
    };
}

pub(super) fn budget_from_env() -> Option<Duration> {
    std::env::var(STARTUP_BUDGET_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map(Duration::from_secs)
}

/// Follows one progress event: a candidate starts its clock; its app answering, or the candidate
/// finishing, stops it, so a fix proof's relaunches are never cut by the startup budget.
pub(super) fn track(event: &str, budget: Option<Duration>) {
    let clock = match event {
        "candidate_started" => Clock {
            deadline: budget.map(|budget| Instant::now() + budget),
            budget: budget.unwrap_or(Duration::ZERO),
        },
        "app_ready" | "candidate_finished" => Clock {
            deadline: None,
            budget: Duration::ZERO,
        },
        // Waiting for a build slot is not the launch's time: the clock stops while the build is
        // queued and starts over once it is admitted.
        "build_queued" => {
            CLOCK.with(|cell| {
                let mut clock = cell.get();
                clock.deadline = None;
                cell.set(clock);
            });
            return;
        }
        "build_admitted" => {
            CLOCK.with(|cell| {
                let mut clock = cell.get();
                if clock.budget > Duration::ZERO {
                    clock.deadline = Some(Instant::now() + clock.budget);
                }
                cell.set(clock);
            });
            return;
        }
        _ => return,
    };
    CLOCK.with(|cell| cell.set(clock));
}

/// What is left of the running launch's budget: `None` when no budget applies.
pub(super) fn remaining() -> Option<Duration> {
    CLOCK.with(|cell| {
        cell.get()
            .deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    })
}

/// `limit`, or less when the running launch has less time left.
pub(super) fn bounded(limit: Duration) -> Duration {
    remaining().map_or(limit, |left| left.min(limit))
}

/// Whether the running launch has used its whole budget.
pub(super) fn exhausted() -> bool {
    remaining().is_some_and(|left| left.is_zero())
}

const EXHAUSTED: &str = "the app did not start within its ";

/// The error of a launch stopped by its budget, keeping what its last attempt reported.
pub(super) fn exhausted_error(last: &str) -> String {
    let budget = CLOCK.with(|cell| cell.get().budget.as_secs());
    if last.trim().is_empty() {
        format!("{EXHAUSTED}{budget}s startup budget")
    } else {
        format!("{EXHAUSTED}{budget}s startup budget:\n{last}")
    }
}

/// `last`, the error of the attempt a launch would retry, when its budget still allows another
/// attempt (`None`); otherwise the error that ends the launch, said once however deep it was found.
pub(super) fn stop(last: &str) -> Option<String> {
    if last.starts_with(EXHAUSTED) {
        return Some(last.to_owned());
    }
    exhausted().then(|| exhausted_error(last))
}

#[cfg(test)]
pub(super) fn set_remaining_for_test(left: Option<Duration>) {
    CLOCK.with(|cell| {
        cell.set(Clock {
            deadline: left.map(|left| Instant::now() + left),
            budget: left.unwrap_or(Duration::ZERO),
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_candidate_starts_the_clock_and_its_app_answering_stops_it() {
        track("candidate_started", Some(Duration::from_secs(60)));
        let left = remaining().expect("a budgeted candidate has a deadline");
        assert!(left <= Duration::from_secs(60) && left > Duration::from_secs(55));
        assert!(bounded(Duration::from_secs(600)) <= Duration::from_secs(60));
        assert_eq!(bounded(Duration::from_secs(1)), Duration::from_secs(1));
        track("app_ready", None);
        assert_eq!(remaining(), None);
        assert_eq!(bounded(Duration::from_secs(90)), Duration::from_secs(90));
        assert!(!exhausted());
    }

    #[test]
    fn a_queued_build_stops_the_clock_and_its_admission_restarts_it() {
        track("candidate_started", Some(Duration::from_secs(60)));
        track("build_queued", None);
        assert_eq!(remaining(), None);
        track("build_admitted", None);
        let left = remaining().expect("an admitted build runs on a fresh budget");
        assert!(left > Duration::from_secs(55));
        track("candidate_finished", None);
        // Without a budget, admission starts no clock.
        track("candidate_started", None);
        track("build_admitted", None);
        assert_eq!(remaining(), None);
    }

    #[test]
    fn an_unbudgeted_candidate_is_never_exhausted() {
        track("candidate_started", None);
        assert_eq!(remaining(), None);
        assert!(!exhausted());
        track("candidate_finished", None);
    }

    #[test]
    fn a_spent_budget_names_itself_and_keeps_the_last_error() {
        set_remaining_for_test(Some(Duration::ZERO));
        assert!(exhausted());
        assert_eq!(bounded(Duration::from_secs(90)), Duration::ZERO);
        let error = exhausted_error("the app exited before it listened:\nboom");
        assert!(error.starts_with("the app did not start within its 0s startup budget:\n"));
        assert!(error.ends_with("boom"));
        assert_eq!(stop(&error).as_deref(), Some(error.as_str()));
        assert_eq!(
            stop("no listener").as_deref(),
            Some(exhausted_error("no listener").as_str())
        );
        set_remaining_for_test(Some(Duration::from_secs(60)));
        assert_eq!(stop("no listener"), None);
        assert_eq!(stop(&error).as_deref(), Some(error.as_str()));
        set_remaining_for_test(None);
    }
}

//! JavaScript in the filter of a document store: `Order.find({ $where: 'this.id == ' + id })`.
//!
//! The code runs in the database, or in a store inside of the app that gives it no `require`, and all that it
//! says is which records match. So the proof is a condition: the value ends the comparison and adds one that
//! holds, or one that does not. Six requests, out of turn and each with numbers of its own. Those whose
//! condition holds have to be answered alike, the others alike, and both not the same. An app that takes the
//! value as text cannot tell them apart, and one that repeats it differs from request to request.

use super::oracles::include_response_headers;
use super::*;

/// Whether the condition of each request holds.
const TURNS: [bool; 6] = [false, true, false, true, true, false];
/// How the code can hold the value: as a number or the whole of it, or in quotes.
const PLACES: [Option<char>; 3] = [None, Some('\''), Some('"')];

struct Asked {
    attempt: Attempt,
    response: String,
    /// The status and the answer without the value that was sent.
    told: (Option<u16>, String),
    hit: bool,
}

impl Session {
    /// The proof for `probe`, whose value stands in the code of a filter. `None` when no condition shows, also
    /// when the store has no record: then the code never runs.
    pub(super) fn exercise_filter_code(
        &self,
        probe: &Probe,
        credential: Option<&SessionCred>,
    ) -> Option<Outcome> {
        if self.db.is_some() {
            // A record for the condition: in the collection that the query of a first request names.
            self.enable_db_profiling();
            let (first, _) = payload::filter_code_attempt(probe, None, 10, false);
            let _ = self.fetch(&self.with_credential(&first, credential));
            std::thread::sleep(Duration::from_secs(2));
            self.seed_profiled_collections();
            self.seed_db();
        }
        PLACES
            .into_iter()
            .find_map(|quote| self.condition_in_a_filter(probe, quote, credential))
    }

    fn condition_in_a_filter(
        &self,
        probe: &Probe,
        quote: Option<char>,
        credential: Option<&SessionCred>,
    ) -> Option<Outcome> {
        let (mut held, mut failed) = (Vec::new(), Vec::new());
        for (turn, holds) in (0u32..).zip(TURNS) {
            // Two digits each, none of them twice.
            let number = 12 + self.nonce % 7 + turn * 13;
            let (attempt, value) = payload::filter_code_attempt(probe, quote, number, holds);
            let attempt = self.with_credential(&attempt, credential);
            self.stand_up();
            let (response, status, _) = self.fetch_meta(&attempt)?;
            let told = (status, payload::nosql_answer(&response, &[&value]));
            let asked = Asked {
                attempt,
                response,
                told,
                hit: self.last_sink_hit.get(),
            };
            if holds { &mut held } else { &mut failed }.push(asked);
        }
        let told = |all: &[Asked]| -> Vec<_> { all.iter().map(|it| it.told.clone()).collect() };
        let decides = condition_decides(&told(&held), &told(&failed));
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            let statuses = |all: &[Asked]| all.iter().map(|it| it.told.0).collect::<Vec<_>>();
            eprintln!(
                "[verify] code of a filter quote={quote:?} holds={:?} does-not={:?} decides={decides} answers={:?}",
                statuses(&held),
                statuses(&failed),
                (held.iter().chain(&failed))
                    .map(|it| it.told.1.chars().take(200).collect::<String>())
                    .collect::<Vec<_>>(),
            );
        }
        let (shown, other) = (held.pop()?, failed.pop()?);
        let hit = shown.hit && held.iter().all(|it| it.hit);
        if !self.accept_bound_effect_with_hit(decides, hit) {
            return None;
        }
        let attempt = &shown.attempt;
        Some(Outcome::Verified {
            how: format!("{} {} (a condition in `$where`)", attempt.verb, attempt.target),
            poc: Reproduction {
                command: include_response_headers(self.poc_command(attempt)),
                method: attempt.verb.to_owned(),
                target: attempt.target.clone(),
                headers: (attempt.headers.iter())
                    .map(|(name, value)| format!("{name}: {value}"))
                    .collect(),
                body: attempt.body.clone(),
                evidence: "the value runs as JavaScript in the filter of the query: it ended the comparison that \
                           it stands in and added a condition, and of six requests with different numbers the \
                           three whose condition holds were answered alike, the three whose condition does not \
                           hold alike and otherwise; whoever sends it reads the records that the filter keeps \
                           back, and can keep the store busy"
                    .to_owned(),
                response: response_excerpt(&shown.response),
                stdout: None,
                stderr: None,
                exit_code: None,
                output_safety: None,
                controls: vec![control_observation(
                    "the same with a condition that does not hold",
                    &other.attempt,
                    &other.response,
                )],
            },
        })
    }
}

/// Whether the condition decides about the answer: those with one that holds are alike and succeed, those with
/// one that does not are alike, and both are not the same.
fn condition_decides(held: &[(Option<u16>, String)], failed: &[(Option<u16>, String)]) -> bool {
    let ([yes, ..], [no, ..]) = (held, failed) else {
        return false;
    };
    let succeeds = yes.0.is_some_and(|status| (200..300).contains(&status));
    let refused = matches!(no.0, None | Some(429 | 500..));
    succeeds
        && !refused
        && yes != no
        && held.iter().all(|it| it == yes)
        && failed.iter().all(|it| it == no)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_condition_decides_only_when_every_answer_follows_it() {
        let told = |status: u16, body: &str| (Some(status), body.to_owned());
        let (all, none) = (told(200, "[1,2]"), told(200, "[]"));
        let three = |it: &(Option<u16>, String)| vec![it.clone(), it.clone(), it.clone()];
        assert!(condition_decides(&three(&all), &three(&none)));
        assert!(condition_decides(&three(&all), &three(&told(404, "none"))));
        // The app takes the value as text.
        assert!(!condition_decides(&three(&none), &three(&none)));
        // It repeats the value in a form that the comparison does not know, or counts.
        let own = [told(200, "[21]"), told(200, "[34]"), told(200, "[47]")];
        assert!(!condition_decides(&own, &three(&none)));
        assert!(!condition_decides(&three(&all), &own));
        // Over a limit, broken, or both refused.
        assert!(!condition_decides(&three(&all), &three(&told(429, ""))));
        assert!(!condition_decides(&three(&all), &three(&told(500, ""))));
        assert!(!condition_decides(&three(&told(400, "a")), &three(&none)));
        assert!(!condition_decides(&[], &[]));
    }
}

//! A second look at a proof, with the app as others have it installed.
//!
//! The verifier's requests come from the computer that the app runs on, and some routes are for that
//! one only. So the proof is repeated as a client on another computer.
//!
//! Every app is started in development mode, as its developer starts it: most need no build then.
//! Some leave a gate open in that mode, or take sign-ups in it only. What gets through there says
//! nothing about an installation. So the proof is repeated with `NODE_ENV=production`, by a second
//! process of the app beside the first, in the same container.

use super::ways_in::WaysIn;
use super::*;
use crate::verify::plan;
use crate::verify::reach::{self, Needs, Reach, Step};

/// Where the second process listens.
const PORT: u16 = 38_417;

/// Seconds that it gets to do so.
const SECONDS: u64 = 60;

/// Runs its arguments in a session of their own, and leaves the number of that session behind.
const START: &str = "echo $$ > /tmp/jss-production.pid; exec \"$@\" >/dev/null 2>&1";
/// Ends that session with all that it started. Not by the shell: some know no `kill -- -<number>`.
const STOP: &str =
    "process.kill(-require('fs').readFileSync('/tmp/jss-production.pid','utf8'),'SIGKILL')";

impl Session {
    /// What is left of the proof of `probe` where the app is installed for others, and what the look at
    /// it in production mode gave: `reproduced`, `refused`, `not-reproduced` or `not-done`.
    pub fn as_installed(
        &mut self,
        probe: &Probe,
        outcome: Outcome,
    ) -> (Outcome, Option<&'static str>) {
        let outcome = self.seen_from_afar(probe, outcome);
        self.in_production(probe, outcome)
    }

    /// What is left of the proof for a client on another computer, when the source asks where a request
    /// comes from. An app that no other computer reaches says nothing against the proof.
    fn seen_from_afar(&mut self, probe: &Probe, first: Outcome) -> Outcome {
        let Some(needed) = self.of_a_visitor(&first) else {
            return first;
        };
        if !plan::tells_its_callers(&self.root) {
            return first;
        }
        self.vantage.set(Vantage::Remote);
        let (again, seen) = self.attacked_again(probe);
        self.vantage.set(Vantage::Local);
        left_of(first, needed, again, seen, |status| {
            format!(
                "it worked only from the computer that the application runs on; a client on another one is refused (HTTP {status})"
            )
        })
    }

    /// What is left of the proof of `probe` where the app runs in production mode. An app that does not
    /// start like that says nothing against the proof, and the look is said to be not done.
    fn in_production(&mut self, probe: &Probe, first: Outcome) -> (Outcome, Option<&'static str>) {
        let not_done = matches!(first, Outcome::Verified { .. }).then_some("not-done");
        // It has an account of somebody else already, and there is no third one.
        if probe.class == jss_core::VulnClass::BrokenAccessControl {
            return (first, not_done);
        }
        let Some(needed) = self.of_a_visitor(&first) else {
            return (first, not_done);
        };
        // The second process gets a port for the one that is told by `PORT`, and for no other.
        if self.has_a_port_of_its_own()
            || self.builds_in_place()
            || !plan::tells_its_mode(&self.root)
            || !self.start_in_production()
        {
            return (first, not_done);
        }
        let port = std::mem::replace(&mut self.port, PORT);
        let page = self.own_page.borrow().clone();
        self.own_page.borrow_mut().forget_token();
        // Each process may keep its records to itself.
        self.note_other_process();
        // The sender comes anew, without the session that the proof had: both processes may use one
        // database, and an account that was made in development mode would be in it.
        let ways = self.ways.replace(WaysIn::of_somebody_else());
        let (again, seen) = self.attacked_again(probe);
        let signed_up = self.throwaway("").taken;
        self.ways.replace(ways);
        self.own_page.replace(page);
        self.note_other_process();
        self.port = port;
        self.stop_production();
        // Two processes may be more than the container's memory holds.
        if !self.container_running(&self.app) {
            let _ = self.relaunch_raw(&[]);
        }
        // An account that was made and gets no session is no word about the gate: many apps give a
        // session over HTTPS only in production, and this request came without.
        if needed == Needs::Account && signed_up && !matches!(again, Outcome::Verified { .. }) {
            return (first, not_done);
        }
        let looked = looked(&again, seen.as_ref());
        let mut left = left_of(first, needed, again, seen, |status| {
            format!(
                "it worked only while the application ran in its development mode; with NODE_ENV=production it asks for a sign-in (HTTP {status}), and no way in was found"
            )
        });
        if let Outcome::Verified { how, poc } = &mut left {
            // Whoever reads it has the app where it always listens.
            let here = format!(":{port}");
            poc.command = poc.command.replace(&format!(":{PORT}"), &here);
            if looked == "not-reproduced" {
                *how = format!(
                    "seen in development mode only: with NODE_ENV=production the same attack did not get through; {how}"
                );
            }
        }
        (left, Some(looked))
    }

    /// What the proof takes when it says that anybody can do this, or anybody with an account. What only
    /// the operator has opens the same doors everywhere.
    fn of_a_visitor(&self, proof: &Outcome) -> Option<Needs> {
        let docker = matches!(self.runtime, Runtime::Docker);
        let proven = matches!(proof, Outcome::Verified { .. });
        reach::needed().filter(|needs| docker && proven && *needs != Needs::Admin)
    }

    /// The whole attack with its controls once more: what gets through another gate is a proof of its
    /// own. The request that won first stays the one that a fix is judged by.
    fn attacked_again(&mut self, probe: &Probe) -> (Outcome, Option<Reach>) {
        let winner = self.last_verified_attempt.borrow().clone();
        let oracle = self.last_verified_read_oracle.borrow().clone();
        let sql = self.last_verified_sql.borrow().clone();
        let quote = *self.command_quote.borrow();
        let (again, seen) = reach::apart(|| self.exercise(probe));
        self.last_verified_attempt.replace(winner);
        self.last_verified_read_oracle.replace(oracle);
        self.last_verified_sql.replace(sql);
        self.command_quote.replace(quote);
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!("[verify] second look: {seen:?} {again:?}");
        }
        (again, seen)
    }

    /// Whether the app is served by a framework's development server. That one keeps its build in the
    /// project's folder, and a second one would write over what the first one serves.
    fn builds_in_place(&self) -> bool {
        let serves = |text: &str| {
            ["next dev", "nuxt dev", "astro dev", "vite"]
                .iter()
                .any(|server| text.contains(server))
        };
        let manifest = std::fs::read_to_string(self.root.join("package.json"));
        serves(&self.start_command)
            || self.start_command.contains("dev") && manifest.is_ok_and(|text| serves(&text))
    }

    /// Starts the second process. Whether it listens.
    pub(super) fn start_in_production(&self) -> bool {
        let Ok(command) = serde_json::from_str::<Vec<String>>(&self.start_command) else {
            return false;
        };
        let port = format!("PORT={PORT}");
        let mut args = vec!["exec", "-d", "-e", "NODE_ENV=production", "-e", &port];
        args.extend([self.app.as_str(), "setsid", "sh", "-c", START, "sh"]);
        args.extend(command.iter().map(String::as_str));
        if command.is_empty() || docker(&args).is_err() {
            return false;
        }
        // One that ended is waited for no longer: a setting that only production needs is not there. It
        // may stay in the list of processes, for the app may not collect what it did not start.
        let script = format!(
            "const net=require('net'),fs=require('fs'),begin=Date.now();\
             const ended=()=>{{try{{const id=fs.readFileSync('/tmp/jss-production.pid','utf8').trim();\
             return /^ [ZX]/.test(fs.readFileSync('/proc/'+id+'/stat','utf8').split(')').pop())}}catch{{return true}}}};\
             const look=()=>{{let left=2;for(const host of ['127.0.0.1','::1']){{const one=net.connect({PORT},host);\
             one.on('connect',()=>process.exit(0));one.on('error',()=>{{if(--left)return;const past=Date.now()-begin;\
             if(past>{SECONDS}000||past>3000&&ended())process.exit(1);setTimeout(look,300)}})}}}};look();"
        );
        let listens = self
            .exec(&self.app, &["node", "-e", &script])
            .is_ok_and(|output| output.status.success());
        if !listens {
            self.stop_production();
        }
        listens
    }

    pub(super) fn stop_production(&self) {
        let _ = self.exec(&self.app, &["node", "-e", STOP]);
    }
}

/// The word for what the attack on the app in production mode gave.
fn looked(again: &Outcome, seen: Option<&Reach>) -> &'static str {
    match (again, seen) {
        (Outcome::Verified { .. }, _) => "reproduced",
        (_, Some(seen)) if seen.outcome == Step::SignIn => "refused",
        _ => "not-reproduced",
    }
}

/// What a second look leaves of the `first` proof: the proof itself, the one that takes more of its
/// sender, or none when the gate stays shut. Any other answer says nothing against it.
fn left_of(
    first: Outcome,
    needed: Needs,
    again: Outcome,
    seen: Option<Reach>,
    refused: impl FnOnce(u16) -> String,
) -> Outcome {
    match (again, seen) {
        (Outcome::Verified { how, poc }, Some(seen)) if seen.needs > needed => {
            reach::replaced_by(seen);
            Outcome::Verified { how, poc }
        }
        (Outcome::Verified { .. }, _) => first,
        (_, Some(seen)) if seen.outcome == Step::SignIn => {
            let reason = refused(seen.status.unwrap_or(401));
            reach::replaced_by(seen);
            Outcome::Skipped { reason }
        }
        _ => first,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_second_look_in_production_is_said_with_one_word() {
        let proof = Outcome::Verified {
            how: "how".to_owned(),
            poc: Default::default(),
        };
        let refused = |outcome| Reach {
            outcome,
            status: Some(401),
            requests: 1,
            marker: false,
            remedies: Vec::new(),
            needs: Needs::Nothing,
        };
        let again = Outcome::NotReproduced { tried: 1 };
        assert_eq!(looked(&proof, None), "reproduced");
        assert_eq!(looked(&again, Some(&refused(Step::SignIn))), "refused");
        assert_eq!(
            looked(&again, Some(&refused(Step::Reached))),
            "not-reproduced"
        );
        assert_eq!(looked(&again, None), "not-reproduced");
    }

    #[test]
    fn a_second_look_takes_a_proof_away_only_where_the_gate_is_shut() {
        let proof = |how: &str| Outcome::Verified {
            how: how.to_owned(),
            poc: Default::default(),
        };
        let seen = |outcome, needs| {
            Some(Reach {
                outcome,
                status: Some(401),
                requests: 1,
                marker: false,
                remedies: Vec::new(),
                needs,
            })
        };
        let left =
            |again, seen| match left_of(proof("first"), Needs::Nothing, again, seen, |status| {
                format!("refused with {status}")
            }) {
                Outcome::Verified { how, .. } => how,
                Outcome::Skipped { reason } => reason,
                other => panic!("{other:?}"),
            };
        let not = || Outcome::NotReproduced { tried: 1 };
        assert_eq!(
            left(proof("same"), seen(Step::Proven, Needs::Nothing)),
            "first"
        );
        assert_eq!(
            left(proof("more"), seen(Step::Proven, Needs::Admin)),
            "more"
        );
        assert_eq!(
            left(not(), seen(Step::SignIn, Needs::Account)),
            "refused with 401"
        );
        assert_eq!(left(not(), seen(Step::Answered, Needs::Nothing)), "first");
        assert_eq!(left(not(), seen(Step::NoAnswer, Needs::Nothing)), "first");
        assert_eq!(left(not(), None), "first");
    }
}

//! Whether the app gives the record of one account to another one (see `jss_frontend::access`).
//!
//! Two accounts are made. The first one makes a record on the app's own route for it, with a text that
//! nobody can guess, and the app itself has to say that it is a private one: its list shows it to the
//! first account and not to the second, or another route of the same record serves the first account
//! and refuses the second. Then the second account asks the route of the finding for it, by its id. The
//! proof is that text in the answer, or that the record is gone or changed for its owner, on a route
//! that serves nobody without a session.
//!
//! A record that all users share passes no such test, and nothing is said of it.

use super::records::{body_with, place_of, record_id, routes_of};
use super::routes::{alike, request};
use super::ways_in::{Gate, WaysIn};
use super::*;
use crate::verify::plan::{self, Method};
use crate::verify::{payload, reach};

/// A record of the first account.
struct Owned {
    id: String,
    /// The text in it that nobody else has.
    text: String,
    make: Attempt,
}

/// How the app says that a record is its owner's alone.
struct Private {
    said: String,
    /// The request that shows the record to its owner.
    view: Attempt,
}

fn served(status: Option<u16>) -> bool {
    status.is_some_and(|status| (200..300).contains(&status))
}

impl Session {
    pub(super) fn exercise_ownership(&self, probe: &Probe) -> Outcome {
        self.take_the_record_of_another(probe)
            .unwrap_or_else(|reason| Outcome::Skipped { reason })
    }

    fn take_the_record_of_another(&self, probe: &Probe) -> Result<Outcome, String> {
        let Entry::PathParam(slot) = &probe.entry else {
            return Err("the id of the record is in no place of the path".to_owned());
        };
        let (_, collection) = place_of(probe, slot)
            .ok_or_else(|| "the path names no collection of such records".to_owned())?;
        let boot = probe.auth.clone();
        let boot = boot.unwrap_or_else(|| self.usual_sign_in());
        let owner = self
            .an_account_for(probe, &boot, &collection)
            .ok_or_else(|| "no account that a visitor can make got into the route".to_owned())?;
        let ways = self.ways.replace(WaysIn::of_somebody_else());
        let other = self.an_account_for(probe, &boot, &collection);
        self.ways.replace(ways);
        let other = other.ok_or_else(|| "the app took no second account".to_owned())?;
        let owned =
            reach::aside(|| self.record_of(&collection, slot, &owner)).ok_or_else(|| {
                "no record of an account could be made on the app's own routes".to_owned()
            })?;
        let asked = payload::with_whole_value(probe, &owned.id);
        let private = reach::aside(|| self.said_private(&collection, &asked, &owned, &owner, &other))
            .ok_or_else(|| {
                "nothing in the app says that such a record is its owner's alone: its list shows it to every account, or there is none".to_owned()
            })?;

        // A route that serves anybody has another flaw, or is open on purpose.
        let changes = matches!(probe.method, Method::Put | Method::Post | Method::Delete)
            || asked.verb != "GET";
        let mark = fresh_nonce();
        let attack = if changes && asked.verb != "DELETE" {
            let table = self.served_routes();
            let route = table.iter().find(|route| {
                alike(&route.path, &probe.path) && route.takes(probe.method, asked.verb)
            });
            let fields = route.map(|route| self.fields_of(route)).unwrap_or_default();
            let mut changed = request(asked.verb, &asked.target, Some(&body_with(&fields, &mark)));
            changed.signal = asked.signal.clone();
            changed
        } else {
            Attempt {
                body: None,
                ..asked.clone()
            }
        };
        let nobody = reach::aside(|| self.fetch_meta(&attack));
        if let Some((body, status, _)) = &nobody
            && served(*status)
            && (changes || body.contains(&owned.text))
        {
            return Err(
                "the route serves the record to everybody, also without a session".to_owned(),
            );
        }
        let attack = self.with_credential(&attack, Some(&other));
        let Some((answer, status, _)) = self.fetch_meta(&attack) else {
            return Ok(Outcome::NotReproduced { tried: 1 });
        };
        let hit = self.last_sink_hit.get();
        let accepted = status.is_some_and(|status| (200..400).contains(&status));
        let seen_by_its_owner = || {
            let (body, _, _) = reach::aside(|| self.fetch_meta(&private.view))?;
            Some(body)
        };
        let effect = match attack.verb {
            "GET" => (served(status) && answer.contains(&owned.text))
                .then(|| format!("the answer has the text `{}` of the record", owned.text)),
            "DELETE" => (accepted
                && seen_by_its_owner().is_some_and(|body| !body.contains(&owned.text)))
            .then(|| "the record is gone for its owner".to_owned()),
            _ => (accepted && seen_by_its_owner().is_some_and(|body| body.contains(&mark)))
                .then(|| format!("its owner finds the text `{mark}` of the second account in it")),
        };
        let effect = effect.filter(|_| self.accept_bound_effect_with_hit(true, hit));
        let Some(effect) = effect else {
            return Ok(Outcome::NotReproduced { tried: 1 });
        };
        let refused = nobody.and_then(|(_, status, _)| status);
        let refused = refused.map_or(String::new(), |status| format!(" (HTTP {status})"));
        self.last_verified_attempt.replace(Some(attack.clone()));
        let header = |(name, value): &(String, String)| format!("{name}: {value}");
        Ok(Outcome::Verified {
            how: format!("{} {}", attack.verb, attack.target),
            poc: Reproduction {
                command: format!(
                    "# One account makes a record:\n{}\n\n# Another account takes it by its id:\n{}",
                    self.poc_command(&owned.make),
                    self.poc_command(&attack)
                ),
                method: attack.verb.to_owned(),
                target: attack.target.clone(),
                headers: attack.headers.iter().map(header).collect(),
                body: attack.body.clone(),
                evidence: format!(
                    "a second account, which anybody can make, used the record that the first account had made with `{} {}`: {effect}. The record is private by the application's own word: {}. Without a session the route refuses{refused}",
                    owned.make.verb, owned.make.target, private.said
                ),
                response: response_excerpt(&answer),
                ..Reproduction::default()
            },
        })
    }

    /// The session of an account that the app lets in where these records are: at their list, or at the
    /// route itself, with an id that has the form of one. What is no id at all ends many an app.
    fn an_account_for(
        &self,
        probe: &Probe,
        boot: &plan::AuthBootstrap,
        collection: &str,
    ) -> Option<SessionCred> {
        let table = self.served_routes();
        let list = routes_of(collection, "GET", &table);
        let harmless = match list.first() {
            Some((path, Some(_))) => request("GET", path, None),
            _ => remedies::ordinary(payload::with_whole_value(probe, "507f1f77bcf86cd799439011")),
        };
        match self.pass_gate(probe, boot, &harmless) {
            Gate::Open(session) => Some(session),
            _ => None,
        }
    }

    /// A record that `owner` makes on the app's own route for `collection`.
    fn record_of(&self, collection: &str, slot: &str, owner: &SessionCred) -> Option<Owned> {
        let table = self.served_routes();
        let dress = |attempt: Attempt| self.with_credential(&attempt, Some(owner));
        for (path, route) in routes_of(collection, "POST", &table).iter().take(2) {
            let mut fields = route.map(|route| self.fields_of(route)).unwrap_or_default();
            if fields.is_empty() {
                let usual = ["title", "name", "content", "text", "description"];
                fields.extend(usual.map(str::to_owned));
            }
            let Some((make, answer)) = self.make_one(path, &fields, &dress) else {
                continue;
            };
            let Some(text) = learned_nonce(&make) else {
                continue;
            };
            let id = record_id(&answer, slot, collection).or_else(|| {
                let lists = routes_of(collection, "GET", &table);
                lists.iter().take(2).find_map(|(path, _)| {
                    let (body, status, _) = self.fetch_meta(&dress(request("GET", path, None)))?;
                    served(status).then(|| record_id(&body, slot, collection))?
                })
            })?;
            return Some(Owned { id, text, make });
        }
        None
    }

    /// Where the app itself keeps the record from other accounts.
    fn said_private(
        &self,
        collection: &str,
        asked: &Attempt,
        owned: &Owned,
        owner: &SessionCred,
        other: &SessionCred,
    ) -> Option<Private> {
        let table = self.served_routes();
        for (path, _) in routes_of(collection, "GET", &table).iter().take(2) {
            let list = request("GET", path, None);
            let view = self.with_credential(&list, Some(owner));
            let own = self.fetch_meta(&view);
            let others = self.fetch_meta(&self.with_credential(&list, Some(other)));
            if let (Some((own, _, _)), Some((others, status, _))) = (own, others)
                && own.contains(&owned.text)
                && served(status)
                && !others.contains(&owned.text)
            {
                return Some(Private {
                    said: format!(
                        "its list `GET {path}` shows it to its owner and not to the second account"
                    ),
                    view,
                });
            }
        }
        // The same record at another method: the page of it, or its change.
        let single = request("GET", &asked.target, None);
        let view = self.with_credential(&single, Some(owner));
        let (own, _, _) = self.fetch_meta(&view)?;
        if !own.contains(&owned.text) {
            return None;
        }
        let refused = |status: Option<u16>| matches!(status, Some(401 | 403 | 404));
        for verb in ["GET", "PUT", "PATCH"] {
            if verb == asked.verb {
                continue;
            }
            let route = table.iter().find(|route| {
                alike(&route.path, &asked.target) && route.methods.iter().any(|one| one == verb)
            });
            if route.is_none() && !table.is_empty() {
                continue;
            }
            let body = (verb != "GET").then_some(owned.make.body.as_deref().unwrap_or("{}"));
            let ask = request(verb, &asked.target, body);
            let (_, theirs, _) = self.fetch_meta(&self.with_credential(&ask, Some(other)))?;
            let (_, own, _) = self.fetch_meta(&self.with_credential(&ask, Some(owner)))?;
            if refused(theirs) && served(own) {
                let status = theirs.unwrap_or_default();
                return Some(Private {
                    said: format!(
                        "`{verb} {}` serves its owner and refuses the second account (HTTP {status})",
                        asked.target
                    ),
                    view,
                });
            }
        }
        None
    }
}

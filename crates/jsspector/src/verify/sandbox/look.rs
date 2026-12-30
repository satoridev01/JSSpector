//! The look at what arrives at the dangerous call (see [`arrives`]), and the proofs of an SQL
//! injection that are chosen by it.

use super::*;
use crate::verify::arrives::{self, Arrival, Arrives, Call, Mark, Shown};
use crate::verify::nested;
use crate::verify::sql_forms::{self, Dialect, Form, Proof};
use jss_core::VulnClass;

/// Other inputs of the route that are looked at when the reported one does not arrive.
const OTHER_INPUTS: usize = 4;

/// Seconds of the two sleeps. Together with the plain request they stay below the time that the
/// driver waits for an answer.
const SHORT_SLEEP: u64 = 3;
const LONG_SLEEP: u64 = 6;

/// One way of sending a value to the route: the input that carries it, and the encoding.
#[derive(Debug, Clone)]
pub(super) struct Way {
    probe: Probe,
    /// The body as a form instead of JSON.
    form: bool,
}

/// The attack that proved an SQL injection, kept so that a fix is tried against the same one and
/// then against the others that fit the place.
#[derive(Debug, Clone)]
pub(super) struct SqlWinner {
    way: Way,
    forms: Vec<Form>,
    won: usize,
}

/// What came back for one request.
struct Reply {
    attempt: Attempt,
    status: Option<u16>,
    body: String,
    millis: u64,
    /// The marker was hit.
    hit: bool,
    /// The app ended while it handled the request, and was started again.
    ended: bool,
    calls: Vec<Call>,
}

/// What the look at a finding says.
enum Looked {
    /// `refused`: the app took only the word without the signs.
    Here {
        arrival: Box<Arrival>,
        way: Box<Way>,
        refused: bool,
    },
    /// The call ran each time without the value.
    Absent,
    Unknown,
}

impl Session {
    /// One request of a proof, with what the marker saw.
    fn ask(
        &mut self,
        way: &Way,
        value: &str,
        credential: &mut Option<SessionCred>,
    ) -> Option<Reply> {
        let attempt = payload::with_whole_value(&way.probe, value);
        let attempt = self.with_credential(&attempt, credential.as_ref());
        let attempt = match way.form {
            true => payload::urlencoded_twin(&attempt)?,
            false => attempt,
        };
        self.last_look.borrow_mut().clear();
        let output = self.drive(&attempt).ok();
        let hit = self.last_sink_hit.get();
        let (body, meta) = output.map_or_else(Default::default, |output| {
            (
                String::from_utf8_lossy(&output.stdout).into_owned(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )
        });
        let (status, _) = parse_driver_meta(&meta);
        // A handler that throws in a callback ends the whole app: start it again, or nothing would
        // be left for the next request.
        let ended = status.is_none()
            && !crate::verify::probe_budget_refuses()
            && !self.container_running(&self.app)
            && self.start_afresh(way, credential);
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] look {} {} body={:?} -> {status:?} hit={hit} ended={ended} {}",
                attempt.verb,
                attempt.target,
                attempt.body.as_deref(),
                response_excerpt(&body)
            );
        }
        Some(Reply {
            attempt,
            status,
            body,
            millis: driver_elapsed_ms(&meta).unwrap_or_default(),
            hit,
            ended,
            calls: self.last_look.take(),
        })
    }

    /// The same app started again, with nothing left of the requests before.
    fn start_afresh(&mut self, way: &Way, credential: &mut Option<SessionCred>) -> bool {
        self.start_probe_afresh(&way.probe, credential)
    }

    pub(super) fn start_probe_afresh(
        &mut self,
        probe: &Probe,
        credential: &mut Option<SessionCred>,
    ) -> bool {
        if self.relaunch_raw(&[]).is_err() {
            return false;
        }
        self.prepare_probe_resources(probe);
        match self.credential_for(probe) {
            Ok(fresh) => {
                *credential = fresh;
                true
            }
            Err(_) => false,
        }
    }

    /// Sends the value of the look in each way that the route may take it, until the marker has
    /// seen it: with the signs of the class, without them when the app refuses it so, and as a
    /// number where it must be one.
    fn look(&mut self, probe: &Probe, credential: &mut Option<SessionCred>) -> Looked {
        let Some((mark, api)) = self
            .sink_binding
            .as_ref()
            .and_then(|binding| Some((binding.look.clone()?, binding.api.clone())))
        else {
            return Looked::Unknown;
        };
        let Some(signs) = arrives::signs(probe.class) else {
            return Looked::Unknown;
        };
        // The app takes the value out of another text, which only the list of the class can write.
        if probe.envelope.is_some()
            || probe.doc_envelope.is_some()
            || probe.text_wrap.is_some()
            || probe.decode_base64.is_some()
        {
            return Looked::Unknown;
        }
        let looked = self.look_every_way(probe, &mark, signs, &api, credential);
        // What a harmless word met is no refusal of an attack.
        self.wall.borrow_mut().forget();
        looked
    }

    fn look_every_way(
        &mut self,
        probe: &Probe,
        mark: &Mark,
        signs: &str,
        api: &str,
        credential: &mut Option<SessionCred>,
    ) -> Looked {
        let mut ran = false;
        for way in ways(probe) {
            match self.look_one_way(&way, mark, signs, api, credential) {
                (Looked::Absent, _) => {
                    // The app read this encoding, so the other one brings nothing new.
                    ran = true;
                    break;
                }
                (Looked::Unknown, true) => {
                    arrives::note(&Arrives::nowhere("unseen"));
                    return Looked::Unknown;
                }
                (Looked::Unknown, false) => {}
                (here, _) => return here,
            }
        }
        if !ran {
            return Looked::Unknown;
        }
        for probe in other_inputs(probe, &self.named_inputs) {
            let form = false;
            let way = Way { probe, form };
            if let (here @ Looked::Here { .. }, _) =
                self.look_one_way(&way, mark, signs, api, credential)
            {
                return here;
            }
        }
        arrives::note(&Arrives::nowhere("absent"));
        Looked::Absent
    }

    /// The probe with the value in the first input that reaches the call, where the finding names
    /// several and nothing else looks at what arrives: one harmless word through each, the planned
    /// one first. The planned one stays when the marker sees none of them.
    pub(super) fn by_the_input_that_arrives(
        &mut self,
        probe: Probe,
        credential: Option<&SessionCred>,
    ) -> Probe {
        let looked = arrives::signs(probe.class).is_some() && !(probe.removes || probe.creates);
        let others = crate::verify::plan::other_entries(&self.named_inputs, &probe);
        if looked || others.is_empty() || probe.method.is_remote_call() {
            return probe;
        }
        let binding = self.sink_binding.as_ref();
        let Some(mark) = binding.and_then(|binding| binding.look.clone()) else {
            return probe;
        };
        let word = match probe.class {
            VulnClass::Ssrf | VulnClass::OpenRedirect => {
                format!("http://{}.invalid/", mark.first())
            }
            _ => mark.first(),
        };
        let mut credential = credential.cloned();
        let candidates = others.into_iter().take(OTHER_INPUTS);
        let candidates = candidates.map(|entry| with_input(&probe, entry));
        for candidate in std::iter::once(probe.clone()).chain(candidates) {
            let way = Way {
                probe: candidate,
                form: false,
            };
            let mut reply = self.ask(&way, &word, &mut credential);
            // The app had ended over the input before, or did over this one, and runs again.
            if reply.as_ref().is_some_and(|reply| reply.ended) {
                reply = self.ask(&way, &word, &mut credential);
            }
            let arrived = |reply: &Reply| reply.calls.iter().any(|call| !call.found.is_empty());
            if reply.as_ref().is_some_and(arrived) {
                self.wall.borrow_mut().forget();
                return way.probe;
            }
        }
        self.wall.borrow_mut().forget();
        probe
    }

    /// The look in one way, and whether the call ran.
    fn look_one_way(
        &mut self,
        way: &Way,
        mark: &Mark,
        signs: &str,
        api: &str,
        credential: &mut Option<SessionCred>,
    ) -> (Looked, bool) {
        let class = way.probe.class;
        let climb = match class {
            VulnClass::PathTraversal => "../",
            _ => "",
        };
        let mut absent = false;
        for (value, signs) in [
            (format!("{climb}{}", mark.value(signs)), Some(signs)),
            (mark.first(), None),
            (mark.number.clone(), None),
        ] {
            // It arrived as nothing, not refused: only a number can still tell more.
            if absent && value == mark.first() {
                continue;
            }
            let Some(reply) = self.ask(way, &value, credential) else {
                break;
            };
            if !reply.hit {
                continue;
            }
            match arrives::shown(&reply.calls, mark, signs, class, api) {
                Shown::Unseen => return (Looked::Unknown, true),
                // The texts were refused before the call, so the number may have taken another way
                // through: `JSON.parse` takes it, and finds no name in it.
                Shown::Absent if value == mark.number && !absent => {
                    return (Looked::Unknown, true);
                }
                Shown::Absent => absent = true,
                Shown::Here(arrival) => {
                    let mut arrives = arrival.arrives.clone();
                    if signs.is_none() {
                        arrives.form = "cut";
                        arrives.lost = arrives::signs(class).unwrap_or_default().to_owned();
                    }
                    arrives::note(&arrives);
                    return (
                        Looked::Here {
                            arrival,
                            way: Box::new(way.clone()),
                            refused: signs.is_none(),
                        },
                        true,
                    );
                }
            }
        }
        match absent {
            true => (Looked::Absent, true),
            false => (Looked::Unknown, false),
        }
    }

    /// Proves an SQL injection with the attacks that fit the place where the value arrives. The
    /// attack that the plan mined from the source goes first where it knows the table's columns,
    /// and stands alone where the look saw nothing.
    pub(super) fn exercise_sql(
        &mut self,
        probe: &Probe,
        credential: Option<&SessionCred>,
    ) -> Outcome {
        if probe.sql.as_ref().is_some_and(|plan| plan.delete.is_some()) {
            return self.exercise_sql_planned(probe, credential);
        }
        let mut credential = credential.cloned();
        let (arrival, way, refused) = match self.look(probe, &mut credential) {
            Looked::Here {
                arrival,
                way,
                refused,
            } => (arrival, way, refused),
            Looked::Absent => {
                return no_attack_fits("the value does not arrive at the call");
            }
            Looked::Unknown => return self.exercise_sql_planned(probe, credential.as_ref()),
        };
        if arrival.arrives.place == "sql-bound" {
            return no_attack_fits("the value is bound as a parameter (sql-bound)");
        }
        let Some(place) = arrival.sql.as_ref() else {
            return self.exercise_sql_planned(probe, credential.as_ref());
        };
        let lost = if refused {
            ""
        } else {
            arrival.arrives.lost.as_str()
        };
        let mut dialects = self.dialects();
        let guarded = place.quote.filter(|quote| lost.contains(*quote));
        if let Some(quote) = guarded {
            let guard = arrives::guard(&arrival.seen, quote);
            dialects.retain(|dialect| sql_forms::ends(*dialect, guard, !lost.contains('\\')));
            if dialects.is_empty() {
                return no_attack_fits(&format!(
                    "the quote that would end the text does not arrive ({})",
                    place.word
                ));
            }
        }
        let mut tried = 0;
        if probe.sql.is_some() {
            match self.exercise_sql_planned(probe, credential.as_ref()) {
                proven @ Outcome::Verified { .. } => return proven,
                Outcome::NotReproduced { tried: planned } => tried = planned,
                Outcome::Skipped { .. } => {}
            }
        }
        let forms: Vec<Form> = dialects
            .into_iter()
            .flat_map(|dialect| match guarded {
                Some(_) => sql_forms::past_a_guard(place, dialect),
                None => sql_forms::forms(place, dialect, lost),
            })
            .collect();
        if forms.is_empty() {
            return match tried {
                0 => self.exercise_sql_planned(probe, credential.as_ref()),
                tried => Outcome::NotReproduced { tried },
            };
        }
        for (won, form) in forms.iter().enumerate() {
            tried += 2;
            if let Some(poc) = self.prove_sql(&way, form, &mut credential, true) {
                *self.last_verified_sql.borrow_mut() = Some(SqlWinner {
                    way: *way,
                    forms: forms.clone(),
                    won,
                });
                return verified(poc);
            }
        }
        Outcome::NotReproduced { tried }
    }

    /// The attacks for the place where a value arrives in a path that is read, as in
    /// [`Self::commands_in_place`]. Where the app puts a name behind the value that the source has not
    /// told, the probe gets it: the planted file then lies under that name.
    pub(super) fn paths_in_place(
        &mut self,
        probe: &mut Probe,
        credential: Option<&SessionCred>,
    ) -> Option<Result<Vec<Attempt>, Outcome>> {
        // A page's layout is no path yet when it is seen: the engine joins it to a folder.
        if probe.class != VulnClass::PathTraversal
            || matches!(probe.entry, Entry::Url)
            || probe.through == crate::verify::plan::Through::PageLayout
        {
            return None;
        }
        let mut credential = credential.cloned();
        let way = match self.look(probe, &mut credential) {
            Looked::Here {
                arrival,
                way,
                refused: false,
            } => {
                if arrival.arrives.form != "raw" {
                    return self.slash_encoded_twice(&way, &mut credential);
                }
                way
            }
            Looked::Absent => {
                return Some(Err(no_attack_fits("the value does not arrive at the call")));
            }
            Looked::Here { .. } | Looked::Unknown => return None,
        };
        // A word without an ending shows how deep the folder is, what the app puts behind the
        // value, and that it asks for no ending.
        let mark = self.sink_binding.as_ref()?.look.clone()?;
        let reply = self.ask(&way, &mark.first(), &mut credential)?;
        self.wall.borrow_mut().forget();
        let Shown::Here(plain) =
            arrives::shown(&reply.calls, &mark, None, VulnClass::PathTraversal, "")
        else {
            return None;
        };
        let after = plain.seen.after.as_str();
        let known = after.is_empty() || payload::PLANTED_SUFFIXES.contains(&after);
        let named = !known && self.canary.lies_before(after) && !after.contains(&mark.first());
        if named && !way.form && !probe.lists_dir {
            *probe = way.probe.clone().with_the_name_behind(after);
        }
        if !known || probe.lists_dir || probe.read_suffix.is_some() {
            return None;
        }
        let folders = arrives::folders(&plain.seen);
        // From a folder of the app's own; how deep that one lies is not known.
        let folders = match plain.seen.before.starts_with('/') {
            true => folders,
            false => folders + 4,
        };
        let attempts: Vec<Attempt> = payload::paths_in_place(&way.probe, folders, &self.canary)
            .iter()
            .map(|attempt| self.with_credential(attempt, credential.as_ref()))
            .filter_map(|attempt| match way.form {
                true => payload::urlencoded_twin(&attempt),
                false => Some(attempt),
            })
            .collect();
        (!attempts.is_empty()).then_some(Ok(attempts))
    }

    /// What arrives at the call now that the source is changed, for the reader of a fix. It is no
    /// proof: the attacks have failed before.
    pub fn arrives_now(&mut self, probe: &Probe) -> Option<String> {
        if !matches!(
            probe.class,
            VulnClass::SqlInjection | VulnClass::CommandInjection | VulnClass::PathTraversal
        ) || matches!(probe.entry, Entry::Url)
        {
            return None;
        }
        let known = arrives::finished();
        let mut credential = self.credential_for(probe).ok()?;
        let looked = self.look(probe, &mut credential);
        arrives::start();
        if let Some(known) = known {
            arrives::note(&known);
        }
        let how = match &looked {
            Looked::Unknown => return None,
            Looked::Absent => "the call runs without the value".to_owned(),
            Looked::Here { refused: true, .. } => {
                "the app refuses the signs of an attack and takes a plain word".to_owned()
            }
            Looked::Here { arrival, .. } => change_seen(&arrival.arrives)?,
        };
        Some(format!("with the change {how}"))
    }

    /// The probe with the name that the app puts behind the value, where only the call has shown it.
    pub fn as_proven(&self, probe: &Probe) -> Probe {
        let oracle = self.last_verified_read_oracle.borrow();
        match oracle.as_ref().and_then(payload::ReadOracle::behind) {
            Some(name) => probe.clone().with_the_name_behind(name),
            None => probe.clone(),
        }
    }

    /// The slashes did not arrive: an app that decodes the value once more after its check may still
    /// let them through when they are written as `%2F`.
    fn slash_encoded_twice(
        &mut self,
        way: &Way,
        credential: &mut Option<SessionCred>,
    ) -> Option<Result<Vec<Attempt>, Outcome>> {
        let mark = self.sink_binding.as_ref()?.look.clone()?;
        let value = format!("..%2F{}%2F{}", mark.first(), mark.second());
        let reply = self.ask(way, &value, credential)?;
        self.wall.borrow_mut().forget();
        let class = VulnClass::PathTraversal;
        match arrives::shown(&reply.calls, &mark, arrives::signs(class), class, "") {
            Shown::Here(arrival) if arrival.arrives.form != "raw" => {
                Some(Err(no_attack_fits(&format!(
                    "the value arrives without its slashes ({})",
                    arrival.arrives.place
                ))))
            }
            _ => None,
        }
    }

    /// The attacks for the place where a value arrives in a command. `Err` where none can work there,
    /// and `None` where the whole list has to be sent because the place is not known.
    pub(super) fn commands_in_place(
        &mut self,
        probe: &Probe,
        credential: Option<&SessionCred>,
    ) -> Option<Result<Vec<Attempt>, Outcome>> {
        // The folder of a path is cut off a value without a slash, and a value from the whole address
        // is tried in every part of it.
        if probe.class != VulnClass::CommandInjection
            || probe.cmd_dir_segment
            || matches!(probe.entry, Entry::Url)
        {
            return None;
        }
        *self.command_quote.borrow_mut() = None;
        let mut credential = credential.cloned();
        let (arrival, way) = match self.look(probe, &mut credential) {
            Looked::Here {
                arrival,
                way,
                refused: false,
            } => (arrival, way),
            Looked::Absent => {
                return Some(Err(no_attack_fits("the value does not arrive at the call")));
            }
            Looked::Here { .. } | Looked::Unknown => return None,
        };
        if arrival.arrives.place == "sh-arg" {
            return Some(Err(no_attack_fits(
                "the value is one argument of a program that no shell starts (sh-arg)",
            )));
        }
        let quote = arrival.shell?;
        if arrival.arrives.form == "cut" {
            return None;
        }
        let lost = arrival.arrives.lost.as_str();
        let mut fitting = way.probe.clone();
        fitting.cmd_quote = quote;
        // Text between single quotes ends with the quote alone.
        let closed = quote == Some('\'') && lost.contains('\'');
        let attempts = match closed {
            true => Vec::new(),
            false => payload::commands_in_place(&fitting, lost, &self.canary, self.nonce),
        };
        if attempts.is_empty() {
            return Some(Err(no_attack_fits(&format!(
                "no sign arrives that could end the command ({})",
                arrival.arrives.place
            ))));
        }
        *self.command_quote.borrow_mut() = Some(quote);
        let attempts = attempts
            .iter()
            .filter_map(|attempt| {
                let attempt = self.with_credential(attempt, credential.as_ref());
                match way.form {
                    true => payload::urlencoded_twin(&attempt),
                    false => Some(attempt),
                }
            })
            .collect();
        Some(Ok(attempts))
    }

    /// The databases that the app may use: those started for it, and SQLite when there is none or
    /// the app has a driver for it as well.
    fn dialects(&self) -> Vec<Dialect> {
        use crate::verify::services::SqlKind;
        let mut dialects: Vec<Dialect> = Vec::new();
        for (_, sidecar) in &self.sql {
            let dialect = match sidecar.kind {
                SqlKind::Postgres => Dialect::Postgres,
                SqlKind::Mysql => Dialect::Mysql,
            };
            if !dialects.contains(&dialect) {
                dialects.push(dialect);
            }
        }
        let sqlite = || {
            std::fs::read_to_string(self.installed.join("package.json"))
                .is_ok_and(|package| package.contains("sqlite") || package.contains("libsql"))
        };
        if dialects.is_empty() || sqlite() {
            dialects.push(Dialect::Sqlite);
        }
        dialects
    }

    /// A number of its own for each request, and two factors whose product no request names.
    fn sql_numbers(&self) -> (u32, (u64, u64)) {
        let serial = self.sql_serial.get() + 1;
        self.sql_serial.set(serial);
        let seed = format!("{}{serial}", self.canary.token)
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
            });
        // The first is no 32-bit number, so every database multiplies in 64 bits.
        let factors = (
            2_200_000_000 + seed % 1_700_000_000,
            1001 + (seed >> 40) % 8000,
        );
        (700_000 + serial, factors)
    }

    /// One proof by one attack. `again`: a condition has to hold twice more on a freshly started app,
    /// for a page that shows one of two texts by chance passes one time in sixteen. The replay of a
    /// proof against a fix, which has just started the app, asks once.
    fn prove_sql(
        &mut self,
        way: &Way,
        form: &Form,
        credential: &mut Option<SessionCred>,
        again: bool,
    ) -> Option<Reproduction> {
        match form.proof {
            Proof::Computed => self.prove_computed(way, form, credential),
            Proof::Condition { plain } => {
                let poc = self.split_by_truth(way, form, plain, true, credential)?;
                if again {
                    if !self.start_afresh(way, credential) {
                        return None;
                    }
                    for first in [false, true] {
                        self.split_by_truth(way, form, plain, first, credential)?;
                    }
                }
                Some(poc)
            }
            Proof::Sleep => {
                let poc = self.late_by_sleep(way, form, true, credential)?;
                if again {
                    self.late_by_sleep(way, form, false, credential)?;
                }
                Some(poc)
            }
        }
    }

    /// The answer holds the product of two numbers. Whoever only reflects or cleans the value has
    /// the factors, never the product.
    fn prove_computed(
        &mut self,
        way: &Way,
        form: &Form,
        credential: &mut Option<SessionCred>,
    ) -> Option<Reproduction> {
        let (id, factors) = self.sql_numbers();
        let product = (factors.0 * factors.1).to_string();
        let attack = self.ask(way, &form.computed(id, factors), credential)?;
        if !attack.body.contains(&product) {
            return None;
        }
        let plain = self.ask(way, &form.plain(id), credential)?;
        if plain.body.contains(&product)
            || attack.attempt.target.contains(&product)
            || !self.accept_bound_effect_with_hit(true, attack.hit)
        {
            return None;
        }
        let evidence = format!(
            "the answer holds {product}, the product of {} and {}: the request carries only the two \
             factors, inside the value that the statement was built with, so the database worked it \
             out; the answer to a plain value does not hold it",
            factors.0, factors.1
        );
        Some(self.sql_poc(&attack, evidence, &[("a plain value", &plain)]))
    }

    /// Four requests that differ only in whether the condition they carry is true, and one with a
    /// plain value: the answers must split by the truth, with the plain value on its own side. Each
    /// of them must have run the statement.
    fn split_by_truth(
        &mut self,
        way: &Way,
        form: &Form,
        plain_side: bool,
        first: bool,
        credential: &mut Option<SessionCred>,
    ) -> Option<Reproduction> {
        let mut legs = Vec::new();
        for truth in [first, !first, first, !first] {
            let (id, factors) = self.sql_numbers();
            let value = form.condition(id, truth, factors);
            let reply = self.ask(way, &value, credential)?;
            if !(reply.hit || reply.ended) {
                return None;
            }
            legs.push((id, value, reply));
            // The first pair already shows whether the condition matters at all.
            if let [one, other] = legs.as_slice()
                && alike(one, other)
            {
                return None;
            }
        }
        let (id, _) = self.sql_numbers();
        let value = form.plain(id);
        let plain = (id, value.clone(), self.ask(way, &value, credential)?);
        let [a, b, c, d] = legs.as_slice() else {
            return None;
        };
        let (own, other) = if plain_side == first { (a, b) } else { (b, a) };
        let split = |same: &dyn Fn(&Leg, &Leg) -> bool| {
            same(a, c) && same(b, d) && !same(a, b) && same(own, &plain) && !same(other, &plain)
        };
        if !(split(&exactly_alike) || split(&alike))
            || plain.2.status.is_none()
            || !self.accept_bound_effect_with_hit(true, plain.2.hit)
        {
            return None;
        }
        let (own, other, more) = if plain_side == first {
            (a, b, [c, d])
        } else {
            (b, a, [d, c])
        };
        let evidence = format!(
            "the answers follow the truth of a condition that only the database can have worked \
             out: `{}` and `{}` differ in nothing but whether the product is right, two values of \
             each kind were answered in two different ways, and a plain value was answered like the \
             {} ones",
            condition_in(&own.1),
            condition_in(&other.1),
            if plain_side { "true" } else { "false" }
        );
        let label = |truth: bool| {
            if truth {
                "a true condition"
            } else {
                "a false condition"
            }
        };
        Some(self.sql_poc(
            &other.2,
            evidence,
            &[
                (label(plain_side), &own.2),
                (label(plain_side), &more[0].2),
                (label(!plain_side), &more[1].2),
                ("a plain value", &plain.2),
            ],
        ))
    }

    /// The answer to a short and to a long sleep is as late as each of them is long. The one to a
    /// plain value is not, nor is the one to the long sleep behind a condition that is false.
    fn late_by_sleep(
        &mut self,
        way: &Way,
        form: &Form,
        short_first: bool,
        credential: &mut Option<SessionCred>,
    ) -> Option<Reproduction> {
        let (id, factors) = self.sql_numbers();
        let order = match short_first {
            true => [SHORT_SLEEP, LONG_SLEEP],
            false => [LONG_SLEEP, SHORT_SLEEP],
        };
        let first = self.ask(way, &form.sleep(id, true, factors, order[0]), credential)?;
        if !first.hit || first.millis < order[0] * 900 {
            return None;
        }
        let second = self.ask(way, &form.sleep(id, true, factors, order[1]), credential)?;
        let awake = self.ask(way, &form.sleep(id, false, factors, LONG_SLEEP), credential)?;
        let plain = self.ask(way, &form.plain(id), credential)?;
        let (short, long) = match short_first {
            true => (&first, &second),
            false => (&second, &first),
        };
        if !slept([plain.millis, awake.millis], short.millis, long.millis)
            || !awake.hit
            || plain.status.is_none()
            || !self.accept_bound_effect_with_hit(true, second.hit)
        {
            return None;
        }
        let evidence = format!(
            "the answer is as late as the sleep that the value asks the database for: {} ms for \
             {SHORT_SLEEP} seconds and {} ms for {LONG_SLEEP} seconds, but {} ms for the same \
             {LONG_SLEEP} seconds behind a condition that is false, and {} ms for a plain value",
            short.millis, long.millis, awake.millis, plain.millis
        );
        Some(self.sql_poc(
            long,
            evidence,
            &[
                ("a shorter sleep", short),
                ("the same sleep behind a false condition", &awake),
                ("a plain value", &plain),
            ],
        ))
    }

    fn sql_poc(&self, attack: &Reply, evidence: String, others: &[(&str, &Reply)]) -> Reproduction {
        let attempt = &attack.attempt;
        Reproduction {
            command: self.poc_command(attempt),
            method: attempt.verb.to_owned(),
            target: attempt.target.clone(),
            headers: attempt
                .headers
                .iter()
                .map(|(name, value)| format!("{name}: {value}"))
                .collect(),
            body: attempt.body.clone(),
            evidence,
            response: response_excerpt(&attack.body),
            stdout: None,
            stderr: None,
            exit_code: None,
            output_safety: None,
            controls: others
                .iter()
                .map(|(label, reply)| control_observation(label, &reply.attempt, &reply.body))
                .collect(),
        }
    }

    /// The attack that proved the injection, once more. The app was started for it.
    pub(super) fn replay_sql(&mut self, winner: &SqlWinner) -> Outcome {
        self.replay_sql_forms(winner, |at| at == winner.won)
    }

    /// The other attacks for the same place: a fix that stops one text can let another through.
    pub(super) fn replay_sql_siblings(&mut self) -> Option<Outcome> {
        let winner = self.last_verified_sql.borrow().clone()?;
        if winner.forms.len() < 2 {
            return None;
        }
        self.driver_errors.borrow_mut().clear();
        self.driver_successes.set(0);
        self.proof_sink_hit.set(false);
        self.unbound_effect.set(false);
        let outcome = self.replay_sql_forms(&winner, |at| at != winner.won);
        Some(self.qualify_sink_binding(outcome))
    }

    fn replay_sql_forms(&mut self, winner: &SqlWinner, which: impl Fn(usize) -> bool) -> Outcome {
        let mut credential = match self.credential_for(&winner.way.probe) {
            Ok(credential) => credential,
            Err(outcome) => return *outcome,
        };
        let mut tried = 0;
        for (_, form) in winner.forms.iter().enumerate().filter(|(at, _)| which(*at)) {
            tried += 2;
            if let Some(poc) = self.prove_sql(&winner.way, form, &mut credential, false) {
                return verified(poc);
            }
        }
        Outcome::NotReproduced { tried }
    }
}

type Leg = (u32, String, Reply);

/// The same status and the same text apart from what was sent.
fn exactly_alike(one: &Leg, other: &Leg) -> bool {
    one.2.status == other.2.status && without_echo(one) == without_echo(other)
}

/// The same apart from numbers as well: a time, the id of a new row, a counter.
fn alike(one: &Leg, other: &Leg) -> bool {
    one.2.status == other.2.status
        && without_numbers(&without_echo(one)) == without_numbers(&without_echo(other))
}

/// A body without the value that was sent, in the spellings in which a program shows it.
fn without_echo((id, value, reply): &Leg) -> String {
    let json = serde_json::to_string(value).unwrap_or_default();
    let html = value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    let mut body = reply.body.clone();
    for text in [
        value.clone(),
        json.trim_matches('"').to_owned(),
        html.replace('\'', "&#39;"),
        html.replace('\'', "&#x27;"),
        html,
        payload::encode(value),
        id.to_string(),
    ] {
        body = body.replace(&text, "");
    }
    body
}

fn without_numbers(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for sign in text.chars() {
        if !sign.is_ascii_digit() {
            out.push(sign);
        } else if !out.ends_with('0') {
            out.push('0');
        }
    }
    out
}

/// The condition in a value, for the evidence.
fn condition_in(value: &str) -> &str {
    let numbers = |c: char| c.is_ascii_digit() || matches!(c, '*' | '=');
    value
        .split(|c| !numbers(c))
        .find(|part| part.contains('*') && part.contains('='))
        .unwrap_or(value)
}

/// Whether the delays, in milliseconds, follow the two sleeps: each at least nine tenths of its own,
/// the long one later than the short one by most of their difference, and the short one later than
/// both the plain value and the sleep behind a false condition by most of its length.
fn slept(others: [u64; 2], short: u64, long: u64) -> bool {
    let plain = others.into_iter().max().unwrap_or_default();
    short >= SHORT_SLEEP * 900
        && long >= LONG_SLEEP * 900
        && long.saturating_sub(short) >= (LONG_SLEEP - SHORT_SLEEP) * 700
        && short >= plain + SHORT_SLEEP * 800
}

/// What keeps an attack from working at the place of a value, in words. `None` where the look shows
/// no reason: the change works in another way.
fn change_seen(arrives: &Arrives) -> Option<String> {
    let lost = arrives.lost.trim();
    match (arrives.place, arrives.form) {
        ("sql-bound", _) => Some("the value is bound as a parameter".to_owned()),
        ("sh-arg", _) => {
            Some("the value is one argument of a program, and no shell reads it".to_owned())
        }
        (_, "changed") if !lost.is_empty() => Some(format!(
            "these signs of the value do not arrive as they were sent: {lost}"
        )),
        (_, "cut") => Some("only a part of the value arrives".to_owned()),
        _ => None,
    }
}

fn no_attack_fits(why: &str) -> Outcome {
    Outcome::Skipped {
        reason: format!("no attack fits: {why}"),
    }
}

fn verified(poc: Reproduction) -> Outcome {
    Outcome::Verified {
        how: format!("{} {}", poc.method, poc.target),
        poc,
    }
}

/// The planned way first; a body also as a form. Where the source names no field for the body, each
/// one that the route is known to read.
fn ways(probe: &Probe) -> Vec<Way> {
    let probes = match &probe.entry {
        Entry::Body(None) if probe.class == VulnClass::SqlInjection => {
            let mut names: Vec<String> = probe
                .sql
                .iter()
                .filter_map(|plan| plan.identifier_field.clone())
                .chain(probe.siblings.iter().map(|(name, _)| name.clone()))
                .collect();
            names.dedup();
            names.truncate(OTHER_INPUTS);
            if names.is_empty() {
                names.push("id".to_owned());
            }
            names
                .into_iter()
                .map(|name| with_input(probe, Entry::Body(Some(name))))
                .collect()
        }
        _ => vec![probe.clone()],
    };
    let body = matches!(probe.entry, Entry::Body(_))
        && !probe.method.is_remote_call()
        && probe.multipart.is_none()
        && probe.element_body.is_none();
    let encodings: &[bool] = if body { &[false, true] } else { &[false] };
    encodings
        .iter()
        .flat_map(|form| {
            probes.iter().map(|probe| Way {
                probe: probe.clone(),
                form: *form,
            })
        })
        .collect()
}

/// The probe with the value in another of the inputs that the finding names, then in one of those
/// that its request carries.
fn other_inputs(probe: &Probe, named: &[jss_core::InputLoc]) -> Vec<Probe> {
    let entry = |name: &String| match &probe.entry {
        Entry::Query(_) => Some(Entry::Query(name.clone())),
        Entry::Body(Some(_)) => Some(Entry::Body(Some(name.clone()))),
        _ => None,
    };
    let mut entries = crate::verify::plan::other_entries(named, probe);
    for beside in probe.siblings.iter().filter_map(|(name, _)| entry(name)) {
        if !entries.contains(&beside) {
            entries.push(beside);
        }
    }
    let entries = entries.into_iter().take(OTHER_INPUTS);
    entries.map(|entry| with_input(probe, entry)).collect()
}

/// `probe` with the value in `entry`; the input that carried it gets an ordinary one.
fn with_input(probe: &Probe, entry: Entry) -> Probe {
    let mut changed = probe.clone();
    let own = match (&probe.entry, &entry) {
        (
            Entry::Query(own) | Entry::Body(Some(own)),
            Entry::Query(name) | Entry::Body(Some(name)),
        ) if *own != nested::top(name) => Some(own.clone()),
        _ => None,
    };
    if let Entry::Query(name) | Entry::Body(Some(name)) = &entry {
        changed.siblings.retain(|(sibling, _)| sibling != name);
    }
    if let Some(own) = own {
        changed.siblings.push((own, "1".to_owned()));
    }
    // The fields beside the old input stay in the part of the request that they belong to.
    match (&probe.entry, &entry) {
        (Entry::Query(_), Entry::Query(_)) | (Entry::Body(_), Entry::Body(_)) => {}
        (Entry::Query(_), other) => {
            let beside = std::mem::take(&mut changed.siblings);
            for (name, value) in &beside {
                let sep = if changed.path.contains('?') { '&' } else { '?' };
                let pair = payload::in_query(name, value);
                changed.path = format!("{}{sep}{pair}", changed.path);
            }
            if matches!(other, Entry::Body(_)) {
                changed.siblings = std::mem::take(&mut changed.body_requires);
            }
        }
        (Entry::Body(_), _) => {
            changed.body_requires = std::mem::take(&mut changed.siblings);
        }
        (_, Entry::Body(_)) => {
            changed.siblings = std::mem::take(&mut changed.body_requires);
        }
        _ => {}
    }
    changed.entry = entry;
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::payload::tests::probe;

    fn leg(id: u32, value: &str, status: u16, body: &str) -> Leg {
        let probe = probe(
            VulnClass::SqlInjection,
            "/items",
            Entry::Query("q".to_owned()),
        );
        let reply = Reply {
            attempt: payload::with_whole_value(&probe, value),
            status: Some(status),
            body: body.to_owned(),
            millis: 0,
            hit: true,
            ended: false,
            calls: Vec::new(),
        };
        (id, value.to_owned(), reply)
    }

    #[test]
    fn answers_are_compared_without_what_was_sent() {
        let one = leg(
            700_001,
            "700001' AND 2*3=6",
            200,
            "none for 700001' AND 2*3=6",
        );
        let two = leg(
            700_002,
            "700002' AND 5*7=35",
            200,
            "none for 700002' AND 5*7=35",
        );
        assert!(exactly_alike(&one, &two));
        let shown = |id: u32, text: &str| {
            leg(
                id,
                &format!("{id}' AND \"a\"<b"),
                200,
                &text.replace("ID", &id.to_string()),
            )
        };
        for text in [
            "<p>ID&#39; AND &quot;a&quot;&lt;b</p>",
            "<p>ID&#x27; AND &quot;a&quot;&lt;b</p>",
            "<p>ID' AND &quot;a&quot;&lt;b</p>",
            r#"{"q":"ID' AND \"a\"<b"}"#,
            "/items?q=ID%27%20AND%20%22a%22%3Cb",
            "row ID",
        ] {
            assert!(
                exactly_alike(&shown(700_001, text), &shown(700_002, text)),
                "{text}"
            );
        }
        // Another status, another text, or a number of the app's own is a difference.
        let plain = |status, body: &str| leg(700_003, "x", status, body);
        assert!(!alike(&plain(200, "a"), &plain(500, "a")));
        assert!(!alike(&plain(200, "a"), &plain(200, "b")));
        assert!(!exactly_alike(
            &plain(200, "took 12 ms"),
            &plain(200, "took 7 ms")
        ));
        assert!(alike(&plain(200, "took 12 ms"), &plain(200, "took 7 ms")));
        assert!(!alike(&plain(200, "[]"), &plain(200, "[1]")));
    }

    #[test]
    fn a_delay_counts_when_it_follows_both_sleeps() {
        assert!(slept([12, 9], 3015, 6014));
        assert!(slept([400, 380], 3420, 6390));
        // An app that is slow, one that waits for a fixed time, one that waits longer each time.
        assert!(!slept([3000, 3000], 3015, 6014));
        assert!(!slept([10, 10], 5000, 5000));
        assert!(!slept([10, 10], 3015, 4500));
        assert!(!slept([10, 10], 1500, 6014));
        assert!(!slept([10, 10], 6014, 3015));
        // One that waits itself, for as long as the number in the value says.
        assert!(!slept([10, 6012], 3015, 6014));
    }

    /// Stands for an app with a database: it works out the numbers in the value itself. Only the
    /// answers of `/database` and `/silent` are those of a statement that the value has changed.
    const STAND_IN: &str = r#"const http = require('http');
const fs = require('fs');
const db = { all(text) { return text; } };
const asked = () => {
  fs.appendFileSync(__dirname + '/asked', '.');
  return fs.readFileSync(__dirname + '/asked').length;
};
let shown = '';
http.createServer((req, res) => {
  const { pathname, searchParams } = new URL(req.url, 'http://app');
  const value = searchParams.get('q') || '';
  if (pathname !== '/elsewhere')
    db.all(value);
  const [, a, b, c] = /(\d+)\*(\d+)(?:=(\d+))?/.exec(value) || [];
  const product = a ? String(BigInt(a) * BigInt(b)) : '';
  const row = c === product && product ? 'a row' : 'none';
  const answers = {
    '/database': () => (c ? row : `none ${product}`.trim()),
    '/silent': () => row,
    '/elsewhere': () => (c ? row : `none ${product}`.trim()),
    '/history': () => (shown += ` ${product}`),
    '/digits': () => value.replace(/[^0-9]/g, ''),
    '/uneven': () => (asked() === 4 ? 'busy' : row),
    '/chance': () => (asked() <= 10 ? row : 'none'),
  };
  res.end(answers[pathname] ? answers[pathname]() : 'ok');
}).listen(process.env.PORT);
"#;

    #[test]
    fn a_proof_holds_for_a_database_and_for_nothing_that_looks_like_one() {
        let _serial = crate::verify::sandbox::tests::local_listeners();
        if !command_available("node") {
            eprintln!("the proofs of an SQL injection: skipped (needs node)");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let package =
            r#"{"name":"stand-in","version":"1.0.0","scripts":{"start":"node server.js"}}"#;
        std::fs::write(dir.path().join("package.json"), package).unwrap();
        std::fs::write(dir.path().join("server.js"), STAND_IN).unwrap();
        let root = std::path::Path::new("");
        let mut session = Session::start_local(dir.path(), root, None, &[], None).unwrap();
        let line = 1 + STAND_IN
            .lines()
            .position(|line| line == "    db.all(value);")
            .unwrap();
        let bound = session.activate_sink(&finding_at("server.js", "db.all", line as u32, 5));

        // The first attack for named columns and for a `*`: a product, and a condition.
        let of = |columns: &str| {
            let before = format!("SELECT {columns} FROM items WHERE name = '");
            let place = arrives::sql_place(&before, "'").unwrap();
            sql_forms::forms(&place, Dialect::Sqlite, "").remove(0)
        };
        let (math, truth) = (of("name"), of("*"));
        let ways = |path: &str| Way {
            probe: probe(VulnClass::SqlInjection, path, Entry::Query("q".to_owned())),
            form: false,
        };
        let mut wrong = Vec::new();
        for (path, form, holds) in [
            ("/database", &math, true),
            ("/database", &truth, true),
            // The right answer, but the statement did not run.
            ("/elsewhere", &math, false),
            ("/elsewhere", &truth, false),
            // The product comes back for any value, or the factors alone do.
            ("/history", &math, false),
            ("/digits", &math, false),
            ("/silent", &math, false),
            // One of the five answers is another, or they are right only for two rounds.
            ("/uneven", &truth, false),
            ("/chance", &truth, false),
        ] {
            let _ = std::fs::remove_file(dir.path().join("asked"));
            if session
                .prove_sql(&ways(path), form, &mut None, true)
                .is_some()
                != holds
            {
                wrong.push((path, form.proof));
            }
        }
        // A fix that stops the first attack lets the other one through.
        *session.last_verified_sql.borrow_mut() = Some(SqlWinner {
            way: ways("/silent"),
            forms: vec![math, truth],
            won: 0,
        });
        let winner = session.last_verified_sql.borrow().clone().unwrap();
        let same = session.replay_sql(&winner);
        let other = session.replay_sql_siblings();
        session.teardown();
        assert_eq!(bound, Ok(()));
        assert!(wrong.is_empty(), "{wrong:?}");
        assert!(matches!(same, Outcome::NotReproduced { .. }), "{same:?}");
        assert!(matches!(other, Some(Outcome::Verified { .. })), "{other:?}");
    }

    fn finding_at(file: &str, api: &str, line: u32, col: u32) -> jss_core::Finding {
        use jss_core::{Auth, Finding, Severity, SinkLoc, SourceLoc};
        let route = "GET /database";
        Finding {
            file: file.to_owned(),
            sink: SinkLoc {
                file: None,
                api: api.to_owned(),
                arg: "value".to_owned(),
                line,
                col,
            },
            class: VulnClass::SqlInjection,
            severity: Severity::High,
            confidence: "certain",
            auth: Auth::NoneDetected,
            function: route.to_owned(),
            entry: Some(route.to_owned()),
            entry_at: None,
            source: SourceLoc {
                kind: "http",
                expr: "searchParams".to_owned(),
                line,
                col,
                inputs: Vec::new(),
            },
            stored_by: None,
            trace: Vec::new(),
            key: "stand-in".to_owned(),
            fingerprint: "stand-in-statement".to_owned(),
        }
    }

    #[test]
    fn a_change_is_described_by_what_arrives() {
        let seen = |form: &'static str, lost: &str, place: &'static str| {
            change_seen(&Arrives {
                form,
                lost: lost.to_owned(),
                place,
                calls: 1,
            })
        };
        assert_eq!(
            seen("raw", "", "sql-bound").as_deref(),
            Some("the value is bound as a parameter")
        );
        assert!(seen("raw", "", "sh-arg").unwrap().contains("no shell"));
        assert!(
            seen("changed", "'", "sql-single")
                .unwrap()
                .ends_with("sent: '")
        );
        assert!(seen("cut", "/", "path-tail").unwrap().contains("part"));
        // The look shows no reason, so nothing is said.
        assert_eq!(seen("raw", "", "sql-single"), None);
    }

    #[test]
    fn the_evidence_names_the_condition_alone() {
        assert_eq!(
            condition_in("7' AND (CASE WHEN 2200000123*1009=2219800124107 THEN 1 END)=1"),
            "2200000123*1009=2219800124107"
        );
        assert_eq!(condition_in("plain"), "plain");
    }

    #[test]
    fn a_value_goes_through_each_input_that_the_route_reads() {
        let names = |ways: &[Way]| -> Vec<(String, bool)> {
            ways.iter()
                .map(|way| (format!("{:?}", way.probe.entry), way.form))
                .collect()
        };
        let query = |name: &str| Entry::Query(name.to_owned());
        let body = |name: &str| Entry::Body(Some(name.to_owned()));
        let mut get = probe(VulnClass::SqlInjection, "/items", query("q"));
        get.siblings = vec![
            ("sort".to_owned(), "name".to_owned()),
            ("page".to_owned(), "2".to_owned()),
        ];
        assert_eq!(names(&ways(&get)), [(format!("{:?}", query("q")), false)]);
        let named = |path: &[&str], part| jss_core::InputLoc {
            part,
            path: path.iter().map(|&step| step.to_owned()).collect(),
        };
        let named = [named(&["q"], "query"), named(&["filter", "id"], "body")];
        // Not in the body of a GET.
        assert_eq!(other_inputs(&get, &named)[0].entry, query("sort"));
        let mut any = get.clone();
        any.method = crate::verify::plan::Method::Any;
        let first = &other_inputs(&any, &named)[0];
        assert_eq!(first.entry, body("/filter/id"));
        assert_eq!(first.siblings, []);
        assert_eq!(first.path, "/items?sort=name&page=2&q=1");
        let back = with_input(first, query("q"));
        assert_eq!((back.siblings.len(), back.body_requires.len()), (0, 1));
        // Nor does a field stay beside what lies in it.
        let mut whole = first.clone();
        whole.entry = body("filter");
        whole.siblings.clear();
        assert_eq!(with_input(&whole, body("/filter/{}/id")).siblings, []);
        let others = other_inputs(&get, &[]);
        assert_eq!(others.len(), 2);
        assert_eq!(others[0].entry, query("sort"));
        // The input of the finding stays in the request with an ordinary value.
        assert_eq!(
            others[0].siblings,
            [
                ("page".to_owned(), "2".to_owned()),
                ("q".to_owned(), "1".to_owned())
            ]
        );

        let mut post = probe(VulnClass::SqlInjection, "/items", Entry::Body(None));
        post.method = crate::verify::plan::Method::Post;
        post.siblings = vec![("email".to_owned(), "a".to_owned())];
        assert_eq!(
            names(&ways(&post)),
            [
                (format!("{:?}", body("email")), false),
                (format!("{:?}", body("email")), true)
            ]
        );
    }
}

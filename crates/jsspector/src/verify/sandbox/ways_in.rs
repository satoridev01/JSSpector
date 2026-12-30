//! The ways into the running app for a route that asks for a sign-in.
//!
//! First the account that any visitor can make (see [`super::auth`]). Where that opens nothing, what
//! only the operator of an installation has: the first account of a new installation, the value that
//! this run itself gave to a setting, a token signed with such a value, an account that comes with
//! the app. The record then says that the sender needs the operator's rights (`admin`): the flaw
//! behind the gate is the same, but nobody else gets to it.
//!
//! A way in only prepares a request. Whether a finding is proven is decided by the same oracles as
//! without one. A route that lets a visitor's account in and refuses it for its role is protected as
//! its maker meant it: nothing further is tried there.

use super::auth::Account;
use super::*;
use crate::verify::plan::{self, AuthBootstrap};
use crate::verify::reach::{self, Needs, Step};
use jss_core::VulnClass;
use std::cell::Cell;

/// What is known about the gate of the running app; kept for all its findings.
#[derive(Default)]
pub(super) struct WaysIn {
    /// Every session that a way gave, also where it opened another route only.
    entrances: Vec<Entrance>,
    /// How many of the ways were gone through: none of them is tried twice for one app and one
    /// place to sign in.
    gone: usize,
    /// Where the routes so far say that people sign in, and under which cookie.
    boots: Vec<AuthBootstrap>,
    /// The app was started again since: sessions that it kept in its memory are lost.
    restarted: bool,
    /// The project's seed script was run since the app started.
    seeded: bool,
    /// The addresses of the accounts that the app took. Its database may outlive a new start, and
    /// then their sign-up is refused.
    accounts: Vec<String>,
    /// The refusals of the finding at hand, watched once no way in was found for it.
    refusals: Option<Refusals>,
    /// The accounts that are made from now on belong to somebody else.
    somebody_else: bool,
    /// What the app answered to those who wanted to sign in or up and could not, once each.
    said: Vec<String>,
    /// The settings that a gate without a way in compares with, and that the app does not have.
    missing: Vec<String>,
}

impl WaysIn {
    /// Nothing is known yet, and no account of before is used.
    pub(super) fn of_somebody_else() -> Self {
        Self {
            somebody_else: true,
            ..Self::default()
        }
    }
}

#[derive(Clone)]
struct Entrance {
    session: SessionCred,
    needs: Needs,
    remedy: &'static str,
    /// The cookie that the session was made for (see [`AuthBootstrap::cookie`]).
    cookie: String,
}

/// Equal refusals in a row.
#[derive(Default)]
struct Refusals {
    last: Option<(u16, String)>,
    count: usize,
}

/// For so many places to sign in the ways are gone through.
const MAX_BOOTS: usize = 3;

/// After so many equal refusals the rest of a finding's requests is not sent.
const EQUAL_REFUSALS: usize = 3;

/// How a route answers to a session.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// How far the request got behind the gate.
    Passed(Step, Option<u16>),
    /// Known, and refused for what it may do; `true` when the refusal says so in words.
    WrongRole(bool),
    Refused(Option<u16>),
}

/// What became of a finding at the gate of its route.
pub(super) enum Gate {
    Open(SessionCred),
    /// `true` when the refusal of the account names the role that it has not.
    WrongRole(bool),
    /// With the status that a session got which the app itself gave out, if there was one.
    Shut(Option<u16>),
}

/// A session that the gate took, where another one like it was refused.
struct Opened {
    session: SessionCred,
    needs: Needs,
    step: Step,
}

/// What every way in needs: the route's harmless request, what it answers without a session, and
/// where the app signs people in.
struct Door<'a> {
    boot: &'a AuthBootstrap,
    harmless: &'a Attempt,
    without: Option<u16>,
    refusal: String,
    class: VulnClass,
    /// The app refused the last try for the number of its requests.
    limited: Cell<bool>,
    /// The session that is tried was given before the app started again.
    from_before: Cell<bool>,
    settings: std::cell::OnceCell<Vec<(String, String)>>,
}

type Way = fn(&Session, &Door) -> Vec<Entrance>;

/// Prints the settings that the app runs with: those of its container, and those that its loader
/// reads from the `.env` files next to it. Run inside the container only.
const SETTINGS_JS: &str = r#"const fs=require('fs'),path=require('path'),out={};
const names=['.env.local','.env.production.local','.env.production','.env.development.local','.env.development','.env'];
const read=(dir)=>{for(const name of names){let text;try{const file=path.join(dir,name),is=fs.statSync(file);if(!is.isFile()||is.size>1048576)continue;text=fs.readFileSync(file,'utf8')}catch{continue}
for(const line of text.slice(0,65536).split(/\r?\n/)){const m=/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);if(!m||m[1] in out)continue;
const q=/^(['"`])(.*?)\1/.exec(m[2]);out[m[1]]=q?q[2]:m[2].replace(/(^|\s)#.*$/,'').trim()}}};
Object.assign(out,process.env);
const folders=(dir)=>{try{return fs.readdirSync(dir,{withFileTypes:true}).filter((e)=>e.isDirectory()&&!/^(\.|node_modules$)/.test(e.name)).slice(0,40).map((e)=>path.join(dir,e.name))}catch{return []}};
read(process.cwd());read('/app');for(const one of folders('/app')){read(one)}
process.stdout.write(JSON.stringify(out).slice(0,262144));"#;

impl Session {
    /// The app was started again.
    pub(super) fn note_restart(&self) {
        self.ways.borrow_mut().restarted = true;
    }

    /// The app took the account of this address.
    pub(super) fn note_account(&self, email: &str) {
        self.ways.borrow_mut().accounts.push(email.to_owned());
    }

    /// Whether a request carries what a way in gave it, in a place of the app's own: a header like
    /// `X-API-Key`, or a query parameter.
    pub(super) fn carries_a_value(&self, attempt: &Attempt) -> bool {
        self.ways.borrow().entrances.iter().any(|entrance| {
            let SessionCred::Value { headers, query } = &entrance.session else {
                return false;
            };
            headers.iter().any(|sent| attempt.headers.contains(sent))
                || query
                    .as_ref()
                    .is_some_and(|(name, _)| has_query(&attempt.target, name))
        })
    }

    /// `control` as the sender of `attempt` would send it. One that is refused at the gate says
    /// nothing about the app behind it: a text that every answer there has would pass for a proof.
    pub(super) fn through_the_same_gate(&self, attempt: &Attempt, control: Attempt) -> Attempt {
        let ways = self.ways.borrow();
        let values = ways.entrances.iter().filter_map(|entrance| {
            let SessionCred::Value { query, .. } = &entrance.session else {
                return None;
            };
            query.clone()
        });
        like_the_attack(attempt, &values.collect::<Vec<_>>(), &control)
    }

    /// Goes through the gate of the route that `harmless` asks: with a session that an earlier
    /// finding of this app got, else by the ways that were not tried yet.
    pub(super) fn pass_gate(
        &self,
        probe: &Probe,
        boot: &AuthBootstrap,
        harmless: &Attempt,
    ) -> Gate {
        let (without, refusal) = self
            .answered_step(harmless)
            .map(|(_, status, body)| (status, body))
            .unwrap_or_default();
        let door = Door {
            boot,
            harmless,
            without,
            refusal,
            class: probe.class,
            limited: Cell::new(false),
            from_before: Cell::new(false),
            settings: std::cell::OnceCell::new(),
        };
        let (known, restarted) = {
            let mut ways = self.ways.borrow_mut();
            let restarted = std::mem::take(&mut ways.restarted);
            if restarted {
                *ways = WaysIn {
                    entrances: std::mem::take(&mut ways.entrances),
                    accounts: std::mem::take(&mut ways.accounts),
                    ..WaysIn::default()
                };
            }
            // A route with a login of its own: what was tried for another one says nothing about it.
            if !ways.boots.contains(boot) && ways.boots.len() < MAX_BOOTS {
                ways.boots.push(boot.clone());
                ways.gone = 0;
            }
            (ways.entrances.clone(), restarted)
        };
        let mut wrong_role = None;
        let mut refused = None;
        door.from_before.set(restarted);
        for entrance in known.iter().filter(|known| known.cookie == boot.cookie) {
            match self.try_entrance(&door, entrance) {
                Ok(session) => return Gate::Open(session),
                Err(Verdict::Refused(status)) => refused = status,
                Err(verdict) => wrong_role = Some(verdict == Verdict::WrongRole(true)),
            }
        }
        if let Some(said) = wrong_role {
            return Gate::WrongRole(said);
        }
        if restarted {
            self.ways.borrow_mut().entrances.clear();
        }
        door.from_before.set(false);
        for (index, way) in self.ways_for(probe).into_iter().enumerate() {
            if index < self.ways.borrow().gone {
                continue;
            }
            self.ways.borrow_mut().gone = index + 1;
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                eprintln!("[verify] way-in {index} of {}", probe.class.name());
            }
            for entrance in reach::aside(|| way(self, &door)) {
                self.ways.borrow_mut().entrances.push(entrance.clone());
                match self.try_entrance(&door, &entrance) {
                    Ok(session) => return Gate::Open(session),
                    Err(Verdict::Refused(status)) => refused = status,
                    Err(verdict) => {
                        return Gate::WrongRole(verdict == Verdict::WrongRole(true));
                    }
                }
            }
        }
        let mut said = self.ways.borrow().said.clone();
        said.push(door.refusal.clone());
        let missing = plan::settings_of_the_gate(self.sources(), &said, self.settings(&door));
        self.ways.borrow_mut().missing = missing;
        Gate::Shut(refused)
    }

    /// Notes what the app says to somebody who cannot sign in or up.
    pub(super) fn note_said(&self, status: Option<u16>, body: &str) {
        const MAX_SAID: usize = 8;
        let said = &mut self.ways.borrow_mut().said;
        let new = status.is_some_and(|status| status >= 400)
            && body.len() < 2_000
            && said.len() < MAX_SAID
            && said.iter().all(|known| known != body);
        if new {
            said.push(body.to_owned());
        }
    }

    /// Starts the app again with what its gate compares with and nobody gave it: once, and only where
    /// no way in was found. Then the ways are gone through again. `false` when nothing changed.
    pub(super) fn configure_the_gate(&mut self) -> bool {
        let missing = std::mem::take(&mut self.ways.borrow_mut().missing);
        if missing.is_empty()
            || self.gate_configured
            || !matches!(self.runtime, Runtime::Docker)
            || crate::verify::probe_budget_refuses()
        {
            return false;
        }
        self.gate_configured = true;
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!("[verify] settings of the gate {missing:?}");
        }
        let before = self.base_env.clone();
        for name in missing {
            self.base_env.retain(|known| known.name != name);
            self.base_env.push(runtime::filler_of(name));
        }
        if self.start_anew().is_ok() {
            reach::started_with(self.given());
            return true;
        }
        // It does not start with them.
        self.base_env = before;
        let _ = self.start_anew();
        false
    }

    /// The session of the account that the app let in on `boot`'s login, also when no route took it.
    pub(super) fn session_of_an_account(&self, boot: &AuthBootstrap) -> Option<SessionCred> {
        let ways = self.ways.borrow();
        let found = ways.entrances.iter().find(|entrance| {
            entrance.cookie == boot.cookie
                && matches!(entrance.remedy, "sign-up" | "seed" | "default-login")
        })?;
        reach::signed_in(found.needs);
        Some(found.session.clone())
    }

    /// The account of a visitor, then what the operator has. Not for a flaw that is the access
    /// itself: whoever may change every record, or holds the key of the tokens, needs none.
    fn ways_for(&self, probe: &Probe) -> Vec<Way> {
        let mut ways: Vec<Way> = vec![Self::by_account];
        let only_visitors = matches!(
            probe.class,
            VulnClass::MassAssignment | VulnClass::JwtForgery
        );
        if !only_visitors && !probe.method.is_remote_call() {
            let operators: [Way; 6] = [
                Self::by_setup,
                Self::by_value,
                Self::by_printed,
                Self::by_known_account,
                Self::by_token,
                Self::by_seed,
            ];
            ways.extend(operators);
        }
        ways
    }

    /// The session of `entrance` as this finding's attack has it, when the route lets it in.
    fn try_entrance(&self, door: &Door, entrance: &Entrance) -> Result<SessionCred, Verdict> {
        let session = entrance.session.clone().sent_for(door.class);
        // The request that finds out is one of the finding's own: its record has to say already what
        // the session took.
        let before = reach::signed_in(entrance.needs);
        match self.verdict(door, &session) {
            Verdict::Passed(step, status) => {
                reach::gate_opened(step, status);
                reach::helped(entrance.remedy);
                Ok(session)
            }
            refused => {
                reach::signed_in(before);
                Err(refused)
            }
        }
    }

    fn verdict(&self, door: &Door, session: &SessionCred) -> Verdict {
        let signed = self.with_credential(door.harmless, Some(session));
        let answer = self.answered_step(&signed);
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] entrance {} {} -> {answer:?}",
                signed.verb, signed.target
            );
        }
        match answer {
            Some((Step::SignIn, Some(status), body))
                if refused_for_its_role(door.without, &door.refusal, status, &body) =>
            {
                Verdict::WrongRole(names_a_role(&body))
            }
            Some((Step::SignIn | Step::NoAnswer | Step::Limited, status, _)) => {
                Verdict::Refused(status)
            }
            // What an app keeps in its memory is gone when it starts again. Not every app says so with a
            // 401: one that answers an old session like nobody's does not know it.
            Some((_, status, body))
                if door.from_before.get()
                    && status == door.without
                    && (status.is_some_and(|status| status >= 400) || body == door.refusal) =>
            {
                Verdict::Refused(status)
            }
            Some((step, status, _)) => Verdict::Passed(step, status),
            None => Verdict::Refused(None),
        }
    }

    /// How far a request gets, with its status and the beginning of its answer.
    pub(super) fn answer(&self, attempt: &Attempt) -> Option<(Step, Option<u16>, String)> {
        let (step, status, body) = self.whole_answer(attempt)?;
        Some((step, status, body.chars().take(400).collect()))
    }

    /// How far a request gets, with its status and its answer.
    pub(super) fn whole_answer(&self, attempt: &Attempt) -> Option<(Step, Option<u16>, String)> {
        let output = self.drive(attempt).ok()?;
        let (step, status) = self.step_of_last(attempt, &output);
        let body = String::from_utf8_lossy(&output.stdout).into_owned();
        Some((step, status, body))
    }

    /// [`Self::whole_answer`] of a route that may have to be built first: a development server does that
    /// when somebody asks for it the first time, and it may take longer than a request waits.
    pub(super) fn answer_once_built(
        &self,
        attempt: &Attempt,
    ) -> Option<(Step, Option<u16>, String)> {
        const TIMES: usize = 2;
        let mut answer = self.whole_answer(attempt);
        for _ in 0..TIMES {
            if !matches!(answer, Some((_, None, _))) || !self.container_running(&self.app) {
                break;
            }
            answer = self.whole_answer(attempt);
        }
        answer
    }

    /// How far the last request got, `attempt` with its answer, and the status of that.
    pub(super) fn step_of_last(&self, attempt: &Attempt, answer: &Output) -> (Step, Option<u16>) {
        let meta = String::from_utf8_lossy(&answer.stderr);
        let status = parse_driver_meta(&meta).0;
        let step = if self.last_sink_hit.get() {
            Step::Reached
        } else {
            reach::step_of(
                status,
                driver_header(&meta, "location").as_deref(),
                &String::from_utf8_lossy(&answer.stdout),
                oracles::authentication_endpoint(&attempt.target),
            )
        };
        (step, status)
    }

    /// The account that any visitor can make, or the deployment's first-run login. Where the app has
    /// both, the visitor's comes first: it takes less.
    fn by_account(&self, door: &Door) -> Vec<Entrance> {
        let first_run = door.boot.default_credentials;
        let sign_up = if first_run {
            let (login_paths, register_paths) = plan::project_auth_endpoints(&self.root);
            (!register_paths.is_empty()).then(|| AuthBootstrap {
                login_paths,
                register_paths,
                default_credentials: false,
                ..door.boot.clone()
            })
        } else {
            Some(door.boot.clone())
        };
        let seeded = self.ways.borrow().seeded;
        let mut found = sign_up.and_then(|boot| self.obtain_session(&boot));
        let mut remedy = if self.ways.borrow().seeded == seeded {
            "sign-up"
        } else {
            "seed"
        };
        if found.is_none() && first_run {
            found = self.obtain_session(door.boot);
            remedy = "default-login";
        }
        found
            .map(|(session, needs)| door.entrance(session, needs, remedy))
            .into_iter()
            .collect()
    }

    /// The first account of a new installation, made on the route that the app has for it. Whoever
    /// comes first gets it: on every installation that is in use that was the operator.
    fn by_setup(&self, door: &Door) -> Vec<Entrance> {
        let paths = plan::setup_endpoints(&self.root, self.sources());
        let mut prefixes = self.prefixes();
        let (login_paths, _) = self.auth_paths(door.boot);
        for path in &paths {
            let mut owner = self.throwaway("owner");
            // Some take it only from the computer that they run on.
            let forwards = self.omit_forwarding.replace(true);
            let served = self.sign_up(door.boot, path, &mut prefixes, &mut owner);
            self.omit_forwarding.set(forwards);
            if !served {
                continue;
            }
            // An installation that was set up before the app started again has this account already.
            owner.taken = true;
            if let Some(session) = self.log_in(door.boot, &login_paths, &mut prefixes, &owner) {
                return vec![door.entrance(session, Needs::Admin, "setup")];
            }
        }
        Vec::new()
    }

    /// The value of a setting that the app compares with a header, a cookie or a query parameter.
    /// The same request with another value has to be refused, or the value opens nothing.
    fn by_value(&self, door: &Door) -> Vec<Entrance> {
        for value in plan::access_values(self.settings(door), self.sources()) {
            if let Some(opened) = self.opened_by_the_value(door, &value) {
                return vec![door.entrance(opened.session, opened.needs, "setting")];
            }
            if door.limited.get() {
                break;
            }
        }
        Vec::new()
    }

    /// What `value` opens at one of the places that the app reads such a value from. The same request
    /// with another value has to be refused.
    fn opened_by_the_value(&self, door: &Door, value: &str) -> Option<Opened> {
        let (right, wrong) = (self.carried(value), self.carried(WRONG_VALUE));
        for (right, wrong) in right.iter().zip(&wrong) {
            if let Some(mut opened) = self.opened_by(door, right, wrong) {
                opened.session = self.only_what_is_read(door, opened.session);
                return Some(opened);
            }
            if door.limited.get() {
                break;
            }
        }
        None
    }

    /// Requests with `value` in every place that the app reads such a value from.
    fn carried(&self, value: &str) -> Vec<SessionCred> {
        let text = self.sources();
        let carriers = plan::carriers(text);
        let mut forms = Vec::new();
        if asks_for_basic(text) {
            forms.push(basic("admin", value));
        }
        let mut headers = vec![
            ("Authorization".to_owned(), format!("Bearer {value}")),
            ("X-API-Key".to_owned(), value.to_owned()),
        ];
        let named = carriers.headers.iter().filter(|name| *name != "x-api-key");
        headers.extend(named.map(|name| (name.clone(), value.to_owned())));
        forms.push(SessionCred::Value {
            headers,
            query: None,
        });
        if !carriers.cookies.is_empty() {
            forms.push(SessionCred::Cookie {
                pair: cookie_pairs(&carriers.cookies, value),
            });
        }
        forms.extend(carriers.query.iter().map(|name| SessionCred::Value {
            headers: Vec::new(),
            query: Some((name.clone(), value.to_owned())),
        }));
        forms
    }

    /// What the app has printed since its last start for whoever runs it.
    pub(super) fn printed(&self) -> plan::Printed {
        plan::printed_ways(&self.long_tail_logs())
    }

    /// A link with a token, a token or a password that the app prints when it starts. Who runs it sees
    /// that, and nobody else.
    fn by_printed(&self, door: &Door) -> Vec<Entrance> {
        let printed = self.printed();
        let mut found = Vec::new();
        for link in &printed.links {
            let opened = self.fetch_meta(&Attempt {
                verb: "GET",
                target: link.clone(),
                body: None,
                headers: Vec::new(),
                signal: payload::Signal::InResponse,
            });
            let session = opened.and_then(|(_, _, cookies)| payload::session_cookie_pair(&cookies));
            found.extend(
                session.map(|pair| {
                    door.entrance(SessionCred::Cookie { pair }, Needs::Admin, "printed")
                }),
            );
        }
        let mut prefixes = self.prefixes();
        let (login_paths, _) = self.auth_paths(door.boot);
        for value in &printed.values {
            if let Some(opened) = self.opened_by_the_value(door, value) {
                found.push(door.entrance(opened.session, opened.needs, "printed"));
                break;
            }
            let mut account = self.throwaway("known");
            account.email = "admin".to_owned();
            account.plain = "admin".to_owned();
            account.password.clone_from(value);
            account.taken = true;
            if let Some(session) = self.log_in(door.boot, &login_paths, &mut prefixes, &account) {
                found.push(door.entrance(session, Needs::Admin, "printed"));
                break;
            }
            if door.limited.get() {
                break;
            }
        }
        found
    }

    /// `session` with the one header of several that the app reads, for a request that shows it.
    fn only_what_is_read(&self, door: &Door, session: SessionCred) -> SessionCred {
        let SessionCred::Value { headers, query } = &session else {
            return session;
        };
        if headers.len() < 2 {
            return session;
        }
        let alone = headers.iter().find_map(|header| {
            let one = SessionCred::Value {
                headers: vec![header.clone()],
                query: query.clone(),
            };
            matches!(self.verdict(door, &one), Verdict::Passed(..)).then_some(one)
        });
        alone.unwrap_or(session)
    }

    /// The first of the accounts that come with the app whose login works: one from its settings, its
    /// seed data or its README.
    fn by_known_account(&self, door: &Door) -> Vec<Entrance> {
        let text = self.sources();
        let known = plan::known_accounts(self.settings(door), &self.root, text);
        let mut prefixes = self.prefixes();
        let (login_paths, _) = self.auth_paths(door.boot);
        for known in known {
            if asks_for_basic(text) {
                let right = basic(&known.name, &known.password);
                let wrong = basic(&known.name, WRONG_VALUE);
                if let Some(opened) = self.opened_by(door, &right, &wrong) {
                    return vec![door.entrance(opened.session, opened.needs, "known-account")];
                }
            }
            let mut account = self.throwaway("known");
            account.email = known.email;
            account.plain = known.name;
            account.password = known.password;
            account.taken = true;
            if let Some(session) = self.log_in(door.boot, &login_paths, &mut prefixes, &account) {
                return vec![door.entrance(session, Needs::Admin, "known-account")];
            }
        }
        Vec::new()
    }

    /// A token signed with the secret that this run gave to the app, with the claims that the app
    /// puts into its own, for an ordinary user.
    fn by_token(&self, door: &Door) -> Vec<Entrance> {
        const MAX_TOKENS: usize = 12;
        let text = self.sources();
        let carriers = plan::carriers(text);
        let roles = plan::ordinary_roles(text);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |now| now.as_secs());
        let mut cookies = carriers.cookies.clone();
        cookies.push(door.boot.cookie.clone());
        let session = |claims: &serde_json::Value, secret: &str| {
            let token = payload::forge_token(claims, Some(secret));
            SessionCred::Bearer {
                cookies: cookie_pairs(&cookies, &token),
                token,
                headers: remedies::token_headers(&self.root),
            }
        };
        // A record id of another form than the app's breaks its lookup: the next one may not.
        let mut broken: Option<Entrance> = None;
        let mut planted = false;
        let mut tries = 0;
        for secret in plan::signing_secrets(self.settings(door), text) {
            for kind in plan::token_kinds(text) {
                for id in plan::record_ids(text) {
                    for role in &roles {
                        let claims = plan::claim_values(&kind, &id, role, now);
                        let right = session(&claims, &secret);
                        let wrong = session(&claims, WRONG_VALUE);
                        let mut opened = self.opened_by(door, &right, &wrong);
                        if opened.is_none()
                            && !planted
                            && self.refuses_in_other_words(door, &right, &wrong)
                        {
                            planted = true;
                            self.plant_record(door, &id, role);
                            opened = self.opened_by(door, &right, &wrong);
                        }
                        let breaks = opened
                            .as_ref()
                            .is_some_and(|opened| opened.step == Step::ServerError);
                        if let Some(opened) = opened {
                            let entrance =
                                door.entrance(opened.session, opened.needs, "signed-token");
                            if !breaks {
                                return vec![entrance];
                            }
                            broken.get_or_insert(entrance);
                        }
                        tries += 1;
                        if tries >= MAX_TOKENS || door.limited.get() {
                            return broken.into_iter().collect();
                        }
                        // Another role is only of use where this one was refused for what it is.
                        if breaks || !matches!(self.verdict(door, &right), Verdict::WrongRole(_)) {
                            break;
                        }
                    }
                }
            }
        }
        broken.into_iter().collect()
    }

    /// The accounts of the project's own seed script, after it was run in the app's container.
    fn by_seed(&self, door: &Door) -> Vec<Entrance> {
        if !self.run_seed_script() {
            return Vec::new();
        }
        let mut entrances = self.by_known_account(door);
        for entrance in &mut entrances {
            entrance.remedy = "seed";
        }
        entrances
    }

    /// Runs the project's own seed script, once for a start of the app. Whether it ran through now.
    pub(super) fn run_seed_script(&self) -> bool {
        let ran = std::mem::replace(&mut self.ways.borrow_mut().seeded, true);
        if ran || !matches!(self.runtime, Runtime::Docker) {
            return false;
        }
        // The container's own folder is the one that the app runs in. The file is the app's by now: it
        // may have put one there that has no end.
        let read = ["timeout", "10", "head", "-c", "1048576", "package.json"];
        let manifest = self.exec(&self.app, &read);
        let manifest = manifest.map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
        let Some(script) = manifest.ok().and_then(|text| plan::seed_script(&text)) else {
            return false;
        };
        let ran = self.run_project_script(&script);
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            let ended = ran.as_ref().map(|output| output.status.code());
            eprintln!("[verify] seed-script {ended:?}");
        }
        ran.is_ok_and(|output| output.status.success())
    }

    /// Runs a script of the project's manifest in the app's container. It gets its time and no more,
    /// also when it does not stop on being told to, and nothing that it prints is kept: a script that
    /// prints without an end would fill this computer's memory.
    pub(super) fn run_project_script(&self, script: &str) -> Result<Output, String> {
        // The tests have a script that does not end.
        const SECONDS: &str = if cfg!(test) { "5" } else { "90" };
        const RUN: &str = "exec timeout -k 5 \"$1\" npm run --silent \"$2\" >/dev/null 2>&1";
        self.exec(&self.app, &["sh", "-c", RUN, "sh", SECONDS, script])
    }

    /// Whether `right` opens the route, and how far it gets there. A gate that takes `wrong` as well
    /// asks for nothing that somebody has to know: then that one is the session, and its sender needs
    /// nothing.
    fn opened_by(&self, door: &Door, right: &SessionCred, wrong: &SessionCred) -> Option<Opened> {
        let sent = |session: &SessionCred| {
            let session = session.clone().sent_for(door.class);
            let answer = self.answered_step(&self.with_credential(door.harmless, Some(&session)));
            door.limited
                .set(matches!(answer, Some((Step::Limited, ..))));
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                eprintln!("[verify] way-in tried -> {answer:?}");
            }
            answer
        };
        let refused = |step: Step| matches!(step, Step::SignIn | Step::NoAnswer | Step::Limited);
        let (step, status, body) = sent(right).filter(|(step, ..)| !refused(*step))?;
        let (other, other_status, other_body) = sent(wrong)?;
        let opened = |session: &SessionCred, needs| Opened {
            session: session.clone(),
            needs,
            step,
        };
        if refused(other) || (other_status, &other_body) != (status, &body) {
            return Some(opened(right, Needs::Admin));
        }
        // The same answer to both. A page is an open door; anything else may be the gate's refusal in
        // other words.
        (step >= Step::Answered).then(|| opened(wrong, Needs::Nothing))
    }

    /// Whether the gate tells the two sessions apart though it takes neither: the signature of the one
    /// is right, and there is no such user.
    fn refuses_in_other_words(
        &self,
        door: &Door,
        right: &SessionCred,
        wrong: &SessionCred,
    ) -> bool {
        let said = |session: &SessionCred| {
            self.answer(&self.with_credential(door.harmless, Some(session)))
                .filter(|(step, ..)| *step == Step::SignIn)
                .map(|(_, status, body)| (status, body))
        };
        matches!((said(right), said(wrong)), (Some(right), Some(wrong)) if right != wrong)
    }

    /// Writes the user that a signed token names into the app's own MongoDB, which this run started.
    fn plant_record(&self, door: &Door, id: &serde_json::Value, role: &str) {
        let (Some(db), Some(id)) = (self.db.as_deref(), id.as_str()) else {
            return;
        };
        // The databases by name: one that nothing was written to yet is on no list of the server.
        let given = self.db_env.iter().filter_map(|(_, url)| database_of(url));
        let named = plan::database_names(self.settings(door), self.sources());
        let names: Vec<String> = given
            .chain(self.mongo_databases.iter().cloned())
            .chain(named)
            .collect();
        let names = serde_json::json!(names).to_string();
        let role = serde_json::json!(role).to_string();
        let script = format!(
            "var id='{id}';if(/^[0-9a-f]{{24}}$/.test(id))id=ObjectId(id);\
             var names={names};db.getMongo().getDBNames().forEach(function(n){{\
               if(['admin','local','config'].indexOf(n)<0&&names.indexOf(n)<0)names.push(n);}});\
             names.forEach(function(n){{var d=db.getSiblingDB(n);var into=d.getCollectionNames()\
               .filter(function(c){{return /^(users?|accounts?|admins?|members?)$/i.test(c)}});\
               if(into.indexOf('users')<0)into.push('users');\
               into.forEach(function(c){{try{{d.getCollection(c).insertOne({{_id:id,id:String(id),\
                 email:'jssvisitor@example.com',username:'jssvisitor',name:'jssvisitor',role:{role},\
                 status:'active',active:true,isActive:true,verified:true,isVerified:true,\
                 emailVerified:true,tokenVersion:0}})}}catch(e){{}}}})}})"
        );
        let _ = self.exec(db, &[self.mongo_shell(), "--quiet", "--eval", &script]);
    }

    /// The project's sources.
    pub(super) fn sources(&self) -> &str {
        self.sources.get_or_init(|| plan::project_text(&self.root))
    }

    /// The settings that the app runs with, asked once for a finding.
    fn settings<'a>(&self, door: &'a Door) -> &'a [(String, String)] {
        door.settings.get_or_init(|| self.app_settings())
    }

    /// The settings that the app runs with, by name.
    pub(super) fn app_settings(&self) -> Vec<(String, String)> {
        match &self.runtime {
            Runtime::Docker => self
                .exec(&self.app, &["timeout", "20", "node", "-e", SETTINGS_JS])
                .ok()
                .and_then(|output| {
                    serde_json::from_slice::<std::collections::BTreeMap<String, String>>(
                        &output.stdout,
                    )
                    .ok()
                })
                .map(|settings| settings.into_iter().collect())
                .unwrap_or_default(),
            // In the user's own checkout only what this run set: never his environment or files.
            Runtime::Local { .. } => self
                .local_launch
                .iter()
                .flat_map(|launch| &launch.env)
                .chain(&self.base_env)
                .map(|setting| (setting.name.clone(), setting.value.clone()))
                .collect(),
        }
    }

    /// From now on the finding's refusals are counted: no way in was found for it.
    pub(super) fn watch_refusals(&self) {
        self.ways.borrow_mut().refusals = Some(Refusals::default());
    }

    pub(super) fn forget_refusals(&self) {
        self.ways.borrow_mut().refusals = None;
    }

    /// Whether the app has refused enough requests of the finding in the same words.
    pub(super) fn stays_shut(&self) -> bool {
        !reach::is_aside()
            && self
                .ways
                .borrow()
                .refusals
                .as_ref()
                .is_some_and(|refusals| refusals.count >= EQUAL_REFUSALS)
    }

    /// One more answer to the finding's own requests. Any other than a refusal ends the count: the
    /// gate lets something through. A gate that sends a visitor to its login page refuses as well.
    pub(super) fn note_answer(&self, step: Step, status: Option<u16>, hit: bool, body: &[u8]) {
        if reach::is_aside() {
            return;
        }
        let mut ways = self.ways.borrow_mut();
        let Some(refusals) = &mut ways.refusals else {
            return;
        };
        match status.filter(|_| step == Step::SignIn && !hit) {
            Some(status) => {
                let now = Some((status, words_of(&String::from_utf8_lossy(body))));
                refusals.count = if refusals.last == now {
                    refusals.count + 1
                } else {
                    1
                };
                refusals.last = now;
            }
            None => ways.refusals = None,
        }
    }

    /// The outcome of a finding whose requests were not all sent, because the app asks for a sign-in.
    pub(super) fn qualify_gate(&self, outcome: Outcome) -> Outcome {
        let stopped = self.stays_shut();
        let status = self
            .ways
            .borrow_mut()
            .refusals
            .take()
            .and_then(|refusals| refusals.last)
            .map_or(401, |(status, _)| status);
        match outcome {
            Outcome::Verified { .. } => outcome,
            _ if stopped => Outcome::Skipped {
                reason: format!(
                    "the running application asks for a sign-in that the source of the route does not show (HTTP {status}), and no way in was found; the remaining payloads were not sent"
                ),
            },
            other => other,
        }
    }

    /// The prefixes that a route may be mounted at, none first.
    pub(super) fn prefixes(&self) -> Vec<String> {
        // What answers every path below it alike: the pages of the documentation, files, a check.
        const NO_ROUTERS: [&str; 14] = [
            "api-docs",
            "assets",
            "docs",
            "health",
            "healthz",
            "images",
            "media",
            "metrics",
            "openapi",
            "public",
            "static",
            "storybook",
            "swagger",
            "uploads",
        ];
        let mut prefixes = vec![String::new()];
        prefixes.extend(plan::mount_prefixes(&self.root));
        prefixes.retain(|prefix| {
            let mut parts = prefix.split('/');
            !parts.any(|part| NO_ROUTERS.contains(&part.to_ascii_lowercase().as_str()))
        });
        prefixes
    }

    /// Where the app signs people in and up: what the plan knows, else what the project's routers say.
    pub(super) fn auth_paths(&self, boot: &AuthBootstrap) -> (Vec<String>, Vec<String>) {
        if boot.login_paths.is_empty() {
            let (login_paths, register_paths) = plan::project_auth_endpoints(&self.root);
            let boot = AuthBootstrap {
                login_paths,
                register_paths,
                ..boot.clone()
            };
            return self.served_first(super::auth::with_usual_paths(&boot));
        }
        self.served_first(super::auth::with_usual_paths(boot))
    }

    /// An account that this run makes up; the same one again for the same `kind`.
    pub(super) fn throwaway(&self, kind: &str) -> Account {
        let id: String = self.canary.token.chars().take(10).collect();
        let other = if self.ways.borrow().somebody_else {
            "x"
        } else {
            ""
        };
        // A visitor is none of the operator's people: an app may let in those of one domain only, and
        // its settings often have the one of the example file.
        let domain = if kind.is_empty() { "net" } else { "com" };
        let kind = format!("{kind}{other}");
        // The address has a real top-level domain (Joi refuses others), the password a usual length.
        let email = format!("jss{kind}-{id}@example.{domain}");
        Account {
            taken: self.ways.borrow().accounts.contains(&email),
            email,
            plain: format!("jss{kind}{}", id.chars().take(8).collect::<String>()),
            password: format!("Jss!{id}aA1"),
            fields: plan::registration_fields(&self.root),
            answered: false,
            failed: false,
            fresh: None,
        }
    }
}

impl Door<'_> {
    fn entrance(&self, session: SessionCred, needs: Needs, remedy: &'static str) -> Entrance {
        Entrance {
            session,
            needs,
            remedy,
            cookie: self.boot.cookie.clone(),
        }
    }
}

/// Whether the app knows the session and refuses it for what its account may do. Most apps say so by
/// a 403 after the 401 to nobody. One with the same status for both says it in words.
fn refused_for_its_role(without: Option<u16>, refusal: &str, status: u16, body: &str) -> bool {
    if !matches!(status, 401 | 403) || reach::asks_for_form_token(Some(status), body) {
        return false;
    }
    if status == 403 && without != Some(403) {
        return true;
    }
    words_of(body) != words_of(refusal) && names_a_role(body)
}

/// Whether a refusal speaks of what an account may do, and not of how it signed in.
fn names_a_role(refusal: &str) -> bool {
    let lower = refusal.to_ascii_lowercase();
    let says = |words: &[&str]| words.iter().any(|word| lower.contains(word));
    says(&["admin", "role", "permission", "privilege", "not allowed"])
        && !says(&["token", "session", "expired", "log in", "sign in"])
}

/// The words of a refusal without what differs from one request to the next: its number, its time.
pub(super) fn words_of(refusal: &str) -> String {
    let start: String = refusal.chars().take(400).collect();
    let words: Vec<&str> = start
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty() && !word.contains(|c: char| c.is_ascii_digit()))
        .take(40)
        .collect();
    words.join(" ")
}

/// What a value is compared with that opens nothing, and a secret that no app has.
const WRONG_VALUE: &str = "jss-wrong-0f1e2d3c4b5a69788796a5b4c3d2e1f0";

fn cookie_pairs(names: &[String], value: &str) -> String {
    let mut pairs: Vec<String> = Vec::new();
    for name in names.iter().filter(|name| !name.is_empty()) {
        let pair = format!("{name}={value}");
        if !pairs.contains(&pair) {
            pairs.push(pair);
        }
    }
    pairs.join("; ")
}

/// The database that a MongoDB address names; `test` is the server's own choice.
fn database_of(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("mongodb://")
        .or_else(|| url.strip_prefix("mongodb+srv://"))?;
    let name = rest.split_once('/').map_or("", |(_, path)| path);
    let name = name.split('?').next().unwrap_or_default();
    Some(if name.is_empty() { "test" } else { name }.to_owned())
}

/// The app reads a name and a password from the browser's own dialog.
fn asks_for_basic(text: &str) -> bool {
    [
        "Basic realm",
        "'Basic '",
        "\"Basic \"",
        "Basic ${",
        "basic-auth",
        "basicAuth",
    ]
    .iter()
    .any(|word| text.contains(word))
}

fn basic(name: &str, password: &str) -> SessionCred {
    let pair = base64(format!("{name}:{password}").as_bytes());
    SessionCred::Value {
        headers: vec![("Authorization".to_owned(), format!("Basic {pair}"))],
        query: None,
    }
}

fn has_query(target: &str, name: &str) -> bool {
    target.split_once('?').is_some_and(|(_, query)| {
        query
            .split('&')
            .any(|pair| pair.split('=').next() == Some(name))
    })
}

/// `attempt` with the value of a setting where the app reads it. What the attack itself sends under
/// that name stays.
pub(super) fn with_value(
    attempt: &Attempt,
    headers: &[(String, String)],
    query: Option<&(String, String)>,
) -> Attempt {
    let mut with = attempt.clone();
    for (name, value) in headers {
        let sent = with
            .headers
            .iter()
            .any(|(known, _)| known.eq_ignore_ascii_case(name));
        if !sent {
            with.headers.push((name.clone(), value.clone()));
        }
    }
    if let Some((name, value)) = query
        && !has_query(&with.target, name)
    {
        let sign = if with.target.contains('?') { '&' } else { '?' };
        with.target
            .push_str(&format!("{sign}{name}={}", payload::encode(value)));
    }
    with
}

/// `control` with every header of `attempt` that it has not itself, and with those of the `values`
/// that went along in the query.
fn like_the_attack(attempt: &Attempt, values: &[(String, String)], control: &Attempt) -> Attempt {
    // The content type is that of the body.
    let of_the_sender = |header: &&(String, String)| !header.0.eq_ignore_ascii_case("content-type");
    let headers: Vec<(String, String)> = attempt
        .headers
        .iter()
        .filter(of_the_sender)
        .cloned()
        .collect();
    let query = attempt
        .target
        .split_once('?')
        .map_or("", |(_, query)| query);
    let sent = values.iter().filter(|(name, value)| {
        let pair = format!("{name}={}", payload::encode(value));
        query.split('&').any(|sent| sent == pair)
    });
    sent.fold(with_value(control, &headers, None), |control, value| {
        with_value(&control, &[], Some(value))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attempt(target: &str) -> Attempt {
        Attempt {
            verb: "GET",
            target: target.to_owned(),
            body: None,
            headers: vec![("X-Attack".to_owned(), "payload".to_owned())],
            signal: Signal::InResponse,
        }
    }

    #[test]
    fn a_value_goes_where_the_app_reads_it_and_never_over_the_attack() {
        let headers = [
            ("X-API-Key".to_owned(), "k".to_owned()),
            ("x-attack".to_owned(), "k".to_owned()),
        ];
        let sent = with_value(
            &attempt("/run?name=a"),
            &headers,
            Some(&("token".to_owned(), "a b".to_owned())),
        );
        assert_eq!(sent.target, "/run?name=a&token=a%20b");
        assert_eq!(
            sent.headers,
            [
                ("X-Attack".to_owned(), "payload".to_owned()),
                ("X-API-Key".to_owned(), "k".to_owned())
            ]
        );
        let own = with_value(
            &attempt("/run?token=payload"),
            &[],
            Some(&("token".to_owned(), "k".to_owned())),
        );
        assert_eq!(own.target, "/run?token=payload");
    }

    #[test]
    fn a_control_goes_through_the_gate_like_the_attack() {
        let header = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        let mut attack = attempt("/run?name=payload&key=a%20b&page=2");
        attack.headers.extend([
            header("x-user-token", "of the login"),
            header("Content-Type", "application/json"),
        ]);
        let mut control = attempt("/run?name=harmless");
        control.headers = vec![header("X-Attack", "harmless")];
        let values = [header("key", "a b"), header("page", "1")];
        let sent = like_the_attack(&attack, &values, &control);
        // The value of the app's setting went along; the other parameter is the attack's own.
        assert_eq!(sent.target, "/run?name=harmless&key=a%20b");
        assert_eq!(
            sent.headers,
            [
                header("X-Attack", "harmless"),
                header("x-user-token", "of the login")
            ]
        );
    }

    #[test]
    fn a_refusal_is_the_same_one_whatever_its_number_and_time() {
        let refusal = |id: &str| format!(r#"{{"error":"Unauthorized","request":"{id}"}}"#);
        assert_eq!(
            words_of(&refusal("7f3a-11")),
            words_of(&refusal("0b52-2026"))
        );
        assert_ne!(words_of(&refusal("1")), words_of(r#"{"error":"Expired"}"#));
    }

    #[test]
    fn a_refusal_for_the_role_is_told_from_one_for_the_session() {
        let nobody = r#"{"error":"Who are you?"}"#;
        let for_role =
            |without, status, body| refused_for_its_role(Some(without), nobody, status, body);
        assert!(for_role(401, 403, "Forbidden"));
        assert!(for_role(401, 401, r#"{"error":"Administrators only"}"#));
        assert!(for_role(403, 403, r#"{"error":"Missing permission"}"#));
        // The same words as to nobody say nothing about the account.
        assert!(!for_role(403, 403, nobody));
        assert!(!for_role(
            401,
            401,
            r#"{"error":"Invalid token for this role"}"#
        ));
        assert!(!for_role(401, 403, "invalid csrf token"));
        assert!(!for_role(401, 302, "administrator login"));
    }

    #[test]
    fn a_database_is_the_one_that_its_address_names() {
        assert_eq!(
            database_of("mongodb://user:pw@host:27017/shop?authSource=admin").as_deref(),
            Some("shop")
        );
        assert_eq!(database_of("mongodb://host:27017").as_deref(), Some("test"));
        assert_eq!(database_of("postgres://host/shop"), None);
    }

    #[test]
    fn a_browser_carries_the_cookie_of_a_foreign_page_and_no_header_of_the_app() {
        let key = || SessionCred::Value {
            headers: vec![("X-API-Key".to_owned(), "k".to_owned())],
            query: Some(("token".to_owned(), "k".to_owned())),
        };
        for class in [
            VulnClass::CrossOriginAccess,
            VulnClass::Xss,
            VulnClass::OpenRedirect,
        ] {
            let SessionCred::Value { headers, query } = key().sent_for(class) else {
                panic!("another kind of session");
            };
            assert!(headers.is_empty() && query.is_none(), "{class:?}");
        }
        let SessionCred::Value { headers, .. } = key().sent_for(VulnClass::CommandInjection) else {
            panic!("another kind of session");
        };
        assert_eq!(headers.len(), 1);
    }
}

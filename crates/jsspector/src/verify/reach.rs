//! How far the requests of a finding got in the running app, and what a refusal asks for.
//!
//! Most findings that are not reproduced never reach the line in question: the app answers `400`
//! because a field is missing, or `401` because nobody signed in. The record says which, for the
//! report and the event stream, in the same words as the other engines; it holds no path, name or
//! body. The fields that a refusal names are read here for the remedies that act on them.

use super::plan::{Entry, Probe};
use super::{Outcome, nested};
use serde::Serialize;
use serde_json::Value;
use std::cell::RefCell;

/// What a request got to, from the worst answer to the best.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Step {
    NoAnswer,
    /// 5xx.
    ServerError,
    /// 429.
    Limited,
    /// 404 or 405.
    NoRoute,
    /// 401, 403, or the login page instead of the route's own answer.
    SignIn,
    /// 400, 415, 422 and the other refusals of what was sent.
    RefusedInput,
    /// 2xx or 3xx, without the line in question being run.
    Answered,
    /// The marker in front of the dangerous call was hit.
    Reached,
    Proven,
}

/// What the sender of the best request had to have, from the least to the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Needs {
    Nothing,
    Account,
    Admin,
}

/// The record of one attacked finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reach {
    pub outcome: Step,
    /// The last HTTP status of the best request; `null` when nothing answered.
    pub status: Option<u16>,
    pub requests: usize,
    pub marker: bool,
    /// The remedies that brought at least one request a step further.
    pub remedies: Vec<&'static str>,
    pub needs: Needs,
}

/// What the app answered to one of the finding's requests, for whoever plans the next ones. It holds paths
/// and words of the app: it is for the report of this computer, and no event has it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Answer {
    pub request: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sent: Option<String>,
    pub status: Option<u16>,
    pub said: String,
    /// It ran the line in question.
    pub hit: bool,
    /// Requests that were answered like this one.
    pub times: usize,
    #[serde(skip)]
    step: Step,
}

/// As many different answers are kept as somebody reads.
const ANSWERS: usize = 8;

impl Reach {
    /// Whose session the request of a proof has. Whoever reads the proof has another installation, and
    /// has to know what stands there for it.
    fn sender(&self) -> Option<&'static str> {
        let by = |remedy: &str| self.remedies.contains(&remedy);
        Some(match self.needs {
            Needs::Nothing => return None,
            Needs::Account if by("sign-up") => {
                "the request has the session of an ordinary account, made with the application's own sign-up"
            }
            Needs::Account => "the request has the session of an ordinary account",
            Needs::Admin if by("setting") => {
                "the request has the value of a setting of this test installation, which only the operator of another one knows"
            }
            Needs::Admin if by("printed") => {
                "the request has a value that this test installation printed when it started, which only the operator of another one sees"
            }
            Needs::Admin if by("signed-token") => {
                "the request has a token signed with the secret of this test installation, which only the operator of another one knows"
            }
            Needs::Admin => {
                "the request has the session of an account that only the operator of an installation has"
            }
        })
    }
}

/// The proof with the words that say whose session its request has.
pub fn with_its_sender(outcome: Outcome, reach: Option<&Reach>) -> Outcome {
    match (outcome, reach.and_then(Reach::sender)) {
        (Outcome::Verified { how, mut poc }, Some(sender)) => {
            poc.evidence.push_str("; ");
            poc.evidence.push_str(sender);
            Outcome::Verified { how, poc }
        }
        (outcome, _) => outcome,
    }
}

#[derive(Default)]
struct Record {
    /// Requests count from `candidate_started` until a fix is tried.
    open: bool,
    /// Inside [`aside`]: sign-up, sign-in and other requests that are not the finding's own.
    aside: usize,
    signed_in: Option<Needs>,
    reach: Option<Reach>,
    answers: Vec<Answer>,
    /// The settings that the verifier gave the app it attacks.
    given: Vec<String>,
}

thread_local! {
    // Like the probing clock: candidates are verified one at a time on one thread.
    static RECORD: RefCell<Record> = RefCell::new(Record::default());
}

fn with_record<T>(act: impl FnOnce(&mut Record) -> T) -> T {
    RECORD.with(|record| act(&mut record.borrow_mut()))
}

/// Follows the same progress events as the probing clock.
pub(super) fn track(event: &str, evidence: Option<&str>) {
    with_record(|record| match (event, evidence) {
        ("candidate_started", _) => {
            *record = Record {
                open: true,
                ..Record::default()
            }
        }
        ("fix_started", _) => record.open = false,
        // This comes ahead of the record of its own request: [`sent`] has to see that this request got
        // further than the ones before, or what they needed would stay in the record.
        ("positive_evidence", Some("sink_hit")) if record.open && record.aside == 0 => {
            if let Some(reach) = &mut record.reach {
                reach.marker = true;
            }
        }
        _ => {}
    });
}

/// One request of the finding was sent and got this far; `signed` when it carried a session, `hit`
/// when it ran the line in question.
pub(super) fn sent(step: Step, status: Option<u16>, signed: bool, hit: bool) {
    with_record(|record| {
        if !record.open || record.aside > 0 {
            return;
        }
        let account = record.signed_in.unwrap_or(Needs::Account);
        let needs = match step {
            // The app asks for an account, or for more than the account that was used.
            Step::SignIn if signed && status == Some(403) => Needs::Admin,
            Step::SignIn => account,
            _ if signed => account,
            _ => Needs::Nothing,
        };
        let reach = record.reach.get_or_insert(Reach {
            outcome: Step::NoAnswer,
            status: None,
            requests: 0,
            marker: false,
            remedies: Vec::new(),
            needs: Needs::Nothing,
        });
        reach.requests += 1;
        reach.marker |= hit;
        let step = if hit { Step::Reached } else { step };
        if step > reach.outcome || reach.requests == 1 {
            reach.needs = needs;
        } else if step == reach.outcome
            && (needs == Needs::Nothing || (step == Step::SignIn && needs == Needs::Admin))
        {
            // An anonymous request got as far: nothing more is needed. Or an account was refused
            // like no account: the app wants more than that.
            reach.needs = needs;
        }
        if step >= reach.outcome {
            reach.outcome = step;
            reach.status = status;
        }
    });
}

/// What the app said to a request of the finding ([`sent`] has counted it). Answers that differ in a number
/// only are one, and of too many the ones that came least far are left out.
pub(super) fn heard(
    request: String,
    sent: Option<&str>,
    step: Step,
    status: Option<u16>,
    said: &str,
    hit: bool,
) {
    let short = |text: &str, most: usize| -> String {
        let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
        words.chars().take(most).collect()
    };
    let step = if hit { Step::Reached } else { step };
    let without_numbers = |text: &str| text.replace(|c: char| c.is_ascii_digit(), "");
    let answer = Answer {
        request: short(&request, 300),
        sent: sent.map(|body| short(body, 500)),
        status,
        said: short(said, 400),
        hit,
        times: 1,
        step,
    };
    with_record(|record| {
        if !record.open || record.aside > 0 {
            return;
        }
        let same = |known: &&mut Answer| {
            (known.status, known.hit) == (answer.status, answer.hit)
                && without_numbers(&known.said) == without_numbers(&answer.said)
        };
        if let Some(known) = record.answers.iter_mut().find(same) {
            known.times += 1;
            return;
        }
        record.answers.push(answer);
        if record.answers.len() > ANSWERS {
            let least = record.answers.iter().enumerate();
            let least = least.min_by_key(|(at, answer)| (answer.step, *at));
            if let Some((at, _)) = least {
                record.answers.remove(at);
            }
        }
    });
}

/// The answers to the requests of the finding that just ended, unless it was proven: a proof has its own.
pub(super) fn answers(outcome: &Outcome) -> Vec<Answer> {
    let answers = with_record(|record| std::mem::take(&mut record.answers));
    match outcome {
        Outcome::Verified { .. } => Vec::new(),
        _ => answers,
    }
}

/// The app that is attacked from here on runs with these settings of the verifier's own.
pub(super) fn started_with(given: &[String]) {
    with_record(|record| record.given = given.to_vec());
}

/// The names of the settings that the verifier gave the app of the finding that just ended, so
/// that a reader can see whether a proof rests on one.
pub(super) fn given() -> Vec<String> {
    with_record(|record| std::mem::take(&mut record.given))
}

/// `act`'s requests are not the finding's own.
pub(super) fn aside<T>(act: impl FnOnce() -> T) -> T {
    with_record(|record| record.aside += 1);
    let result = act();
    with_record(|record| record.aside = record.aside.saturating_sub(1));
    result
}

pub(super) fn is_aside() -> bool {
    with_record(|record| record.aside > 0)
}

/// `act` with a record of its own, which comes back with its result.
pub(super) fn apart<T>(act: impl FnOnce() -> T) -> (T, Option<Reach>) {
    let own = Record {
        open: true,
        ..Record::default()
    };
    let kept = with_record(|record| std::mem::replace(record, own));
    let result = act();
    let own = with_record(|record| std::mem::replace(record, kept));
    (result, own.reach)
}

/// What the sender of the finding's best request needed so far.
pub(super) fn needed() -> Option<Needs> {
    with_record(|record| record.reach.as_ref().map(|reach| reach.needs))
}

/// `seen` is how far the finding gets, whatever was recorded before; all requests count.
pub(super) fn replaced_by(mut seen: Reach) {
    with_record(|record| {
        seen.requests += record.reach.as_ref().map_or(0, |reach| reach.requests);
        record.reach = Some(seen);
    });
}

/// The requests that carry a session from now on have one that a sender needs this for. What held
/// before, for a session that is given up again.
pub(super) fn signed_in(needs: impl Into<Option<Needs>>) -> Option<Needs> {
    with_record(|record| std::mem::replace(&mut record.signed_in, needs.into()))
}

/// A session opened the gate, and the app answered this to it. The refusal before is not how far the
/// finding got any more, also where the new answer is a smaller step: behind the gate a record that
/// is not there is a 404.
pub(super) fn gate_opened(step: Step, status: Option<u16>) {
    with_record(|record| {
        let needs = record.signed_in.unwrap_or(Needs::Account);
        if let Some(reach) = &mut record.reach
            && reach.outcome == Step::SignIn
        {
            reach.outcome = step;
            reach.status = status;
            reach.needs = needs;
        }
    });
}

/// A remedy brought a request a step further.
pub(super) fn helped(remedy: &'static str) {
    with_record(|record| {
        if let Some(reach) = &mut record.reach
            && !reach.remedies.contains(&remedy)
        {
            reach.remedies.push(remedy);
        }
    });
}

/// The record of the finding that just ended; `None` when no request of it was sent.
pub(super) fn finished(outcome: &Outcome) -> Option<Reach> {
    with_record(|record| {
        record.open = false;
        let mut reach = record.reach.take()?;
        if matches!(outcome, Outcome::Verified { .. }) {
            reach.outcome = Step::Proven;
        } else if reach.marker {
            reach.outcome = reach.outcome.max(Step::Reached);
        }
        Some(reach)
    })
}

/// How far an answer shows its request got. `login_route` when the finding's own route is where
/// people sign in: its login page is its own answer.
pub(super) fn step_of(
    status: Option<u16>,
    location: Option<&str>,
    body: &str,
    login_route: bool,
) -> Step {
    match status {
        None => Step::NoAnswer,
        Some(429) => Step::Limited,
        Some(404 | 405) => Step::NoRoute,
        Some(403) if refuses_the_value(body) => Step::RefusedInput,
        Some(401 | 403) => Step::SignIn,
        Some(300..=399) if !login_route && location.is_some_and(leads_to_login) => Step::SignIn,
        Some(200..=299) if !login_route && is_login_page(body) => Step::SignIn,
        Some(100..=399) => Step::Answered,
        Some(_) if asks_for_session(body) => Step::SignIn,
        Some(400..=499) => Step::RefusedInput,
        Some(_) => Step::ServerError,
    }
}

/// Whether an answer shows that the request met a route of the app, also one that breaks at it.
pub(super) fn met_a_route(step: Step) -> bool {
    !matches!(step, Step::NoRoute | Step::NoAnswer | Step::Limited)
}

fn leads_to_login(location: &str) -> bool {
    let path = location.split(['?', '#']).next().unwrap_or(location);
    let path = path.to_ascii_lowercase();
    ["login", "log-in", "signin", "sign-in", "sign_in", "/auth"]
        .iter()
        .any(|word| path.contains(word))
}

/// Whether a refusal is about what was sent, and not about who sent it: an address or a path that the
/// app does not take from anybody (`URL not permitted`, `Forbidden path`).
fn refuses_the_value(body: &str) -> bool {
    const VALUES: [&str; 14] = [
        "url",
        "urls",
        "uri",
        "host",
        "hosts",
        "hostname",
        "domain",
        "domains",
        "path",
        "paths",
        "extension",
        "protocol",
        "scheme",
        "destination",
    ];
    const REFUSED: [&str; 8] = [
        "allowed",
        "permitted",
        "blocked",
        "forbidden",
        "disallowed",
        "outside",
        "whitelisted",
        "allowlisted",
    ];
    const ABOUT_THE_SENDER: [&str; 12] = [
        "sign",
        "signin",
        "login",
        "logged",
        "session",
        "token",
        "credentials",
        "permission",
        "permissions",
        "role",
        "admin",
        "unauthorized",
    ];
    if body.len() >= SHORT {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let refused = |word: Option<&&str>| word.is_some_and(|word| REFUSED.contains(word));
    !words.iter().any(|word| ABOUT_THE_SENDER.contains(word))
        && words.iter().enumerate().any(|(at, word)| {
            VALUES.contains(word)
                && (refused(at.checked_sub(1).and_then(|at| words.get(at)))
                    || (1..=4).any(|next| refused(words.get(at + next))))
        })
}

/// A refusal that asks for a session in words, whatever its status says.
fn asks_for_session(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.len() < 2_000
        && [
            "authentication required",
            "authentication is required",
            "login required",
            "log in to continue",
            "please log in",
            "please login",
            "please sign in",
            "sign in to continue",
            "not logged in",
            "must be logged in",
            "not authenticated",
            "unauthenticated",
            "no token provided",
        ]
        .iter()
        .any(|words| lower.contains(words))
}

/// Ids in the form of a database that no record has.
const NO_OBJECT: &str = "507f1f77bcf86cd799439011";
const NO_UUID: &str = "123e4567-e89b-42d3-a456-426614174000";

pub(super) fn is_no_records_id(id: &str) -> bool {
    [NO_OBJECT, NO_UUID].contains(&id)
}

/// Whether an answer says that there is no such record: a 404, or another refusal in these words.
pub(super) fn misses_a_record(status: Option<u16>, body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    match status {
        Some(404) => true,
        Some(400 | 410 | 422 | 500) => {
            lower.len() < 2_000
                && ["not found", "not exist", "no such", "notfound"]
                    .iter()
                    .any(|words| lower.contains(words))
        }
        _ => false,
    }
}

/// The value for a path parameter when a refusal says that the usual filler is no id of its
/// database. No record has it, but the handler goes on to where it looks for one.
pub(super) fn wanted_id(body: &str) -> Option<&'static str> {
    let lower = body.to_ascii_lowercase();
    if lower.contains("cast to objectid failed")
        || lower.contains("must be a 24 character hex string")
        || lower.contains("invalid objectid")
    {
        return Some(NO_OBJECT);
    }
    (lower.contains("type uuid") || lower.contains("invalid uuid")).then_some(NO_UUID)
}

/// `probe` with that id in every path parameter that neither the source nor the attack fills.
pub(super) fn fill_path_ids(probe: &Probe, body: &str) -> Option<Probe> {
    let attacked = match &probe.entry {
        Entry::PathParam(name) => Some(name.as_str()),
        _ => None,
    };
    let ids = path_ids(&probe.path, attacked, &probe.path_fillers, wanted_id(body)?);
    if ids.is_empty() {
        return None;
    }
    let mut filled = probe.clone();
    filled.path_fillers.extend(ids);
    Some(filled)
}

fn path_ids(
    path: &str,
    attacked: Option<&str>,
    known: &[(String, String)],
    id: &str,
) -> Vec<(String, String)> {
    path.split('{')
        .skip(1)
        .filter_map(|rest| rest.split('}').next())
        .filter(|name| attacked != Some(*name) && known.iter().all(|(known, _)| known != name))
        .map(|name| (name.to_owned(), id.to_owned()))
        .collect()
}

/// Whether a refusal asks for the token that a page of the app carries (a CSRF check).
pub(super) fn asks_for_form_token(status: Option<u16>, body: &str) -> bool {
    let asks = || {
        let lower = body.to_ascii_lowercase();
        lower.contains("csrf") || lower.contains("xsrf")
    };
    match status {
        Some(419) => true,
        Some(400 | 401 | 403 | 422) => asks(),
        // An error handler of the app's own answers with it to everything.
        Some(500) => body.len() < SHORT && asks(),
        _ => false,
    }
}

/// The length of an answer that says one thing. A page or a listing has these words by chance.
const SHORT: usize = 2_000;

/// Whether a refusal says that the request comes from no page of the app: a check of `Origin`,
/// `Referer` or `Sec-Fetch-Site`.
pub(super) fn asks_for_own_origin(status: Option<u16>, body: &str) -> bool {
    if !matches!(status, Some(400 | 401 | 403 | 500)) || body.len() >= SHORT {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    let word = |word: &str| {
        lower.match_indices(word).any(|(at, _)| {
            let letter = |byte: Option<&u8>| byte.is_some_and(u8::is_ascii_alphabetic);
            let bytes = lower.as_bytes();
            !letter(at.checked_sub(1).and_then(|at| bytes.get(at)))
                && !letter(bytes.get(at + word.len()))
        })
    };
    [
        "cross-site",
        "cross site",
        "cross-origin",
        "cross origin",
        "same-site",
        "sec-fetch",
        "allowed by cors",
    ]
    .iter()
    .any(|words| lower.contains(words))
        || ["origin", "origins", "referer", "referrer"]
            .iter()
            .any(|one| word(one))
}

/// Whether a refusal says that the client is no browser.
pub(super) fn asks_for_a_browser(status: Option<u16>, body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    matches!(status, Some(400 | 403))
        && body.len() < SHORT
        && [
            "bot access",
            "bots are",
            "user agent",
            "user-agent",
            "crawler",
        ]
        .iter()
        .any(|words| lower.contains(words))
}

/// Whether a cookie, a field or a header with this name holds a CSRF token.
pub(super) fn names_a_form_token(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("csrf") || name.contains("xsrf")
}

/// The header that a refusal asks for by its name, with the value that it gives or the usual one: a
/// check that the request comes from no foreign page (`must send X-Requested-With`). Not one that
/// carries something that a client has to know.
pub(super) fn named_header(refusal: &str) -> Option<(String, String)> {
    const SECRETS: [&str; 10] = [
        "key", "token", "auth", "secret", "sign", "csrf", "xsrf", "pass", "session", "user",
    ];
    let at = refusal.find("X-").or_else(|| refusal.find("x-"))?;
    let rest = refusal.get(at..)?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    let lower = name.to_ascii_lowercase();
    if name.len() < 4 || name.len() > 40 || SECRETS.iter().any(|word| lower.contains(word)) {
        return None;
    }
    let after = rest.get(name.len()..).unwrap_or_default();
    let given = after
        .trim_start_matches(['\'', '"', '`', '\\'])
        .strip_prefix([':', '='])
        .map(|value| {
            value
                .trim_start()
                .trim_start_matches(['\'', '"', '`', '\\'])
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .collect::<String>()
        })
        .filter(|value| (1..=40).contains(&value.len()));
    let usual = if lower == "x-requested-with" {
        "XMLHttpRequest"
    } else {
        "1"
    };
    Some((name, given.unwrap_or_else(|| usual.to_owned())))
}

/// A CSRF token of the app, with what goes with it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct FormToken {
    pub token: String,
    /// As `name=value` pairs.
    pub cookies: Vec<String>,
    /// The field that the app's own form has it in.
    pub field: Option<String>,
}

/// The CSRF token in an answer of the app and the cookies that go with it. It stands in a JSON
/// answer, a hidden field, a meta element, or only in a cookie of its own.
pub(super) fn form_token(body: &str, cookies: &[String]) -> Option<FormToken> {
    let pairs: Vec<String> = cookies
        .iter()
        .filter_map(|cookie| cookie.split(';').next())
        .map(|pair| pair.trim().to_owned())
        .filter(|pair| pair.contains('='))
        .collect();
    let plain = |token: &str| {
        (8..=1024).contains(&token.len())
            && token
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'<' | b'>'))
    };
    let in_json = || {
        let value: Value = serde_json::from_str(body).ok()?;
        let object = value.as_object()?;
        named_form_token(object, 1)
            .or_else(|| object.get("token")?.as_str().map(str::to_owned))
            .map(|token| (token, None))
    };
    let in_page = || {
        body.split('<')
            .filter(|tag| tag.starts_with("input") || tag.starts_with("meta"))
            .filter_map(|tag| tag.split('>').next())
            .filter(|tag| names_a_form_token(tag))
            .find_map(|tag| {
                let after = |starts: &[&str]| {
                    let (_, rest) = starts.iter().find_map(|start| tag.split_once(start))?;
                    rest.split(['"', '\'']).next().map(str::to_owned)
                };
                let token = after(&["value=\"", "content=\"", "value='", "content='"])?;
                let field = after(&["name=\"", "name='"]).filter(|_| tag.starts_with("input"));
                Some((token, field))
            })
    };
    let in_cookie = || form_token_of_cookies(&pairs).map(|token| (token, None));
    let plain = |(token, _): &(String, Option<String>)| plain(token);
    let (token, field) = in_json()
        .filter(plain)
        .or_else(|| in_page().filter(plain))
        .or_else(|| in_cookie().filter(plain))?;
    Some(FormToken {
        token,
        cookies: pairs,
        field,
    })
}

/// The CSRF token that a JSON answer names as one, at most `depth` objects deep.
pub(super) fn named_form_token(
    object: &serde_json::Map<String, Value>,
    depth: usize,
) -> Option<String> {
    let named = object.iter().find(|(name, _)| names_a_form_token(name));
    if let Some(token) = named.and_then(|(_, value)| value.as_str()) {
        return Some(token.to_owned());
    }
    let inner = object.values().filter_map(Value::as_object);
    (depth > 0)
        .then(|| {
            inner
                .into_iter()
                .find_map(|inner| named_form_token(inner, depth - 1))
        })
        .flatten()
}

/// The CSRF token among these `name=value` cookies. The app's page reads it there and sends it once
/// more in a header.
pub(super) fn form_token_of_cookies(pairs: &[String]) -> Option<String> {
    pairs
        .iter()
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, value)| names_a_form_token(name) && !value.is_empty())
        .map(|(_, value)| decoded(value))
}

/// The value of a cookie without its percent signs, the way that a cookie parser reads it.
fn decoded(value: &str) -> String {
    let mut bytes = Vec::with_capacity(value.len());
    let mut rest = value.as_bytes();
    while let Some((first, after)) = rest.split_first() {
        let code = (*first == b'%')
            .then(|| after.get(..2))
            .flatten()
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        match code {
            Some(byte) => {
                bytes.push(byte);
                rest = after.get(2..).unwrap_or_default();
            }
            None => {
                bytes.push(*first);
                rest = after;
            }
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| value.to_owned())
}

/// A page with a password field.
fn is_login_page(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("<form")
        && lower
            .split("<input")
            .skip(1)
            .filter_map(|rest| rest.split('>').next())
            .any(|tag| {
                let tag: String = tag
                    .chars()
                    .filter(|c| !c.is_whitespace() && !matches!(c, '"' | '\''))
                    .collect();
                tag.contains("type=password")
            })
}

/// The part of a request that a refusal speaks of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Part {
    Body,
    Query,
    /// Path parameters, headers and cookies: not filled here.
    Other,
}

/// What kind of value a refusal wants for a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Text,
    Number,
    Boolean,
    List,
    Object,
    Email,
    Url,
    Uuid,
    Date,
    ObjectId,
}

/// A field that a refusal names, with what it says about it.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct NamedField {
    pub path: Vec<String>,
    pub part: Option<Part>,
    pub kind: Option<Kind>,
    /// The values the refusal lists as allowed.
    pub choices: Vec<Value>,
    pub min_length: usize,
}

impl NamedField {
    fn new(path: Vec<String>) -> Self {
        Self {
            path,
            part: None,
            kind: None,
            choices: Vec::new(),
            min_length: 0,
        }
    }

    /// A field of which only the name is known.
    pub(super) fn named(name: &str) -> Self {
        Self::new(vec![name.to_owned()])
    }
}

/// How many fields one refusal may name, and how deep its JSON is read.
const MAX_FIELDS: usize = 24;
const MAX_DEPTH: usize = 8;

/// The fields that a refusal names, in the forms Node's validators answer with: zod
/// (`issues[].path`, `fieldErrors`, `format()`), Joi and celebrate (`details[].path`,
/// `validation.*.keys`), class-validator (`message[]`), express-validator (`errors[].path` or
/// `param`), ajv (`instancePath`, `params.missingProperty`), Fastify's and Mongoose's sentences, and
/// the plain sentences of hand-written checks.
pub(super) fn named_fields(body: &str) -> Vec<NamedField> {
    let mut found = Fields(Vec::new());
    match serde_json::from_str::<Value>(body) {
        Ok(value) => found.read(&value, 0),
        Err(_) => found.read_text(body),
    }
    found.0
}

struct Fields(Vec<NamedField>);

impl Fields {
    /// Adds a field, or what this mention says more about one already found.
    fn add(&mut self, field: NamedField) {
        let name = |part: &String| {
            !part.is_empty()
                && part.len() <= 64
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '$'))
        };
        if field.path.is_empty() || field.path.len() > 6 || !field.path.iter().all(name) {
            return;
        }
        // Never an own key of the prototype chain: that is an attack's to choose, not a remedy's.
        if field
            .path
            .iter()
            .any(|part| matches!(part.as_str(), "__proto__" | "constructor" | "prototype"))
        {
            return;
        }
        if let Some(known) = self.0.iter_mut().find(|known| known.path == field.path) {
            known.part = known.part.or(field.part);
            known.kind = known.kind.or(field.kind);
            known.min_length = known.min_length.max(field.min_length);
            if known.choices.is_empty() {
                known.choices = field.choices;
            }
        } else if self.0.len() < MAX_FIELDS {
            self.0.push(field);
        }
    }

    fn read(&mut self, value: &Value, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        match value {
            Value::Object(map) => {
                let own = issue(map);
                let named = own.is_some();
                if let Some(field) = own {
                    self.add(field);
                }
                // celebrate and hapi: `{"source":"body","keys":["name"],"message":"..."}`.
                if let (Some(Value::Array(keys)), Some(source)) =
                    (map.get("keys"), map.get("source"))
                {
                    for key in keys.iter().filter_map(Value::as_str) {
                        let mut field = NamedField::new(split_path(key));
                        field.part = source.as_str().and_then(part_named);
                        self.add(field);
                    }
                }
                for (key, inner) in map {
                    match (key.as_str(), inner) {
                        // `{"fieldErrors":{"name":["Required"]}}`, `{"errors":{"name":"..."}}`.
                        ("fieldErrors" | "errors" | "fields", Value::Object(by_name)) => {
                            for (name, says) in by_name {
                                let lists = matches!(name.as_str(), "fieldErrors" | "formErrors");
                                let says_something = match says {
                                    Value::String(text) => !text.is_empty(),
                                    Value::Array(items) => !items.is_empty(),
                                    Value::Object(_) => true,
                                    _ => false,
                                };
                                if says_something && !lists {
                                    let mut field = NamedField::new(split_path(name));
                                    describe(&mut field, says);
                                    self.add(field);
                                }
                            }
                            self.read(inner, depth + 1);
                        }
                        // `{"error":"Missing parameters","required":["first","second"]}`.
                        (
                            "required" | "missing" | "missingFields" | "requiredFields",
                            Value::Array(names),
                        ) if names.iter().all(Value::is_string) => {
                            for name in names.iter().filter_map(Value::as_str) {
                                self.add(NamedField::new(split_path(name)));
                            }
                        }
                        // zod's `format()`: `{"name":{"_errors":["Required"]}}`.
                        (name, Value::Object(nested))
                            if nested
                                .get("_errors")
                                .and_then(Value::as_array)
                                .is_some_and(|errors| !errors.is_empty()) =>
                        {
                            let mut field = NamedField::new(vec![name.to_owned()]);
                            describe(&mut field, inner);
                            self.add(field);
                        }
                        (_, Value::Object(_) | Value::Array(_)) => self.read(inner, depth + 1),
                        // What an issue says of itself is read with it, above.
                        (
                            "message" | "msg" | "error" | "errors" | "detail" | "details"
                            | "reason" | "title" | "description" | "err",
                            Value::String(text),
                        ) if !named => self.read_text(text),
                        _ => {}
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    match item {
                        Value::String(text) => self.read_text(text),
                        other => self.read(other, depth + 1),
                    }
                }
            }
            _ => {}
        }
    }

    fn read_text(&mut self, text: &str) {
        let text = text.trim();
        // `res.json({ error: err.message })` with a zod error: the message is itself JSON.
        if text.starts_with(['[', '{'])
            && let Ok(value) = serde_json::from_str::<Value>(text)
        {
            self.read(&value, 2);
            return;
        }
        for sentence in text
            .get(..4000.min(text.len()))
            .unwrap_or_default()
            .split(['\n', ';'])
        {
            for field in fields_in_sentence(sentence) {
                self.add(field);
            }
        }
    }
}

/// One validator's issue about one field, when this object is one.
fn issue(map: &serde_json::Map<String, Value>) -> Option<NamedField> {
    let text = |key: &str| map.get(key).and_then(Value::as_str);
    let says = ["message", "msg", "kind", "type", "location", "code", "rule"]
        .iter()
        .any(|key| map.contains_key(*key));
    let mut path = match map.get("path") {
        // zod, Joi, yup's `inner`.
        Some(Value::Array(parts)) if says => parts
            .iter()
            .filter_map(|part| match part {
                Value::String(name) => Some(name.clone()),
                Value::Number(index) => Some(index.to_string()),
                _ => None,
            })
            .collect(),
        // express-validator 7 and Mongoose; a URL under this name is an error page's, not a field.
        Some(Value::String(name)) if says && !name.contains('/') => split_path(name),
        _ => Vec::new(),
    };
    if path.is_empty() {
        path = if let Some(name) = text("param").or_else(|| text("field")).filter(|_| says) {
            split_path(name)
        } else if let Some(pointer) = text("instancePath").or_else(|| text("dataPath")) {
            split_path(pointer)
        } else if let Some(name) = text("property")
            && (map.contains_key("constraints") || name.starts_with('/'))
        {
            split_path(name)
        } else {
            Vec::new()
        };
    }
    if let Some(name) = map
        .get("params")
        .and_then(|params| params.get("missingProperty"))
        .and_then(Value::as_str)
    {
        path.extend(split_path(name));
    }
    if path.is_empty() {
        return None;
    }
    let mut field = NamedField::new(path);
    field.part = text("location").or_else(|| text("in")).and_then(part_named);
    describe(&mut field, &Value::Object(map.clone()));
    Some(field)
}

fn part_named(name: &str) -> Option<Part> {
    Some(match name.to_ascii_lowercase().as_str() {
        "body" | "payload" => Part::Body,
        "query" | "querystring" => Part::Query,
        "params" | "param" | "path" | "headers" | "header" | "cookies" | "cookie" => Part::Other,
        _ => return None,
    })
}

/// `address.street`, `/address/street`, `items[0].name`.
fn split_path(path: &str) -> Vec<String> {
    path.split(['.', '/', '[', ']'])
        .filter(|part| !part.is_empty())
        .map(|part| part.trim_matches(['"', '\'', '`']).to_owned())
        .collect()
}

/// What an issue says about the value it wants: the type, a format, the allowed values, a length.
fn describe(field: &mut NamedField, says: &Value) {
    let text = |key: &str| says.get(key).and_then(Value::as_str).unwrap_or_default();
    let mut words = String::new();
    for key in ["expected", "validation", "format", "message", "msg"] {
        words.push_str(text(key));
        words.push(' ');
    }
    // Joi's `number.base` and zod's `too_small` with the type it is about.
    words.push_str(text("type").strip_suffix(".base").unwrap_or_default());
    if let Some(wanted) = says.get("params") {
        for key in ["type", "format"] {
            words.push(' ');
            words.push_str(wanted.get(key).and_then(Value::as_str).unwrap_or_default());
        }
    }
    match says {
        Value::String(sentence) => words.push_str(sentence),
        Value::Array(sentences) => {
            for sentence in sentences.iter().filter_map(Value::as_str) {
                words.push_str(sentence);
                words.push(' ');
            }
        }
        _ => {
            for sentence in says
                .get("constraints")
                .and_then(Value::as_object)
                .into_iter()
                .flat_map(|rules| rules.values())
                .filter_map(Value::as_str)
            {
                words.push_str(sentence);
                words.push(' ');
            }
        }
    }
    field.kind = field.kind.or_else(|| kind_in(&words));
    let listed = says
        .get("options")
        .or_else(|| says.get("values"))
        .or_else(|| says.get("enumValues"))
        .or_else(|| says.get("params").and_then(|p| p.get("allowedValues")))
        .or_else(|| says.get("context").and_then(|c| c.get("valids")))
        .and_then(Value::as_array);
    if let Some(listed) = listed {
        field.choices = listed
            .iter()
            .filter(|value| value.is_string() || value.is_number() || value.is_boolean())
            .cloned()
            .collect();
    } else if field.choices.is_empty() {
        field.choices = choices_in(&words);
    }
    let smallest = says
        .get("minimum")
        .or_else(|| says.get("params").and_then(|p| p.get("limit")))
        .or_else(|| says.get("context").and_then(|c| c.get("limit")))
        .and_then(Value::as_u64)
        .and_then(|limit| usize::try_from(limit).ok())
        .or_else(|| length_in(&words));
    if field.kind != Some(Kind::Number) {
        field.min_length = field.min_length.max(smallest.unwrap_or_default().min(256));
    }
}

/// The kind of value a validator's words ask for.
fn kind_in(words: &str) -> Option<Kind> {
    // `expected string, received undefined`: only what is expected counts.
    let lower = words.to_ascii_lowercase();
    // A phone number is written as a text.
    let lower = lower.replace("phone number", "phone");
    let lower = lower.split(", received").next().unwrap_or_default();
    let has = |options: &[&str]| options.iter().any(|word| lower.contains(word));
    if has(&["mongodb id", "objectid", "object id"]) {
        Some(Kind::ObjectId)
    } else if has(&["uuid", "guid"]) {
        Some(Kind::Uuid)
    } else if has(&["email"]) && has(&["valid", "must be", "invalid", "format"]) {
        Some(Kind::Email)
    } else if has(&[
        "must be a url",
        "valid url",
        "valid uri",
        "invalid url",
        "format \"uri\"",
    ]) {
        Some(Kind::Url)
    } else if has(&[
        "iso 8601",
        "valid date",
        "date-time",
        "date instance",
        "date string",
    ]) {
        Some(Kind::Date)
    } else if has(&["boolean"]) {
        Some(Kind::Boolean)
    } else if has(&["an array", "be array", "expected array", "array "]) && !has(&["each value"])
        || has(&["at least"]) && has(&[" item", " element"])
    {
        Some(Kind::List)
    } else if has(&[
        "be a number",
        "be number",
        "expected number",
        "integer",
        "number ",
        "numeric",
    ]) {
        Some(Kind::Number)
    } else if has(&["an object", "be object", "expected object", "object "]) {
        Some(Kind::Object)
    } else if has(&["be a string", "be string", "expected string", "string "]) {
        Some(Kind::Text)
    } else {
        None
    }
}

/// The values after "one of": `must be one of the following values: a, b`, `must be one of [a, b]`,
/// `expected 'a' | 'b'`.
fn choices_in(words: &str) -> Vec<Value> {
    let Some((_, listed)) = words
        .split_once("following values:")
        .or_else(|| words.split_once("one of"))
        .or_else(|| {
            words
                .split_once("Expected '")
                .filter(|(_, l)| l.contains('|'))
        })
    else {
        return quoted_choices(words);
    };
    listed
        .split(['.', ')', '\n', ']'])
        .next()
        .unwrap_or_default()
        .split([',', '|'])
        .map(|value| value.trim_matches(|c: char| c.is_whitespace() || "\"'`[(:".contains(c)))
        .filter(|value| !value.is_empty() && value.len() <= 64)
        .take(16)
        .map(|value| Value::String(value.to_owned()))
        .collect()
}

/// `must be "red", "green", or "blue"`: two quoted values or more after "must be". One quoted word
/// is as likely the field's own name.
fn quoted_choices(words: &str) -> Vec<Value> {
    let Some((_, listed)) = words
        .split_once("must be ")
        .or_else(|| words.split_once("should be "))
    else {
        return Vec::new();
    };
    let listed = listed.trim_start().trim_start_matches("either ");
    if !listed.starts_with(['"', '\'', '`']) {
        return Vec::new();
    }
    let found: Vec<Value> = listed
        .split(['"', '\'', '`'])
        .skip(1)
        .step_by(2)
        .filter(|value| !value.is_empty() && value.len() <= 64)
        .take(16)
        .map(|value| Value::String(value.to_owned()))
        .collect();
    if found.len() < 2 { Vec::new() } else { found }
}

/// The number in `at least 8 characters`, `longer than or equal to 8 characters`.
fn length_in(words: &str) -> Option<usize> {
    let lower = words.to_ascii_lowercase();
    let before = [" character", " item", " element"]
        .iter()
        .find_map(|unit| Some(lower.split_once(unit)?.0))?;
    if !["at least", "longer than", "minimum", "min ", ">="]
        .iter()
        .any(|word| before.contains(word))
    {
        return None;
    }
    before
        .rsplit(|c: char| !c.is_ascii_digit())
        .find(|digits| !digits.is_empty())
        .and_then(|digits| digits.parse().ok())
}

/// The fields a sentence names as missing or wrong.
fn fields_in_sentence(sentence: &str) -> Vec<NamedField> {
    let sentence = sentence.trim();
    let mut out: Vec<NamedField> = Vec::new();
    // Fastify: `body must have required property 'name'`, `body/address/zip must be string`.
    let first = sentence.split_whitespace().next().unwrap_or_default();
    let (place, below) = first.split_once('/').unwrap_or((first, ""));
    let part = part_named(place).filter(|_| sentence.contains(" must "));
    if let Some((_, name)) = sentence.split_once("required property ") {
        let mut path = part.map(|_| split_path(below)).unwrap_or_default();
        path.extend(split_path(first_word(name)));
        let mut field = NamedField::new(path);
        field.part = part;
        return vec![field];
    }
    if part.is_some() && !below.is_empty() {
        let mut field = NamedField::new(split_path(below));
        field.part = part;
        describe(&mut field, &Value::String(sentence.to_owned()));
        return vec![field];
    }
    // `Missing required fields: name, email`, `Missing parameter "name"`.
    let lower = sentence.to_ascii_lowercase();
    if lower.contains("missing") || lower.contains("required") || lower.contains("provide") {
        let listed = sentence
            .split_once(':')
            .filter(|(before, _)| {
                let before = before.to_ascii_lowercase();
                ["missing", "required", "field", "param"]
                    .iter()
                    .any(|word| before.contains(word))
            })
            .map(|(_, listed)| listed);
        if let Some(listed) = listed {
            let names = names_in_list(listed);
            if !names.is_empty() {
                return names
                    .into_iter()
                    .map(|name| NamedField::new(split_path(&name)))
                    .collect();
            }
        }
    }
    // `"name" is required`, `name must be a string`, `name, email and age are required`.
    for marker in [
        " is required",
        " are required",
        " is missing",
        " are missing",
        " cannot be null",
        " cannot be empty",
        " can't be empty",
        " can not be empty",
        " is not allowed to be empty",
        " must be ",
        " must have ",
        " must contain ",
        " should not be ",
        " should be ",
        " is a required field",
        " is invalid",
        " is not valid",
    ] {
        let Some((before, _)) = sentence.split_once(marker) else {
            continue;
        };
        let several = marker.contains(" are ");
        let names = if several {
            names_in_list(before)
        } else {
            last_word(before)
                .map(|name| match uncapitalized(before, &name) {
                    Some(field) => field,
                    None => name,
                })
                .into_iter()
                .collect()
        };
        for name in names {
            let mut path = split_path(&name);
            // `User.name cannot be null`: the model, then its column.
            if marker == " cannot be null" && path.len() > 1 {
                path = path.split_off(path.len() - 1);
            }
            let mut field = NamedField::new(path);
            if !several {
                describe(&mut field, &Value::String(sentence.to_owned()));
            }
            out.push(field);
        }
        break;
    }
    out
}

fn first_word(text: &str) -> &str {
    text.trim_start_matches(|c: char| c.is_whitespace() || "'\"`".contains(c))
        .split(|c: char| c.is_whitespace() || "'\"`,".contains(c))
        .next()
        .unwrap_or_default()
        .trim_end_matches('.')
}

/// Words of a sentence that are not a field's name.
const PLAIN_WORDS: [&str; 24] = [
    "a",
    "all",
    "an",
    "and",
    "argument",
    "both",
    "body",
    "data",
    "field",
    "fields",
    "input",
    "it",
    "or",
    "parameter",
    "parameters",
    "params",
    "path",
    "please",
    "property",
    "request",
    "the",
    "these",
    "this",
    "value",
];

fn last_word(before: &str) -> Option<String> {
    let word = before
        .rsplit(|c: char| c.is_whitespace() || "'\"`(:".contains(c))
        .find(|word| !word.is_empty())?;
    let word = word.trim_matches(|c: char| !(c.is_ascii_alphanumeric() || "_$]".contains(c)));
    (!word.is_empty() && !PLAIN_WORDS.contains(&word.to_ascii_lowercase().as_str()))
        .then(|| word.to_owned())
}

/// `Name must be between 2 and 80 characters`: a sentence begins with a capital, a field does not.
fn uncapitalized(before: &str, name: &str) -> Option<String> {
    let (first, rest) = name.split_at_checked(1)?;
    let begins = before.trim() == name
        && first.bytes().all(|b| b.is_ascii_uppercase())
        && rest.bytes().all(|b| b.is_ascii_lowercase());
    begins.then(|| format!("{}{rest}", first.to_ascii_lowercase()))
}

/// `name, email and age`: each a single word, else this is no list of names.
fn names_in_list(listed: &str) -> Vec<String> {
    let spaced = listed.replace(" and ", ",").replace(" or ", ",");
    let mut names = Vec::new();
    for item in spaced.split(',') {
        let item = item.trim_matches(|c: char| c.is_whitespace() || "'\"`.()[]{}".contains(c));
        let word = item
            .split_whitespace()
            .filter(|word| !PLAIN_WORDS.contains(&word.to_ascii_lowercase().as_str()))
            .collect::<Vec<_>>();
        match word.as_slice() {
            [] => {}
            [one] => names.push((*one).to_owned()),
            _ => return Vec::new(),
        }
    }
    names
}

/// A plausible value for a field: what the refusal allows or asks for, else by the field's name.
pub(super) fn value_for(field: &NamedField, nonce: &str) -> Value {
    use serde_json::json;
    if let Some(choice) = field.choices.first() {
        return choice.clone();
    }
    let name = field.path.last().map_or("", String::as_str);
    let lower = name.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| lower.contains(word));
    let value = match field.kind {
        Some(Kind::Boolean) => return json!(true),
        Some(Kind::Number) => return json!(field.min_length.max(1)),
        Some(Kind::List) => {
            let item = json!(format!("jss{nonce}"));
            return Value::Array(vec![item; field.min_length.min(4)]);
        }
        Some(Kind::Object) => return json!({}),
        Some(Kind::Uuid) => return json!("3f2b8c1e-5d4a-4e6f-9a7b-1c2d3e4f5a6b"),
        Some(Kind::ObjectId) => return json!("507f1f77bcf86cd799439011"),
        Some(Kind::Email) => format!("{nonce}@example.com"),
        Some(Kind::Url) => "https://example.com/".to_owned(),
        Some(Kind::Date) => "2000-01-01T00:00:00.000Z".to_owned(),
        Some(Kind::Text) | None => {
            if field.kind.is_none() && has(&["accept", "agree", "consent", "terms"]) {
                return json!(true);
            } else if has(&["email", "mail"]) {
                format!("{nonce}@example.com")
            } else if has(&["password", "passwd", "pass", "pwd"]) {
                format!("Jss-{nonce}-Aa1!")
            } else if has(&["phone", "mobile"]) {
                "+15555550123".to_owned()
            } else if has(&["url", "link", "website", "avatar", "image"]) {
                "https://example.com/".to_owned()
            } else if has(&["date", "birth", "_at", "time"]) {
                "2000-01-01".to_owned()
            } else if field.kind.is_none()
                && has(&[
                    "age", "count", "number", "qty", "quantity", "amount", "price", "year", "size",
                ])
            {
                return json!(1);
            } else {
                format!("jss{nonce}")
            }
        }
    };
    let padding = field.min_length.saturating_sub(value.len());
    json!(value + &"x".repeat(padding))
}

/// Puts `value` at `path` in `object`, making the objects and lists on the way. A field that is
/// there already stays, unless `replace`. Whether anything changed.
fn put(object: &mut Value, path: &[String], value: Value, replace: bool) -> bool {
    let Some((name, below)) = path.split_first() else {
        return false;
    };
    let slot = match (&mut *object, name.parse::<usize>()) {
        (Value::Array(items), Ok(index)) if index <= items.len() && index < 4 => {
            if index == items.len() {
                items.push(Value::Null);
            }
            items.get_mut(index)
        }
        (Value::Object(map), _) => Some(map.entry(name.clone()).or_insert(Value::Null)),
        _ => None,
    };
    let Some(slot) = slot else {
        return false;
    };
    if below.is_empty() {
        if *slot == value || !(slot.is_null() || replace) {
            return false;
        }
        *slot = value;
        return true;
    }
    if !(slot.is_object() || slot.is_array()) {
        let list = below
            .first()
            .is_some_and(|next| next.parse::<usize>().is_ok());
        *slot = if list {
            Value::Array(Vec::new())
        } else {
            Value::Object(serde_json::Map::new())
        };
    }
    put(slot, below, value, replace)
}

/// The JSON object `body` with the named fields filled in, except `keep`; `None` when the refusal
/// names nothing that changes it.
pub(super) fn fill_body(
    body: &str,
    fields: &[NamedField],
    keep: &[&str],
    nonce: &str,
) -> Option<String> {
    let mut object: Value = serde_json::from_str(body).ok()?;
    if !object.is_object() {
        return None;
    }
    let mut changed = false;
    for field in fields {
        let first = field.path.first().map_or("", String::as_str);
        if keep.contains(&first) || matches!(field.part, Some(Part::Query | Part::Other)) {
            continue;
        }
        // What was sent and refused is replaced only when the refusal says what it wants instead.
        let known_better = field.kind.is_some() || !field.choices.is_empty();
        changed |= put(
            &mut object,
            &field.path,
            value_for(field, nonce),
            known_better,
        );
    }
    changed.then(|| object.to_string())
}

/// The fields that a refusal says it does not take: Joi's `"x" is not allowed`, class-validator's
/// `property x should not exist`, zod's `unrecognized_keys`, ajv's `additionalProperty`.
pub(super) fn unwanted_fields(refusal: &str) -> Vec<String> {
    let text = refusal.replace("\\\"", "\"");
    let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    let mut names: Vec<String> = Vec::new();
    for ending in [" is not allowed", " should not exist"] {
        for (at, _) in text.match_indices(ending) {
            let after = text.get(at + ending.len()..).unwrap_or_default();
            // `"x" is not allowed to be empty` wants a value.
            if after.starts_with(" to ") {
                continue;
            }
            let before = text.get(..at).unwrap_or_default();
            let before = before.trim_end_matches(['"', '\'', '`']);
            names.extend(before.rsplit(|c| !word(c)).next().map(str::to_owned));
        }
    }
    for opening in ["Unrecognized key", "\"additionalProperty\""] {
        for (at, _) in text.match_indices(opening) {
            let listed = text.get(at + opening.len()..).unwrap_or_default();
            let listed = listed.split_once(':').map_or("", |(_, listed)| listed);
            let listed = listed.split([']', '}', '\n']).next().unwrap_or_default();
            for item in listed.split(',') {
                let name = item.trim_matches(|c| !word(c));
                if !name.contains(|c| !word(c)) {
                    names.push(name.to_owned());
                }
            }
        }
    }
    names.retain(|name| !name.is_empty());
    names
}

/// The JSON object `body` without the fields that the refusal does not take, except `keep`; `None`
/// when that changes nothing.
pub(super) fn without_unwanted(body: &str, refusal: &str, keep: &[&str]) -> Option<String> {
    let mut object: Value = serde_json::from_str(body).ok()?;
    let fields = object.as_object_mut()?;
    let before = fields.len();
    for name in unwanted_fields(refusal) {
        if !keep.contains(&name.as_str()) {
            fields.remove(&name);
        }
    }
    (fields.len() < before).then(|| object.to_string())
}

/// The probe without the fields beside the attacked one that the refusal does not take.
pub(super) fn trim_probe(probe: &Probe, refusal: &str) -> Option<Probe> {
    let unwanted = unwanted_fields(refusal);
    let mut next = probe.clone();
    next.siblings.retain(|(name, _)| !unwanted.contains(name));
    next.body_requires
        .retain(|(name, _)| !unwanted.contains(name));
    (next != *probe).then_some(next)
}

/// The probe with the fields that a refusal names filled in, beside the value under attack, which
/// is never touched. `None` when the refusal names nothing new.
pub(super) fn fill_probe(probe: &Probe, fields: &[NamedField], nonce: &str) -> Option<Probe> {
    let (attacked, in_query) = match &probe.entry {
        Entry::Query(name) => (Some(name.as_str()), true),
        Entry::Body(Some(name)) if probe.element_body.is_none() => (Some(name.as_str()), false),
        // The whole body is the payload.
        Entry::Body(_) => return None,
        Entry::PathParam(name) | Entry::Header(name) => (Some(name.as_str()), false),
        Entry::Url => (None, false),
    };
    let beside = matches!(probe.entry, Entry::Query(_) | Entry::Body(_));
    let known = if beside {
        &probe.siblings
    } else {
        &probe.body_requires
    };
    let part = if in_query { Part::Query } else { Part::Body };
    let mut object = Value::Object(
        known
            .iter()
            .map(|(name, value)| (name.clone(), member(value)))
            .collect(),
    );
    let mut touched: Vec<&str> = Vec::new();
    for field in fields {
        let Some(first) = field.path.first().map(String::as_str) else {
            continue;
        };
        let own = beside && attacked.is_some_and(|name| nested::meets(name, &field.path));
        if own || field.part.is_some_and(|wanted| wanted != part) {
            continue;
        }
        let known_better = field.kind.is_some() || !field.choices.is_empty();
        if put(
            &mut object,
            &field.path,
            value_for(field, nonce),
            known_better,
        ) {
            touched.push(first);
        }
    }
    if touched.is_empty() {
        return None;
    }
    let mut filled = known.clone();
    for (name, value) in object.as_object()? {
        if !touched.contains(&name.as_str()) {
            continue;
        }
        let text = match value {
            Value::String(text) => text.clone(),
            // A form or a query has only text; in JSON `true` must stay a boolean.
            Value::Bool(flag) if !in_query && probe.multipart.is_none() => {
                super::payload::boolean_member(*flag)
            }
            other => other.to_string(),
        };
        match filled.iter_mut().find(|(known, _)| known == name) {
            Some((_, old)) => *old = text,
            None => filled.push((name.clone(), text)),
        }
    }
    let mut next = probe.clone();
    if beside {
        next.siblings = filled;
    } else {
        next.body_requires = filled;
    }
    Some(next)
}

/// A mined sibling as the JSON value it is sent as.
fn member(value: &str) -> Value {
    match serde_json::from_str::<Value>(value) {
        Ok(parsed) if parsed.is_object() || parsed.is_array() || parsed.is_number() => parsed,
        _ => Value::String(value.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_that_lists_the_missing_names_names_the_fields() {
        let fields =
            named_fields(r#"{"error":"Missing parameters","required":["first","second"]}"#);
        let names: Vec<_> = fields.iter().map(|field| field.path.join(".")).collect();
        assert_eq!(names, ["first", "second"]);
    }

    #[test]
    fn the_values_that_a_refusal_lists_in_quotes_are_the_choices() {
        let fields = named_fields(
            r#"{"status":"error","message":"colour must be \"red\", \"green\", or \"blue\""}"#,
        );
        let kind = fields
            .iter()
            .find(|field| field.path == ["colour"])
            .expect("the field");
        assert_eq!(kind.choices, ["red", "green", "blue"]);
        assert!(choices_in("name must be \"unique\"").is_empty());
    }
    use serde_json::json;

    fn names(body: &str) -> Vec<String> {
        named_fields(body)
            .iter()
            .map(|field| field.path.join("."))
            .collect()
    }

    #[test]
    fn the_answers_of_a_finding_are_kept_once_each_and_the_best_ones_stay() {
        let hear = |path: &str, status: u16, said: &str, hit: bool| {
            let step = step_of(Some(status), None, said, false);
            heard(
                format!("POST {path}"),
                Some(r#"{"a":1}"#),
                step,
                Some(status),
                said,
                hit,
            );
        };
        let failed = Outcome::NotReproduced { tried: 1 };
        track("candidate_started", None);
        hear(
            "/a",
            400,
            r#"{"error":"name is required","request":17}"#,
            false,
        );
        hear(
            "/a",
            400,
            r#"{"error":"name is required","request":18}"#,
            false,
        );
        // A sign-in is not the finding's own request.
        aside(|| hear("/login", 200, "welcome", false));
        for number in 0..12 {
            hear("/a", 404, &format!("no {}", "x".repeat(number)), false);
        }
        hear("/a", 200, "here it is", true);
        let kept = answers(&failed);
        assert_eq!(kept.len(), ANSWERS);
        let first = &kept[0];
        assert_eq!((first.status, first.times), (Some(400), 2));
        assert_eq!(first.sent.as_deref(), Some(r#"{"a":1}"#));
        assert!(kept.last().unwrap().hit);
        assert!(kept.iter().all(|answer| !answer.request.contains("login")));
        // The next finding begins without them, and a proof needs none.
        track("candidate_started", None);
        assert!(answers(&failed).is_empty());
        hear("/a", 200, "root:x:0:0", true);
        let proven = Outcome::Verified {
            how: String::new(),
            poc: crate::verify::Reproduction::default(),
        };
        assert!(answers(&proven).is_empty() && answers(&failed).is_empty());
    }

    #[test]
    fn a_finding_names_the_settings_of_its_own_start_and_no_older_ones() {
        track("candidate_started", None);
        started_with(&["SESSION_SECRET".to_owned()]);
        assert_eq!(given(), ["SESSION_SECRET"]);
        started_with(&["SESSION_SECRET".to_owned()]);
        track("candidate_started", None);
        assert!(given().is_empty());
    }

    #[test]
    fn an_account_that_is_refused_as_well_needs_more_than_an_account() {
        track("candidate_started", None);
        sent(Step::SignIn, Some(401), false, false);
        signed_in(Needs::Account);
        sent(Step::SignIn, Some(403), true, false);
        let reach = finished(&Outcome::NotReproduced { tried: 1 }).unwrap();
        assert_eq!((reach.needs, reach.status), (Needs::Admin, Some(403)));
    }

    #[test]
    fn what_the_reaching_request_needed_is_kept_though_its_marker_is_reported_first() {
        track("candidate_started", None);
        sent(Step::SignIn, Some(401), false, false);
        signed_in(Needs::Admin);
        track("positive_evidence", Some("sink_hit"));
        sent(Step::Answered, Some(200), true, true);
        let reach = finished(&Outcome::NotReproduced { tried: 1 }).unwrap();
        assert_eq!((reach.outcome, reach.needs), (Step::Reached, Needs::Admin));
    }

    #[test]
    fn behind_an_opened_gate_the_refusal_before_it_does_not_count() {
        track("candidate_started", None);
        sent(Step::SignIn, Some(401), false, false);
        signed_in(Needs::Admin);
        sent(Step::NoRoute, Some(404), true, false);
        gate_opened(Step::NoRoute, Some(404));
        sent(Step::NoRoute, Some(404), true, false);
        let reach = finished(&Outcome::NotReproduced { tried: 1 }).unwrap();
        assert_eq!(
            (reach.outcome, reach.status, reach.needs, reach.requests),
            (Step::NoRoute, Some(404), Needs::Admin, 3)
        );
    }

    #[test]
    fn a_proof_says_whose_session_its_request_has() {
        let said = |needs, remedies: &[&'static str]| {
            let reach = Reach {
                outcome: Step::Proven,
                status: Some(200),
                requests: 1,
                marker: true,
                remedies: remedies.to_vec(),
                needs,
            };
            let proof = Outcome::Verified {
                how: "GET /run".to_owned(),
                poc: crate::verify::Reproduction {
                    evidence: "seen".to_owned(),
                    ..crate::verify::Reproduction::default()
                },
            };
            match with_its_sender(proof, Some(&reach)) {
                Outcome::Verified { poc, .. } => poc.evidence,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(said(Needs::Nothing, &["header"]), "seen");
        let of_a_visitor = said(Needs::Account, &["sign-up"]);
        assert!(of_a_visitor.starts_with("seen; ") && of_a_visitor.contains("own sign-up"));
        for remedies in [
            &["setting"][..],
            &["signed-token"],
            &["setup"],
            &["sign-up"],
        ] {
            assert!(said(Needs::Admin, remedies).contains("only the operator"));
        }
    }

    #[test]
    fn a_second_look_has_a_record_of_its_own_and_takes_the_first_ones_place_when_told_to() {
        track("candidate_started", None);
        sent(Step::Reached, Some(200), false, true);
        let (_, seen) = apart(|| {
            signed_in(Needs::Account);
            sent(Step::SignIn, Some(401), true, false);
        });
        let seen = seen.unwrap();
        assert_eq!((seen.outcome, seen.requests), (Step::SignIn, 1));
        assert_eq!(needed(), Some(Needs::Nothing));
        assert!(seen.needs > Needs::Nothing);
        replaced_by(seen);
        let reach = finished(&Outcome::Skipped {
            reason: String::new(),
        })
        .unwrap();
        assert_eq!(
            (reach.outcome, reach.status, reach.requests),
            (Step::SignIn, Some(401), 2)
        );
    }

    #[test]
    fn of_ten_thousand_named_fields_only_the_first_are_taken() {
        let issues: Vec<_> = (0..10_000)
            .map(|n| json!({"path": [format!("field{n}")], "message": "Required", "code": "invalid_type"}))
            .collect();
        let named = names(&json!({ "issues": issues }).to_string());
        assert_eq!(named.len(), MAX_FIELDS);
        assert_eq!(named.first().map(String::as_str), Some("field0"));
    }

    #[test]
    fn every_validator_form_names_its_fields() {
        for (form, body, expected) in [
            (
                "zod issues",
                json!({"issues": [
                    {"code": "invalid_type", "expected": "string", "received": "undefined", "path": ["name"], "message": "Required"},
                    {"code": "invalid_type", "expected": "string", "received": "undefined", "path": ["address", "zip"], "message": "Required"},
                ]}).to_string(),
                vec!["name", "address.zip"],
            ),
            (
                "zod's message in an error field",
                json!({"error": "[\n {\"code\":\"invalid_type\",\"expected\":\"number\",\"path\":[\"age\"],\"message\":\"Required\"}\n]"}).to_string(),
                vec!["age"],
            ),
            (
                "zod flatten",
                json!({"errors": {"formErrors": [], "fieldErrors": {"title": ["Required"]}}}).to_string(),
                vec!["title"],
            ),
            (
                "zod format",
                json!({"_errors": [], "city": {"_errors": ["Required"]}}).to_string(),
                vec!["city"],
            ),
            (
                "joi",
                json!({"details": [{"message": "\"name\" is required", "path": ["name"], "type": "any.required", "context": {"label": "name", "key": "name"}}]}).to_string(),
                vec!["name"],
            ),
            (
                "celebrate",
                json!({"statusCode": 400, "error": "Bad Request", "message": "Validation failed", "validation": {"body": {"source": "body", "keys": ["city"], "message": "\"city\" is required"}}}).to_string(),
                vec!["city"],
            ),
            (
                "class-validator",
                json!({"statusCode": 400, "message": ["name must be a string", "age should not be empty"], "error": "Bad Request"}).to_string(),
                vec!["name", "age"],
            ),
            (
                "express-validator 7",
                json!({"errors": [{"type": "field", "msg": "Invalid value", "path": "name", "location": "body"}]}).to_string(),
                vec!["name"],
            ),
            (
                "express-validator 6",
                json!({"errors": [{"msg": "Invalid value", "param": "address.zip", "location": "body"}]}).to_string(),
                vec!["address.zip"],
            ),
            (
                "ajv",
                json!([{"instancePath": "/address", "schemaPath": "#/required", "keyword": "required", "params": {"missingProperty": "zip"}, "message": "must have required property 'zip'"}]).to_string(),
                vec!["address.zip"],
            ),
            (
                "fastify, missing",
                json!({"statusCode": 400, "code": "FST_ERR_VALIDATION", "error": "Bad Request", "message": "body must have required property 'name'"}).to_string(),
                vec!["name"],
            ),
            (
                "fastify, wrong type",
                json!({"statusCode": 400, "error": "Bad Request", "message": "body/address/zip must be string"}).to_string(),
                vec!["address.zip"],
            ),
            (
                "mongoose",
                json!({"errors": {"name": {"name": "ValidatorError", "message": "Path `name` is required.", "kind": "required", "path": "name"}}, "_message": "User validation failed"}).to_string(),
                vec!["name"],
            ),
            (
                "sequelize",
                "notNull Violation: User.name cannot be null".to_owned(),
                vec!["name"],
            ),
            (
                "a sentence with a list",
                json!({"error": "Missing required fields: name, email"}).to_string(),
                vec!["name", "email"],
            ),
            (
                "a sentence",
                json!({"message": "name, email and age are required"}).to_string(),
                vec!["name", "email", "age"],
            ),
        ] {
            assert_eq!(names(&body), expected, "{form}");
        }
    }

    #[test]
    fn an_error_page_and_an_ordinary_answer_name_no_field() {
        for body in [
            json!({"statusCode": 404, "message": "Cannot GET /x", "path": "/x", "timestamp": "2026"}).to_string(),
            json!({"error": "Invalid credentials"}).to_string(),
            json!({"message": "Something went wrong"}).to_string(),
            "<html><body>Not Found</body></html>".to_owned(),
            json!({"path": ["__proto__"], "message": "x", "code": "y"}).to_string(),
        ] {
            assert!(names(&body).is_empty(), "{body}: {:?}", names(&body));
        }
    }

    #[test]
    fn a_value_follows_what_the_refusal_asks_for() {
        let of = |body: Value| {
            let fields = named_fields(&body.to_string());
            value_for(fields.first().unwrap(), "n1")
        };
        assert_eq!(
            of(
                json!([{"code": "invalid_type", "expected": "boolean", "path": ["active"], "message": "Required"}])
            ),
            json!(true)
        );
        assert_eq!(
            of(
                json!([{"code": "invalid_enum_value", "options": ["low", "high"], "path": ["level"], "message": "Invalid"}])
            ),
            json!("low")
        );
        assert_eq!(
            of(json!({"message": ["level must be one of the following values: low, high"]})),
            json!("low")
        );
        assert_eq!(
            of(json!({"message": ["owner must be a mongodb id"]})),
            json!("507f1f77bcf86cd799439011")
        );
        assert_eq!(
            of(json!({"message": ["contact must be an email"]})),
            json!("n1@example.com")
        );
        let long = of(
            json!([{"code": "too_small", "minimum": 20, "type": "string", "path": ["title"], "message": "String must contain at least 20 character(s)"}]),
        );
        assert_eq!(long.as_str().unwrap().len(), 20);
    }

    #[test]
    fn a_named_field_goes_where_the_refusal_says() {
        let fields = named_fields(
            &json!({"issues": [
                {"code": "invalid_type", "expected": "string", "path": ["address", "zip"], "message": "Required"},
                {"code": "invalid_type", "expected": "string", "path": ["items", 0, "sku"], "message": "Required"},
                {"code": "invalid_type", "expected": "string", "path": ["url"], "message": "Invalid"},
            ]})
            .to_string(),
        );
        let filled = fill_body(r#"{"url":"attack"}"#, &fields, &["url"], "n1").unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&filled).unwrap(),
            json!({"url": "attack", "address": {"zip": "jssn1"}, "items": [{"sku": "jssn1"}]})
        );
        // Named again and nothing better known: the same request again would change nothing.
        assert_eq!(fill_body(&filled, &fields, &["url"], "n1"), None);
    }

    #[test]
    fn fields_that_a_strict_schema_refuses_are_left_out() {
        for refusal in [
            json!({"message": "\"username\" is not allowed"}).to_string(),
            json!({"message": ["property username should not exist"]}).to_string(),
            json!([{"code": "unrecognized_keys", "keys": ["username"], "path": [], "message": "Unrecognized key(s) in object: 'username'"}]).to_string(),
            json!([{"keyword": "additionalProperties", "params": {"additionalProperty": "username"}, "message": "must NOT have additional properties"}]).to_string(),
        ] {
            assert_eq!(
                without_unwanted(r#"{"email":"a","username":"b"}"#, &refusal, &["email"]).as_deref(),
                Some(r#"{"email":"a"}"#),
                "{refusal}"
            );
        }
        assert_eq!(
            without_unwanted(
                r#"{"name":""}"#,
                r#"{"message":"\"name\" is not allowed to be empty"}"#,
                &[]
            ),
            None
        );
    }

    #[test]
    fn a_phone_number_is_a_text_and_a_sentence_names_its_field_in_small_letters() {
        let fields = named_fields(r#"{"fieldErrors":{"phone":"Phone number is required."}}"#);
        let filled = fill_body(r#"{"email":"a@example.com"}"#, &fields, &[], "n").unwrap();
        let filled: Value = serde_json::from_str(&filled).unwrap();
        assert!(filled["phone"].is_string(), "{filled}");
        let name = |words: &str| {
            let fields = named_fields(&json!({ "message": words }).to_string());
            fields.first().map(|field| field.path.join("."))
        };
        assert_eq!(
            name("Name must be between 2 and 80 characters").as_deref(),
            Some("name")
        );
        assert_eq!(name("firstName is required").as_deref(), Some("firstName"));
    }

    #[test]
    fn a_refusal_that_asks_for_a_session_in_words_is_one() {
        let step = |status, body: &str| step_of(Some(status), None, body, false);
        let words = r#"{"success":false,"message":"Authentication required. Please log in."}"#;
        assert_eq!(step(400, words), Step::SignIn);
        assert_eq!(step(500, "Error: no token provided"), Step::SignIn);
        assert_eq!(
            step(400, r#"{"message":"name is required"}"#),
            Step::RefusedInput
        );
        // A page of the app may speak of signing in and still be the answer.
        assert_eq!(step(200, words), Step::Answered);
    }

    #[test]
    fn an_id_in_the_path_gets_the_form_that_the_database_asks_for() {
        let cast = r#"{"message":"Cast to ObjectId failed for value \"1\" (type string) at path \"_id\" for model \"Item\""}"#;
        let id = wanted_id(cast).unwrap();
        assert_eq!(id.len(), 24);
        assert!(wanted_id("name is required").is_none());
        assert!(
            wanted_id("invalid input syntax for type uuid: \"1\"").is_some_and(|id| id.len() == 36)
        );
        let known = [("shop".to_owned(), "main".to_owned())];
        let path = "/shops/{shop}/items/{id}";
        assert_eq!(
            path_ids(path, None, &known, id),
            [("id".to_owned(), id.to_owned())]
        );
        // The parameter under attack stays the attacker's.
        assert!(path_ids(path, Some("id"), &known, id).is_empty());
    }

    #[test]
    fn a_header_that_a_refusal_names_is_sent_and_never_one_that_holds_a_secret() {
        let named = |refusal| named_header(refusal).map(|(name, value)| format!("{name}: {value}"));
        assert_eq!(
            named(r#"{"error":"clients must send X-Panel-Client: 1"}"#).as_deref(),
            Some("X-Panel-Client: 1")
        );
        assert_eq!(
            named("Missing X-Requested-With header").as_deref(),
            Some("X-Requested-With: XMLHttpRequest")
        );
        for refusal in ["Missing X-Api-Key", "bad x-csrf-token", "Forbidden", "max-"] {
            assert_eq!(named(refusal), None, "{refusal}");
        }
    }

    #[test]
    fn a_refusal_of_an_address_or_a_path_is_no_gate() {
        let step = |body: &str| step_of(Some(403), None, body, false);
        for body in [
            r#"{"error":"Only example.org and example.net URLs are allowed"}"#,
            r#"{"error":"URL not permitted for preview"}"#,
            r#"{"code":"FST_STATIC_FORBIDDEN_PATH","error":"Forbidden","message":"Forbidden path"}"#,
        ] {
            assert_eq!(step(body), Step::RefusedInput, "{body}");
        }
        for body in [
            "Forbidden",
            r#"{"error":"You are not allowed to use this path"}"#,
            r#"{"error":"Admin role required, path blocked"}"#,
            r#"{"error":"Invalid token for this host, not allowed"}"#,
        ] {
            assert_eq!(step(body), Step::SignIn, "{body}");
        }
    }

    #[test]
    fn a_refusal_that_speaks_of_the_origin_or_the_browser_is_understood() {
        for body in [
            r#"{"message":"Cross-site request rejected"}"#,
            r#"{"error":"Requests must come from an approved application origin."}"#,
            r#"{"error":"origin_not_allowed"}"#,
            "Invalid Referer",
        ] {
            assert!(asks_for_own_origin(Some(403), body), "{body}");
        }
        assert!(!asks_for_own_origin(
            Some(403),
            "The original record is locked"
        ));
        assert!(!asks_for_own_origin(Some(200), "origin"));
        assert!(asks_for_a_browser(
            Some(403),
            r#"{"detail":"Bot access denied"}"#
        ));
        assert!(!asks_for_a_browser(Some(403), "Robotic arm is busy"));
    }

    #[test]
    fn a_list_that_wants_items_gets_them() {
        let named = named_fields(r#"{"message":"\"members\" must contain at least 2 items"}"#);
        let filled = fill_body(r#"{"members":[],"team":"x"}"#, &named, &[], "7");
        assert_eq!(
            filled.as_deref(),
            Some(r#"{"members":["jss7","jss7"],"team":"x"}"#)
        );
    }

    #[test]
    fn a_form_token_is_found_where_apps_put_it() {
        let cookies = [
            "XSRF-TOKEN=abcdef12%7Chash; Path=/".to_owned(),
            "sid=1; HttpOnly".to_owned(),
        ];
        let pairs = ["XSRF-TOKEN=abcdef12%7Chash".to_owned(), "sid=1".to_owned()];
        let found = |body: &str| {
            form_token(body, &cookies).map(|found| {
                assert_eq!(found.cookies, pairs);
                found.token
            })
        };
        assert_eq!(
            found(r#"{"csrfToken":"from-json"}"#).as_deref(),
            Some("from-json")
        );
        assert_eq!(
            found(r#"{"data":{"csrfToken":"from-json"}}"#).as_deref(),
            Some("from-json")
        );
        assert_eq!(
            found(r#"<form><input type="hidden" name="_csrf" value="from-form"></form>"#)
                .as_deref(),
            Some("from-form")
        );
        assert_eq!(
            found(r#"<meta name="csrf-token" content="from-meta">"#).as_deref(),
            Some("from-meta")
        );
        assert_eq!(found("<p>hello</p>").as_deref(), Some("abcdef12|hash"));
        assert!(form_token("<p>hello</p>", &["sid=1".to_owned()]).is_none());
        let form = r#"<form><input name="csrfToken" type="hidden" value="from-form"></form>"#;
        let field = form_token(form, &[]).and_then(|found| found.field);
        assert_eq!(field.as_deref(), Some("csrfToken"));
        assert!(asks_for_form_token(Some(403), r#"{"code":"CSRF_INVALID"}"#));
        assert!(!asks_for_form_token(Some(403), "Forbidden"));
    }

    #[test]
    fn an_answer_is_put_on_the_right_step() {
        let page = "<form action=/login><input name=p type = 'password'></form>";
        for (status, location, body, own, step) in [
            (None, None, "", false, Step::NoAnswer),
            (Some(200), None, "ok", false, Step::Answered),
            (Some(200), None, page, false, Step::SignIn),
            (Some(200), None, page, true, Step::Answered),
            (Some(302), Some("/login?next=/x"), "", false, Step::SignIn),
            (
                Some(302),
                Some("/items?from=login"),
                "",
                false,
                Step::Answered,
            ),
            (Some(401), None, "", false, Step::SignIn),
            (Some(405), None, "", false, Step::NoRoute),
            (Some(422), None, "", false, Step::RefusedInput),
            (Some(429), None, "", false, Step::Limited),
            (Some(503), None, "", false, Step::ServerError),
        ] {
            assert_eq!(step_of(status, location, body, own), step, "{status:?}");
        }
        assert!(Step::Proven > Step::Reached && Step::RefusedInput > Step::SignIn);
    }

    #[test]
    fn the_record_keeps_the_best_request_and_leaves_out_what_is_not_its_own() {
        track("candidate_started", None);
        sent(Step::SignIn, Some(401), false, false);
        aside(|| sent(Step::Answered, Some(200), false, false));
        signed_in(Needs::Account);
        sent(Step::RefusedInput, Some(422), true, false);
        sent(Step::ServerError, Some(500), true, false);
        helped("sign-in");
        helped("sign-in");
        let reach = finished(&Outcome::NotReproduced { tried: 1 }).unwrap();
        assert_eq!(
            serde_json::to_value(&reach).unwrap(),
            json!({"outcome": "refused-input", "status": 422, "requests": 3, "marker": false,
                   "remedies": ["sign-in"], "needs": "account"})
        );
    }

    #[test]
    fn a_hit_marker_is_reached_and_a_fix_adds_nothing() {
        track("candidate_started", None);
        sent(Step::ServerError, Some(500), false, true);
        sent(Step::Answered, Some(200), false, false);
        track("fix_started", None);
        sent(Step::Answered, Some(200), false, true);
        let reach = finished(&Outcome::NotReproduced { tried: 1 }).unwrap();
        assert_eq!(reach.outcome, Step::Reached);
        assert_eq!(
            (reach.status, reach.requests, reach.marker),
            (Some(500), 2, true)
        );
        track("candidate_started", None);
        assert_eq!(finished(&Outcome::NotReproduced { tried: 0 }), None);
    }

    #[test]
    fn a_refused_field_goes_beside_the_nested_one_under_attack() {
        let entry = Entry::Body(Some("/options/dir".to_owned()));
        let attacked =
            crate::verify::payload::tests::probe(jss_core::VulnClass::PathTraversal, "/a", entry);
        let refusal = r#"{"errors":[{"path":"options.dir","message":"required"},{"path":"options.mode","message":"required"}]}"#;
        let filled = fill_probe(&attacked, &named_fields(refusal), "n").unwrap();
        assert_eq!(
            filled.siblings,
            [("options".to_owned(), r#"{"mode":"jssn"}"#.to_owned())]
        );
    }
}

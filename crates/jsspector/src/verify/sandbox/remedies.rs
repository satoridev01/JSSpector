//! What a request needs before it reaches the line in question: the fields that the app's own
//! refusals name, and an account made the way any visitor makes one.
//!
//! A remedy only prepares a request. Whether a finding is proven is still decided by the same
//! oracles, with the same controls.

use super::*;
use crate::verify::plan;
use crate::verify::reach::{self, Step};

/// How often a refused request is completed and sent again.
const ROUNDS: usize = 6;

/// The same for a sign-up: some validators name one field at a time.
const SIGN_UP_ROUNDS: usize = 9;

/// What a login or sign-up answered.
pub(super) struct Answer {
    pub(super) body: String,
    pub(super) status: Option<u16>,
    pub(super) cookies: Vec<String>,
    /// The body that was answered, with the fields that the app had asked for before.
    pub(super) sent: Option<String>,
}

impl Answer {
    pub(super) fn accepted(&self) -> bool {
        self.status.is_some_and(|code| (200..400).contains(&code))
            && !redirects_back_to_auth(&self.body)
    }
}

impl Session {
    /// Whether the app refuses the attack's own first request in a way that a remedy answers. Only
    /// then do harmless requests go ahead of the attack: one with a value that the handler does not
    /// expect can end an app that catches no errors, and nothing would be left to attack.
    pub(super) fn asks_for_a_remedy(
        &self,
        probe: &Probe,
        credential: Option<&SessionCred>,
    ) -> bool {
        let first = self.with_credential(&self.first_request(probe), credential);
        // The step knows where a redirect leads: to the login page it is a refusal.
        self.answer_once_built(&first)
            .is_some_and(|(step, status, body)| {
                !self.last_sink_hit.get()
                    && (step == Step::SignIn
                        || is_a_question(status, &body)
                        || reach::misses_a_record(status, &body) && self.may_miss_a_record(probe))
            })
    }

    /// The first request of the attack; a harmless one where the attack leaves something behind
    /// that its proof looks for, or has no request of the ordinary kind.
    pub(super) fn first_request(&self, probe: &Probe) -> Attempt {
        let leaves_traces = probe.removes
            || probe.creates
            || probe.archive_upload
            || probe.class == jss_core::VulnClass::PrototypePollution;
        (!leaves_traces)
            .then(|| payload::attempts(probe, &self.canary, self.nonce))
            .and_then(|attempts| attempts.into_iter().next())
            .unwrap_or_else(|| ordinary(payload::benign(probe)))
    }

    /// The probe with what the app asks for: its harmless request is sent, and as long as the app
    /// refuses it for fields that it names or for a record that is not there, those are filled in. The
    /// value under attack is never changed. The probe as it was when the app asks for nothing, or when
    /// what was added brought the request no further.
    pub(super) fn completed(&self, probe: &Probe, credential: Option<&SessionCred>) -> Probe {
        if probe.method.is_remote_call()
            || probe.stored_write.is_some()
            || !self.asks_for_a_remedy(probe, credential)
        {
            return probe.clone();
        }
        let nonce = fresh_nonce();
        let mut filled = probe.clone();
        // What was added since the last step forward, and whether there was one.
        let mut added: Vec<&'static str> = Vec::new();
        let mut further = false;
        let mut first: Option<Step> = None;
        let mut last = String::new();
        for _ in 0..=ROUNDS {
            let attempt = self.with_credential(&ordinary(payload::benign(&filled)), credential);
            let Some((body, status, _)) = self.answered(&attempt) else {
                break;
            };
            let step = if self.last_sink_hit.get() {
                Step::Reached
            } else {
                reach::step_of(status, None, &body, true)
            };
            // Behind a record that is there now the handler may break at something else.
            let met = first == Some(Step::NoRoute) && reach::met_a_route(step);
            if met || first.is_some_and(|first| step > first) {
                added.drain(..).for_each(reach::helped);
                further = true;
                if step >= Step::Answered {
                    return filled;
                }
                first = Some(step);
            }
            first.get_or_insert(step);
            // The same refusal again: what was added did not help.
            if step == Step::Reached || body == last {
                break;
            }
            if let Some(next) = reach::fill_path_ids(&filled, &body) {
                added.push("fields");
                filled = next;
                last = body;
                continue;
            }
            if reach::misses_a_record(status, &body)
                && let Some(next) = self.with_a_record(&filled, credential)
            {
                added.push("record");
                filled = next;
                last = body;
                continue;
            }
            if !matches!(status, Some(400 | 422)) {
                break;
            }
            let trimmed = reach::trim_probe(&filled, &body);
            let ground = trimmed.as_ref().unwrap_or(&filled);
            let named = reach::named_fields(&body);
            let next = reach::fill_probe(ground, &named, &nonce)
                .or_else(|| reach::fill_probe(ground, &self.fields_of_the_handler(&body), &nonce));
            let Some(next) = next.or(trimmed) else {
                break;
            };
            added.push("fields");
            filled = next;
            last = body;
        }
        // Another refusal than at the start is progress too: the app read further.
        if further || first.is_some_and(|first| first != Step::SignIn) && !last.is_empty() {
            filled
        } else {
            probe.clone()
        }
    }

    /// The call of an MCP tool with the arguments that the tool's own errors ask for: a harmless call is
    /// sent, a few times at most, and the value under attack is never changed. The call as it was when
    /// that brings nothing. What a harmless call writes or removes lies where the app keeps its own:
    /// the proof of a write or a removal looks outside.
    pub(super) fn completed_call(&self, probe: &Probe, tools: &[super::mcp::McpTool]) -> Probe {
        let Some(tool) = tools.iter().find(|tool| tool.name == probe.path) else {
            return probe.clone();
        };
        if probe.archive_upload {
            return probe.clone();
        }
        let words = probe.mcp.as_ref().map(|hints| hints.words.clone());
        let words = words.unwrap_or_default();
        let mut filled = probe.clone();
        let mut last = String::new();
        for _ in 0..ROUNDS {
            let Some((body, status, _)) = self.fetch_meta(&payload::benign(&filled)) else {
                break;
            };
            if self.last_sink_hit.get() || status != Some(500) || body == last {
                break;
            }
            let attacked = match &filled.entry {
                Entry::Body(Some(name)) => Some(name.as_str()),
                _ => None,
            };
            let given: Vec<&str> = filled
                .siblings
                .iter()
                .map(|(name, _)| name.as_str())
                .chain(attacked)
                .collect();
            let more = super::mcp::asked_for(&body, &tool.schema, &given, &words);
            if more.is_empty() {
                break;
            }
            filled.siblings.extend(more);
            last = body;
        }
        if filled.siblings.len() > probe.siblings.len() {
            reach::helped("fields");
        }
        filled
    }

    /// Sends a sign-up or login and completes it with the fields its refusal names. `plain_name`
    /// replaces an account name that the app refuses because it is an address.
    pub(super) fn submit(&self, attempt: &Attempt, plain_name: &str) -> Option<Answer> {
        let nonce = fresh_nonce();
        let mut attempt = attempt.clone();
        let mut answer = None;
        for _ in 0..=SIGN_UP_ROUNDS {
            let (body, status, cookies) = self.answered(&attempt)?;
            let refused = matches!(status, Some(400 | 422));
            let before = answer.replace(Answer {
                body,
                status,
                cookies,
                sent: attempt.body.clone(),
            });
            let now = answer.as_ref()?;
            self.note_said(now.status, &now.body);
            if before.is_some_and(|before| before.body == now.body) {
                break;
            }
            if !refused {
                break;
            }
            let mut fields = reach::named_fields(&now.body);
            // What the app does not take is named too, and is not asked for.
            let unwanted = reach::unwanted_fields(&now.body);
            fields.retain(|field| {
                let name = field.path.first();
                name.is_none_or(|name| !unwanted.contains(name))
            });
            // `INVALID_USERNAME`: a code that names the field.
            if fields.is_empty()
                && unwanted.is_empty()
                && now.body.to_ascii_lowercase().contains("username")
            {
                fields = reach::named_fields(r#"{"message":"username is required"}"#);
            }
            let sent = attempt.body.clone()?;
            // The address and the password are the account: they stay as they are.
            let keep = ["email", "password"];
            let mut next = reach::without_unwanted(&sent, &now.body, &keep).unwrap_or(sent.clone());
            next = with_plain_name(&next, &fields, plain_name).unwrap_or(next);
            next = with_account(&next, &fields, plain_name).unwrap_or(next);
            next = reach::fill_body(&next, &fields, &keep, &nonce).unwrap_or(next);
            next = with_one_password(&next).unwrap_or(next);
            // `Please fill in all fields`: the handler says which ones it means.
            if next == sent {
                let fields = self.fields_of_the_handler(&now.body);
                next = with_account(&next, &fields, plain_name).unwrap_or(next);
                next = reach::fill_body(&next, &fields, &keep, &nonce).unwrap_or(next);
                next = with_one_password(&next).unwrap_or(next);
            }
            if next == sent && speaks_of_consent(&now.body) {
                next = with_consent(&next, &plan::consent_fields(&self.root)).unwrap_or(next);
            }
            // A code that the app has printed for the first account.
            next = with_a_code(&next, &sent, || self.printed().values).unwrap_or(next);
            // Words that say nothing here. Many apps take no address for a name.
            if next == sent
                && let Some(named) = with_account_name(&attempt, plain_name)
            {
                next = named.body.unwrap_or(next);
            }
            if next == sent {
                break;
            }
            attempt.body = Some(next);
        }
        answer
    }

    /// The fields that the handler reads before it refuses with these words.
    fn fields_of_the_handler(&self, refusal: &str) -> Vec<reach::NamedField> {
        plan::fields_of_the_check(self.sources(), refusal)
            .iter()
            .map(|name| reach::NamedField::named(name))
            .collect()
    }

    /// Sends the login of `attempt` to NextAuth's route: as a form, with the token that the library
    /// hands out and compares with a cookie. It answers a wrong password with a redirect as well, so
    /// only the session tells.
    pub(super) fn submit_to_nextauth(&self, attempt: &Attempt) -> Option<Answer> {
        let (base, _) = attempt.target.split_once("/callback/")?;
        let (body, _, cookies) = self.fetch_meta(&Attempt {
            verb: "GET",
            target: format!("{base}/csrf"),
            body: None,
            headers: Vec::new(),
            signal: payload::Signal::InResponse,
        })?;
        let token = reach::form_token(&body, &cookies)?;
        let mut form = payload::urlencoded_twin(attempt)?;
        if let Some(body) = &mut form.body {
            body.push_str(&format!(
                "&csrfToken={}&callbackUrl=%2F&json=true",
                token.token
            ));
        }
        form.headers
            .push(("Cookie".to_owned(), token.cookies.join("; ")));
        let (body, _, cookies) = self.fetch_meta(&form)?;
        let signed_in = cookies
            .iter()
            .any(|cookie| cookie.contains("session-token=") && !cookie.contains("session-token=;"));
        Some(Answer {
            body,
            status: Some(if signed_in { 200 } else { 401 }),
            cookies,
            sent: form.body,
        })
    }
}

/// Whether an answer asks for something that a remedy can add: fields, an id of another form, a
/// session or a CSRF token.
fn is_a_question(status: Option<u16>, body: &str) -> bool {
    matches!(
        reach::step_of(status, None, body, true),
        Step::RefusedInput | Step::SignIn
    ) || reach::wanted_id(body).is_some()
        || reach::asks_for_form_token(status, body)
}

/// A harmless request as a client would send it. A probe whose payload is the whole body has a bare
/// string there: the JSON parser refuses that before any route or sign-in check sees the request.
pub(super) fn ordinary(mut attempt: Attempt) -> Attempt {
    let bare = attempt.body.as_deref().is_some_and(|body| {
        serde_json::from_str::<serde_json::Value>(body)
            .is_ok_and(|value| !value.is_object() && !value.is_array())
    });
    let json = attempt.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type") && value.starts_with("application/json")
    });
    if bare && json {
        attempt.body = Some("{}".to_owned());
    }
    attempt
}

/// `body` with `plain` in the account-name fields that a refusal names, where they hold an address.
fn with_plain_name(body: &str, fields: &[reach::NamedField], plain: &str) -> Option<String> {
    let mut object: serde_json::Value = serde_json::from_str(body).ok()?;
    let mut changed = false;
    for field in fields {
        let [name] = field.path.as_slice() else {
            continue;
        };
        if plan::credential_field(name) == Some(plan::CredentialField::Name)
            && let Some(value) = object.get_mut(name)
            && value.as_str().is_some_and(|value| value.contains('@'))
        {
            *value = serde_json::Value::String(plain.to_owned());
            changed = true;
        }
    }
    changed.then(|| object.to_string())
}

/// `body` with the account itself in the fields that a refusal misses: `identifier` at a login,
/// `username` at a sign-up.
fn with_account(body: &str, fields: &[reach::NamedField], plain: &str) -> Option<String> {
    let mut object: serde_json::Value = serde_json::from_str(body).ok()?;
    let address = object.get("email")?.clone();
    let map = object.as_object_mut()?;
    let mut changed = false;
    for field in fields {
        let [name] = field.path.as_slice() else {
            continue;
        };
        let letters = name.to_ascii_lowercase().replace(['_', '-'], "");
        let value = match letters.as_str() {
            _ if map.contains_key(name) => continue,
            "username" | "user" | "nickname" => serde_json::Value::String(plain.to_owned()),
            "identifier" | "identity" | "login" | "loginid" | "account" => address.clone(),
            _ if letters.contains("mail") => address.clone(),
            _ => continue,
        };
        map.insert(name.clone(), value);
        changed = true;
    }
    changed.then(|| object.to_string())
}

/// `body` with the account's password in every password field: a confirmation repeats it.
fn with_one_password(body: &str) -> Option<String> {
    let mut object: serde_json::Value = serde_json::from_str(body).ok()?;
    let password = object.get("password")?.clone();
    let mut changed = false;
    for (name, value) in object.as_object_mut()? {
        let repeats = plan::credential_field(name) == Some(plan::CredentialField::Password);
        if repeats && value.is_string() && *value != password {
            *value = password.clone();
            changed = true;
        }
    }
    changed.then(|| object.to_string())
}

/// `next` with a code that the app has printed in the fields for one that were not `sent` before.
fn with_a_code(next: &str, sent: &str, printed: impl Fn() -> Vec<String>) -> Option<String> {
    let mut object: serde_json::Value = serde_json::from_str(next).ok()?;
    let before: serde_json::Value = serde_json::from_str(sent).ok()?;
    let new: Vec<String> = object
        .as_object()?
        .iter()
        .filter(|(name, value)| value.is_string() && before.get(name.as_str()).is_none())
        .map(|(name, _)| name.clone())
        .filter(|name| {
            let lower = name.to_ascii_lowercase();
            ["token", "code", "secret", "pin"]
                .iter()
                .any(|word| lower.contains(word))
        })
        .collect();
    if new.is_empty() {
        return None;
    }
    let code = printed().into_iter().next()?;
    for name in new {
        *object.get_mut(&name)? = serde_json::Value::String(code.clone());
    }
    Some(object.to_string())
}

/// Whether a refusal asks for the box that every visitor ticks.
fn speaks_of_consent(refusal: &str) -> bool {
    let lower = refusal.to_ascii_lowercase();
    ["terms", "consent", "agree", "privacy", "policy"]
        .iter()
        .any(|word| lower.contains(word))
}

/// `body` with these boxes ticked.
fn with_consent(body: &str, boxes: &[String]) -> Option<String> {
    let mut object: serde_json::Value = serde_json::from_str(body).ok()?;
    let map = object.as_object_mut()?;
    let before = map.len();
    for name in boxes {
        map.entry(name.clone())
            .or_insert(serde_json::Value::Bool(true));
    }
    (map.len() > before).then(|| object.to_string())
}

/// `attempt` with `plain` as the account's name instead of its address, where it carries one.
pub(super) fn with_account_name(attempt: &Attempt, plain: &str) -> Option<Attempt> {
    let mut object: serde_json::Value = serde_json::from_str(attempt.body.as_deref()?).ok()?;
    let mut changed = false;
    for (name, value) in object.as_object_mut()? {
        if plan::credential_field(name) == Some(plan::CredentialField::Name) {
            *value = serde_json::Value::String(plain.to_owned());
            changed = true;
        }
    }
    changed.then(|| Attempt {
        body: Some(object.to_string()),
        ..attempt.clone()
    })
}

/// The session token in a login's JSON answer when it is no JWT: a long string under a name that
/// login routes use for it.
pub(super) fn opaque_token(body: &str) -> Option<String> {
    fn find(value: &serde_json::Value, depth: usize) -> Option<String> {
        if depth > 4 {
            return None;
        }
        let object = value.as_object()?;
        object
            .iter()
            .find_map(|(name, value)| {
                let name: String = name
                    .chars()
                    .filter(char::is_ascii_alphanumeric)
                    .collect::<String>()
                    .to_ascii_lowercase();
                let token = value.as_str()?;
                let names_it = matches!(
                    name.as_str(),
                    "token"
                        | "accesstoken"
                        | "authtoken"
                        | "sessiontoken"
                        | "idtoken"
                        | "jwt"
                        | "bearer"
                        | "session"
                        | "sessionid"
                        | "sid"
                        | "apitoken"
                        | "apikey"
                );
                let plain = token.len() >= 16
                    && token.len() <= 4096
                    && token
                        .bytes()
                        .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b';' | b','));
                (names_it && plain).then(|| token.to_owned())
            })
            .or_else(|| object.values().find_map(|inner| find(inner, depth + 1)))
    }
    find(&serde_json::from_str(body).ok()?, 0)
}

/// The request headers other than `Authorization` in which the app reads a session token:
/// `req.headers['x-access-token']`, `req.header('x-auth-token')`, `req.headers.token`.
pub(super) fn token_headers(root: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    plan::for_each_project_source(root, |source| {
        for opening in [
            "headers[",
            ".header(",
            "headers.get(",
            "req.get(",
            "headers.",
        ] {
            for (at, _) in source.match_indices(opening) {
                let rest = source.get(at + opening.len()..).unwrap_or_default();
                let quoted = rest.trim_start().strip_prefix(['\'', '"', '`']);
                let name: String = match (opening, quoted) {
                    ("headers.", _) => rest,
                    (_, Some(name)) => name,
                    _ => continue,
                }
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .collect::<String>()
                .to_ascii_lowercase();
                let holds_token = name.contains("token") || name.contains("auth");
                let other = matches!(name.as_str(), "authorization" | "authority" | "")
                    || name.contains("csrf")
                    || name.contains("xsrf");
                if holds_token && !other && names.len() < 6 && !names.contains(&name) {
                    names.push(name);
                }
            }
        }
    });
    names
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_a_refusal_that_can_be_answered_asks_for_a_remedy() {
        let asks = |status, body| super::is_a_question(Some(status), body);
        assert!(asks(400, "name is required"));
        assert!(asks(401, ""));
        assert!(asks(403, "invalid csrf token"));
        assert!(asks(500, "Cast to ObjectId failed for value \"1\""));
        for (status, body) in [(200, "ok"), (302, ""), (404, ""), (429, ""), (500, "boom")] {
            assert!(!asks(status, body), "{status}");
        }
        assert!(!super::is_a_question(None, ""));
    }

    #[test]
    fn an_ordinary_request_has_a_body_that_a_json_parser_takes() {
        let attempt = |body: &str| Attempt {
            verb: "POST",
            target: "/".to_owned(),
            body: Some(body.to_owned()),
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            signal: payload::Signal::InResponse,
        };
        let sent = |body: &str| super::ordinary(attempt(body)).body.unwrap();
        assert_eq!(sent("\"jsspector\""), "{}");
        assert_eq!(sent("{\"a\":\"b\"}"), "{\"a\":\"b\"}");
        assert_eq!(sent("[1]"), "[1]");
    }

    use super::*;

    #[test]
    fn a_token_that_is_no_jwt_is_read_by_its_name_only() {
        assert_eq!(
            opaque_token(r#"{"data":{"user":{"id":1},"access_token":"0123456789abcdef0123"}}"#),
            Some("0123456789abcdef0123".to_owned())
        );
        for body in [
            r#"{"message":"0123456789abcdef0123"}"#,
            r#"{"token":"short"}"#,
            r#"{"token":"a sentence, not a token"}"#,
            "not json",
        ] {
            assert_eq!(opaque_token(body), None, "{body}");
        }
    }

    #[test]
    fn a_refused_account_name_becomes_a_plain_one_and_the_address_stays() {
        let fields = reach::named_fields(
            r#"{"message":["username must contain only letters and numbers"]}"#,
        );
        let body = with_plain_name(
            r#"{"email":"a@example.com","username":"a@example.com","password":"p"}"#,
            &fields,
            "jssabc",
        )
        .unwrap();
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["username"], "jssabc");
        assert_eq!(body["email"], "a@example.com");
    }

    #[test]
    fn a_login_that_asks_for_an_identifier_gets_the_account() {
        let fields = |names: &str| {
            reach::named_fields(&format!(r#"{{"fieldErrors":{{"{names}":"is required"}}}}"#))
        };
        let body = r#"{"email":"a@example.com","password":"p"}"#;
        assert_eq!(
            with_account(body, &fields("identifier"), "plain"),
            Some(
                r#"{"email":"a@example.com","identifier":"a@example.com","password":"p"}"#
                    .to_owned()
            )
        );
        assert_eq!(
            with_account(body, &fields("username"), "plain"),
            Some(r#"{"email":"a@example.com","password":"p","username":"plain"}"#.to_owned())
        );
        assert_eq!(with_account(body, &fields("city"), "plain"), None);
        assert_eq!(with_account(body, &fields("email"), "plain"), None);
    }

    #[test]
    fn a_printed_code_goes_into_the_field_that_was_asked_for_only() {
        let sent = r#"{"email":"a@example.com","token":"mine"}"#;
        let next = r#"{"email":"a@example.com","name":"x","setupCode":"jss1","token":"mine"}"#;
        let printed = || vec!["8ktfNX2N7f".to_owned()];
        assert_eq!(
            with_a_code(next, sent, printed).as_deref(),
            Some(r#"{"email":"a@example.com","name":"x","setupCode":"8ktfNX2N7f","token":"mine"}"#)
        );
        assert_eq!(with_a_code(sent, sent, printed), None);
        assert_eq!(with_a_code(next, sent, Vec::new), None);
    }

    #[test]
    fn a_confirmation_repeats_the_password_and_a_consent_is_given_when_asked() {
        assert_eq!(
            with_one_password(r#"{"confirmPassword":"other","password":"p","phone":"1"}"#),
            Some(r#"{"confirmPassword":"p","password":"p","phone":"1"}"#.to_owned())
        );
        assert_eq!(with_one_password(r#"{"password":"p"}"#), None);
        assert!(speaks_of_consent("Please accept the Terms of Service"));
        assert!(!speaks_of_consent("name is required"));
        let boxes = ["acceptTerms".to_owned()];
        assert_eq!(
            with_consent(r#"{"password":"p"}"#, &boxes),
            Some(r#"{"acceptTerms":true,"password":"p"}"#.to_owned())
        );
        assert_eq!(with_consent(r#"{"acceptTerms":true}"#, &boxes), None);
    }

    #[test]
    fn the_headers_that_carry_a_token_are_read_from_the_source() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("auth.js"),
            "const a = req.headers['x-access-token'];\nconst b = req.header('X-Auth-Token');\n\
             const c = req.headers.token;\nconst d = req.headers.authorization;\n\
             const e = req.headers['x-csrf-token'];\nconst f = req.headers['user-agent'];\n",
        )
        .unwrap();
        assert_eq!(
            token_headers(project.path()),
            ["x-access-token", "x-auth-token", "token"]
        );
    }
}

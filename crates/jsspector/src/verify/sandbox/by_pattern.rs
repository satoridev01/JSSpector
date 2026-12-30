//! A MongoDB lookup that only says whether a record is there.
//!
//! `if (await User.findOne({ email: req.body.email })) return res.status(409)`: the operator that matches
//! every record meets the refusal, and its answer alone proves no impact. A pattern does. Where the answer
//! tells a right beginning of a stored value from a wrong one, whoever asks reads every stored value of the
//! field, one character after the other.
//!
//! The proof puts a record with a value of its own into the database, and asks for three beginnings of it
//! and for the same three with another last character, out of turn. The right ones have to be answered alike,
//! the wrong ones alike, and both not the same. A beginning as plain text must not be answered like a right
//! one: a search that the app offers would find it too. Only a field whose values are nobody else's business
//! counts: an address, a number, a token, a code.

use super::oracles::include_response_headers;
use super::*;
use serde_json::json;

/// How many characters of the value the first question has.
const KNOWN: usize = 8;
/// The questions: how many characters more, and whether the last one is right.
const TURNS: [(usize, bool); 6] = [
    (0, false),
    (0, true),
    (1, false),
    (1, true),
    (2, true),
    (2, false),
];
/// A write that nobody waits for may fail so long after the answer, and end the app.
pub(super) const AFTERWARDS: Duration = Duration::from_millis(200);
/// The status of a request over which the app ended: an answer as well, when it does so each time.
const ENDED: u16 = 0;

/// One answer, without what the question itself put into it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Told {
    status: Option<u16>,
    body: String,
}

struct Asked {
    attempt: Attempt,
    /// The answer as it came.
    response: String,
    told: Told,
    hit: bool,
}

impl Session {
    /// The proof for the fields of `probe`'s query, after the match-all operator has shown no impact.
    pub(super) fn nosql_by_pattern(
        &mut self,
        probe: &Probe,
        credential: Option<&SessionCred>,
    ) -> Option<Outcome> {
        self.db.as_deref()?;
        let mut credential = credential.cloned();
        let cases = payload::nosql_cases(probe, &self.canary, self.nonce);
        let private = cases.iter().filter(|case| is_private(&case.field));
        private.take(2).find_map(|case| {
            let mut case = case.clone();
            case.match_none_eq = self.with_credential(&case.match_none_eq, credential.as_ref());
            self.one_by_pattern(probe, &case, &mut credential)
        })
    }

    fn one_by_pattern(
        &mut self,
        probe: &Probe,
        case: &payload::NosqlCase,
        credential: &mut Option<SessionCred>,
    ) -> Option<Outcome> {
        let stored = own_value(&case.field, &self.canary.token, self.nonce);
        // The questions before this one may have ended the app, and so may the one that shows the query.
        self.runs_again(probe, credential)?;
        if !self.seed_nosql_lookup_record(std::slice::from_ref(case), &stored) {
            return None;
        }
        std::thread::sleep(AFTERWARDS);
        self.runs_again(probe, credential)?;
        let (mut right, mut wrong) = (Vec::new(), Vec::new());
        for (turn, (more, is_right)) in TURNS.into_iter().enumerate() {
            let text = beginning(&stored, KNOWN + more, is_right);
            let value = json!({ "$regex": format!("^{text}") });
            let asked = self.question(probe, &case.field, &value, &text, turn, credential)?;
            if is_right { &mut right } else { &mut wrong }.push(asked);
        }
        let text = beginning(&stored, KNOWN + 1, true);
        let plain = json!(text);
        let plain = self.question(probe, &case.field, &plain, &text, TURNS.len(), credential)?;
        let told = |all: &[Asked]| -> Vec<Told> { all.iter().map(|it| it.told.clone()).collect() };
        let proven = gives_away(&told(&right), &told(&wrong), &plain.told);
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            let statuses = |all: &[Asked]| all.iter().map(|it| it.told.status).collect::<Vec<_>>();
            eprintln!(
                "[verify] nosql by pattern field={} right={:?} wrong={:?} plain={:?} proven={proven}",
                case.field,
                statuses(&right),
                statuses(&wrong),
                plain.told.status,
            );
        }
        let (shown, other) = (right.pop()?, wrong.pop()?);
        if !self.accept_bound_effect_with_hit(proven, shown.hit) {
            return None;
        }
        let command = include_response_headers(self.poc_command(&shown.attempt));
        let attempt = &shown.attempt;
        Some(Outcome::Verified {
            how: format!(
                "{} {} ({}[$regex])",
                attempt.verb, attempt.target, case.field
            ),
            poc: Reproduction {
                command,
                method: attempt.verb.to_owned(),
                target: attempt.target.clone(),
                headers: (attempt.headers.iter())
                    .map(|(name, value)| format!("{name}: {value}"))
                    .collect(),
                body: attempt.body.clone(),
                evidence: evidence(&case.field, &shown.told, &other.told),
                response: response_excerpt(&shown.response),
                stdout: None,
                stderr: None,
                exit_code: None,
                output_safety: None,
                controls: vec![
                    control_observation(
                        "the same beginning with another last character",
                        &other.attempt,
                        &other.response,
                    ),
                    control_observation(
                        "a right beginning as plain text",
                        &plain.attempt,
                        &plain.response,
                    ),
                ],
            },
        })
    }

    /// Starts the app when it has ended. Whether it had; `None` when it does not come back.
    fn runs_again(&mut self, probe: &Probe, credential: &mut Option<SessionCred>) -> Option<bool> {
        if self.container_running(&self.app) {
            return Some(false);
        }
        self.start_probe_afresh(probe, credential).then_some(true)
    }

    fn question(
        &mut self,
        probe: &Probe,
        field: &str,
        value: &serde_json::Value,
        text: &str,
        turn: usize,
        credential: &mut Option<SessionCred>,
    ) -> Option<Asked> {
        let (attempt, identity) =
            payload::nosql_question(probe, field, value, self.nonce, turn as u64);
        let attempt = self.with_credential(&attempt, credential.as_ref());
        let (response, status, _) = self.fetch_meta(&attempt).unwrap_or_default();
        let hit = self.last_sink_hit.get();
        std::thread::sleep(AFTERWARDS);
        let ended = self.runs_again(probe, credential)?;
        let status = status.or(ended.then_some(ENDED));
        status?;
        Some(Asked {
            told: Told {
                status,
                body: payload::nosql_answer(&response, &[text, &identity]),
            },
            attempt,
            response,
            hit,
        })
    }
}

/// Whether the answers give a stored value away: those for a right beginning are alike, those for a wrong one
/// are alike and different from them, and `plain`, a right beginning without an operator, is not answered like
/// a right one.
fn gives_away(right: &[Told], wrong: &[Told], plain: &Told) -> bool {
    let ([first, ..], [other, ..]) = (right, wrong) else {
        return false;
    };
    let statuses = right.iter().all(|it| it.status == first.status)
        && wrong.iter().all(|it| it.status == other.status);
    let limited = |told: &Told| matches!(told.status, None | Some(429));
    if !statuses || limited(first) || limited(other) {
        return false;
    }
    if first.status != other.status {
        return plain.status != first.status;
    }
    // One status for both: the bodies have to tell, all of them.
    right.iter().all(|it| it.body == first.body)
        && wrong.iter().all(|it| it.body == other.body)
        && first.body != other.body
        && (plain.status != first.status || plain.body != first.body)
}

/// The first `length` characters of `stored`, or the same with another last one.
fn beginning(stored: &str, length: usize, is_right: bool) -> String {
    let mut text: String = stored.chars().take(length).collect();
    if !is_right {
        let last = text.pop();
        text.push(if last == Some('x') { 'y' } else { 'x' });
    }
    text
}

/// A value for the record of the proof, which no other record has. Its beginning is letters and digits only,
/// and another one for each proof: the question in plain text may have made a record of its own.
fn own_value(field: &str, token: &str, nonce: u32) -> String {
    let own = token.chars().rev().filter(char::is_ascii_alphanumeric);
    let own: String = own.take(10).collect::<String>().to_ascii_lowercase();
    let number = nonce % 10_000;
    let words = words_of(field);
    let is = |names: &[&str]| words.iter().any(|word| names.contains(&word.as_str()));
    if is(&["email", "mail"]) {
        format!("jw{number:04}{own}@example.test")
    } else if is(&["phone", "mobile"]) {
        let digits: String = own
            .bytes()
            .map(|byte| char::from(b'0' + byte % 10))
            .collect();
        format!("55{number:04}{digits}")
    } else {
        format!("jw{number:04}{own}")
    }
}

/// Whether nobody but its owner should learn a stored value of this field.
fn is_private(field: &str) -> bool {
    const PRIVATE: [&str; 17] = [
        "email", "mail", "phone", "mobile", "token", "otp", "pin", "secret", "password", "passwd",
        "pwd", "ssn", "cpf", "iban", "passport", "apikey", "passcode",
    ];
    /// `code` alone, or of one of these: not `countryCode`.
    const OF_A_CODE: [&str; 17] = [
        "access",
        "activation",
        "auth",
        "confirm",
        "confirmation",
        "coupon",
        "gift",
        "invitation",
        "invite",
        "login",
        "promo",
        "recovery",
        "referral",
        "reset",
        "verification",
        "verify",
        "voucher",
    ];
    let words = words_of(field);
    let has = |names: &[&str]| words.iter().any(|word| names.contains(&word.as_str()));
    let last = words.last().map(String::as_str);
    has(&PRIVATE)
        || (last == Some("code") && (words.len() == 1 || has(&OF_A_CODE)))
        || (last == Some("key") && has(&["api", "access", "license", "secret", "auth"]))
}

/// The words of the last step of a field's name: `api`, `key` for `user.apiKey`.
fn words_of(field: &str) -> Vec<String> {
    let name = field.rsplit(['.', '/']).next().unwrap_or(field);
    let mut words = vec![String::new()];
    let mut before = None::<char>;
    for ch in name.chars() {
        let starts = ch.is_ascii_uppercase() && before.is_some_and(|it| !it.is_ascii_uppercase());
        if starts || !ch.is_ascii_alphanumeric() {
            words.push(String::new());
        }
        if ch.is_ascii_alphanumeric()
            && let Some(word) = words.last_mut()
        {
            word.push(ch.to_ascii_lowercase());
        }
        before = Some(ch);
    }
    words.retain(|word| !word.is_empty());
    words
}

fn evidence(field: &str, right: &Told, wrong: &Told) -> String {
    let answered = |told: &Told| match told.status {
        Some(ENDED) => "with the end of the application".to_owned(),
        Some(status) => format!("with HTTP {status}"),
        None => "in no way".to_owned(),
    };
    let same = right.status == wrong.status;
    format!(
        "the answer tells a right beginning of a stored `{field}` from a wrong one: of a record that the proof \
         had put into the database, three beginnings (`{{\"$regex\": \"^…\"}}`) were each answered {}, the same \
         ones with another last character {}{}, and a right beginning as plain text not like the right ones; \
         the object is taken for a MongoDB query operator, and whoever sends it reads the stored values of this \
         field one character after the other",
        answered(right),
        answered(wrong),
        if same { " and another body" } else { "" },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(status: u16, body: &str) -> Told {
        Told {
            status: Some(status),
            body: body.to_owned(),
        }
    }

    #[test]
    fn answers_give_a_value_away_only_when_all_of_them_do() {
        let (taken, free) = (told(409, "taken"), told(201, "made <own>"));
        let three = |one: &Told| vec![one.clone(), one.clone(), one.clone()];
        assert!(gives_away(&three(&taken), &three(&free), &free));
        // The app ends over an unknown value, each time.
        assert!(gives_away(&three(&taken), &three(&told(ENDED, "")), &free));
        // The bodies of one status, each with an id of its own on one side, or alike.
        let (yes, no) = (
            told(200, r#"{"exists":true}"#),
            told(200, r#"{"exists":false}"#),
        );
        assert!(gives_away(&three(&yes), &three(&no), &no));
        let ids = vec![told(200, "1"), told(200, "2"), told(200, "3")];
        assert!(!gives_away(&ids, &three(&no), &no));
        assert!(!gives_away(&three(&yes), &three(&yes), &no));
        // One of them does not fit: the app counts, or the first request was special.
        for at in 0..3 {
            let mut right = three(&taken);
            right[at] = free.clone();
            assert!(!gives_away(&right, &three(&free), &free));
            let mut wrong = three(&free);
            wrong[at] = taken.clone();
            assert!(!gives_away(&three(&taken), &wrong, &free));
        }
        // A search by the beginning, which the app offers to everybody.
        assert!(!gives_away(&three(&taken), &three(&free), &taken));
        assert!(!gives_away(&three(&yes), &three(&no), &yes));
        // A limit on the number of requests.
        assert!(!gives_away(&three(&taken), &three(&told(429, "")), &free));
        assert!(!gives_away(&[], &[], &free));
    }

    #[test]
    fn a_wrong_beginning_differs_in_its_last_character_alone() {
        assert_eq!(beginning("jssw1234", 6, true), "jssw12");
        assert_eq!(beginning("jssw1234", 6, false), "jssw1x");
        assert_eq!(beginning("jsswxxxx", 6, false), "jsswxy");
        let address = own_value("user.email", "18F52ecdfbaa96f0113a8774", 7);
        assert_eq!(address, "jw00074778a3110f@example.test");
        let phone = own_value("phoneNumber", "18f52ecdfbaa96f0113a8774", 7);
        assert!(phone.starts_with("550007") && phone.bytes().all(|byte| byte.is_ascii_digit()));
        // The plain text of one proof is no beginning of the next one's value.
        let [first, next] =
            [1, 2].map(|nonce| own_value("email", "18f52ecdfbaa96f0113a8774", nonce));
        assert_ne!(first[..KNOWN], next[..KNOWN]);
        for field in ["email", "phone", "resetToken"] {
            let start = &own_value(field, "18f52ecdfbaa96f0113a8774", 1)[..KNOWN + 2];
            assert!(start.bytes().all(|byte| byte.is_ascii_alphanumeric()));
        }
    }

    #[test]
    fn only_a_value_that_is_nobody_elses_business_counts() {
        for field in [
            "email",
            "/user/email",
            "userEmail",
            "phone_number",
            "resetToken",
            "code",
            "inviteCode",
            "verification_code",
            "otp",
            "apiKey",
            "api_key",
            "password",
        ] {
            assert!(is_private(field), "{field}");
        }
        for field in [
            "id",
            "_id",
            "slug",
            "username",
            "name",
            "countryCode",
            "zip_code",
            "key",
            "keyword",
            "category",
            "tokenized",
            "emailVerifiedAtOrNot2x",
        ] {
            let private = is_private(field);
            assert_eq!(private, field.starts_with("emailVerified"), "{field}");
        }
    }
}

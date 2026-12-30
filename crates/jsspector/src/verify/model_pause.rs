//! Why the model cannot be asked, and until when. `model-pause.json` in `SPECTOR_SHARED` is shared by
//! the three scanners of one computer: whoever meets a refusal writes it, all read it before every
//! question. A usage limit ends by itself. After any other trouble one process asks a tiny question
//! ten minutes later while the others still wait, and an answer ends the pause for all. Without a
//! shared folder the record is this process's own. The controller keeps the same rules and the same
//! file (`scripts/online/resources.py`).

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use fs2::FileExt;
use serde_json::Value;

/// The reasons that name no time: only an answer of the model ends their pause.
const PROBED: [&str; 4] = ["login", "budget", "network", "program"];
const TROUBLE_S: u64 = 600;
/// How long the others leave the question to the process that asks it.
const HOLD_S: u64 = 150;
const BUSY_S: u64 = 600;
const LIMIT_S: u64 = 5 * 3600;
const LONGEST_S: u64 = 8 * 86_400;

/// The start of the reason of a question that was not answered for one of these causes. The
/// controller reads the word in it.
pub(super) const REFUSED: &str = "the model could not be asked (";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    until: u64,
    reason: String,
    since: Option<u64>,
}

impl Record {
    fn word(&self) -> &'static str {
        PROBED
            .iter()
            .find(|word| **word == self.reason)
            .copied()
            .unwrap_or("limit")
    }
}

pub(super) fn refused(word: &str) -> String {
    format!("{REFUSED}{word})")
}

/// The pause of one scan: the file that is shared, where there is one, and what this process met.
pub(super) struct Pause {
    folder: Option<PathBuf>,
    own: Mutex<Option<Record>>,
}

impl Pause {
    pub(super) const fn new(folder: Option<PathBuf>) -> Self {
        Self {
            folder,
            own: Mutex::new(None),
        }
    }

    /// The pause of the scanners of this computer.
    pub(super) fn shared() -> &'static Self {
        static SHARED: std::sync::OnceLock<Pause> = std::sync::OnceLock::new();
        SHARED.get_or_init(|| {
            // The false models of the tests must not stop the scanners that work on this computer.
            Pause::new(
                std::env::var_os("SPECTOR_SHARED")
                    .filter(|folder| !folder.is_empty() && !cfg!(test))
                    .map(PathBuf::from),
            )
        })
    }

    fn file(&self) -> Option<PathBuf> {
        Some(self.folder.as_ref()?.join("model-pause.json"))
    }

    /// The record, also one whose time has run out. A file without `since` and a word that is not
    /// known here are read as well; one further than eight days from now is damaged or forgotten.
    fn record(&self) -> Option<Record> {
        let own = self.own.lock().map(|own| own.clone()).unwrap_or_default();
        let read = self.file().and_then(|path| {
            let data: Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
            let number = |name: &str| {
                let number = data.get(name).and_then(Value::as_f64)?;
                // Seconds since 1970: far below what an integer holds.
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                (number > 0.0).then_some(number as u64)
            };
            Some(Record {
                until: number("until")?,
                reason: data
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("limit")
                    .to_owned(),
                since: number("since"),
            })
        });
        // Without a folder, or when it could not be written, this process's own holds.
        let later = match (read, own) {
            (Some(read), Some(own)) => Some(if own.until > read.until { own } else { read }),
            (read, own) => read.or(own),
        };
        later.filter(|record| record.until.abs_diff(now()) <= LONGEST_S)
    }

    /// Why the model cannot be asked now, `None` when it may be asked or only a question decides.
    pub(super) fn held(&self) -> Option<&'static str> {
        self.record()
            .filter(|record| record.until > now())
            .map(|record| record.word())
    }

    fn due(&self) -> Option<Record> {
        self.record()
            .filter(|record| record.until <= now() && PROBED.contains(&record.reason.as_str()))
    }

    fn write(&self, record: Record) {
        let written = self.file().is_some_and(|path| {
            if let Some(folder) = path.parent() {
                let _ = std::fs::create_dir_all(folder);
            }
            let temporary = path.with_extension(format!("{}", std::process::id()));
            let mut value = serde_json::json!({
                "until": record.until, "reason": record.reason, "by": "jsspector",
            });
            if let (Some(since), Some(object)) = (record.since, value.as_object_mut()) {
                object.insert("since".to_owned(), since.into());
            }
            std::fs::write(&temporary, format!("{value}\n")).is_ok()
                && std::fs::rename(&temporary, &path).is_ok()
        });
        if let Ok(mut own) = self.own.lock() {
            *own = (!written).then_some(record);
        }
    }

    /// Takes the tiny question of a trouble whose time ran out for all; the lock is held only while
    /// the hold is written.
    fn claim(&self) -> Option<Record> {
        let lock = self.folder.as_ref().and_then(|folder| {
            let _ = std::fs::create_dir_all(folder);
            let file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(folder.join("model-pause.lock"))
                .ok()?;
            FileExt::lock_exclusive(&file).ok()?;
            Some(file)
        });
        let record = self.due();
        if let Some(record) = &record {
            self.write(Record {
                until: now() + HOLD_S,
                reason: record.reason.clone(),
                since: Some(record.since.unwrap_or_else(now)),
            });
        }
        drop(lock);
        record
    }

    /// Whether the model may be asked now: not while a pause holds, and after a trouble only once a
    /// tiny question, `ask`, was answered. `ask` gives what a call without an answer printed.
    pub(super) fn may_ask(&self, ask: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        if let Some(word) = self.held() {
            return Err(refused(word));
        }
        if self.due().is_none() {
            return Ok(());
        }
        let Some(record) = self.claim() else {
            // Another one asks it now.
            return self.held().map_or(Ok(()), |word| Err(refused(word)));
        };
        match ask() {
            Ok(()) => {
                self.answered();
                Ok(())
            }
            Err(said) => {
                let word = word_of(&said).unwrap_or_else(|| record.word());
                let until = if word == "limit" {
                    ends(&said, now())
                } else {
                    now() + TROUBLE_S
                };
                // It takes the place of the hold, which may last longer than a short limit.
                self.write(Record {
                    until,
                    reason: word.to_owned(),
                    since: Some(record.since.unwrap_or_else(now)),
                });
                Err(refused(word))
            }
        }
    }

    /// The model could not be asked. A pause that lasts longer stays, and `since` stays that of a
    /// trouble that has not ended.
    pub(super) fn fail(&self, word: &str, said: &str) {
        let now = now();
        let until = if word == "limit" {
            ends(said, now)
        } else {
            now + TROUBLE_S
        };
        let known = self.record();
        if known
            .as_ref()
            .is_some_and(|known| known.until > now && known.until >= until)
        {
            return;
        }
        let since = known
            .filter(|known| known.until > now || PROBED.contains(&known.reason.as_str()))
            .and_then(|known| known.since);
        self.write(Record {
            until,
            reason: word.to_owned(),
            since: Some(since.unwrap_or(now)),
        });
    }

    /// The model answered: a trouble is over for all. A limit that another one met stays.
    pub(super) fn answered(&self) {
        if self
            .record()
            .is_some_and(|record| PROBED.contains(&record.reason.as_str()))
        {
            if let Some(path) = self.file() {
                let _ = std::fs::remove_file(path);
            }
            if let Ok(mut own) = self.own.lock() {
                *own = None;
            }
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// Why a call that got no answer could not be made, by what it printed; `None` when it failed for a
/// cause of its own, which pauses nobody. Only a failed call is read this way: an answer about code
/// that handles these errors may quote any of them.
pub(super) fn word_of(said: &str) -> Option<&'static str> {
    let lower = said.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| lower.contains(word));
    let status = |code: &str| has(&[&format!("api error: {code}"), &format!("api error {code}")]);
    if status("402")
        || has(&[
            "payment required",
            "budget_exhausted",
            "credit balance",
            "insufficient_quota",
        ])
    {
        return Some("budget");
    }
    if status("401")
        || status("403")
        || has(&[
            "failed to authenticate",
            "run /login",
            "invalid api key",
            "invalid x-api-key",
            "oauth token",
            "authentication_error",
            "permission_error",
            "not logged in",
        ])
    {
        return Some("login");
    }
    if status("5")
        || has(&[
            "overloaded",
            "timed out",
            "connection error",
            "connection refused",
            "connection reset",
            "connection closed",
            "econnrefused",
            "econnreset",
            "econnaborted",
            "enotfound",
            "eai_again",
            "etimedout",
            "fetch failed",
            "network is unreachable",
            "socket hang up",
            "unable to connect",
        ])
    {
        return Some("network");
    }
    let limit = [
        "usage limit",
        "session limit",
        "weekly limit",
        "rate limit",
        "rate_limit",
        "limit reached",
        "quota exceeded",
        "hit your",
        "out of usage",
        "out of extra usage",
    ];
    (status("429") || has(&limit)).then_some("limit")
}

/// When the limit that `said` names is over: the time of day that it gives in UTC (`resets
/// 3:40pm (UTC)`), else ten minutes for a busy service and five hours for a limit of the account.
fn ends(said: &str, now: u64) -> u64 {
    let lower = said.to_ascii_lowercase();
    let unknown = now
        + if lower.contains("429") || lower.contains("rate_limit_error") {
            BUSY_S
        } else {
            LIMIT_S
        };
    let told = || {
        if !lower.contains("utc") {
            return None;
        }
        let after = lower.split("resets ").nth(1)?;
        let after = after.strip_prefix("at ").unwrap_or(after);
        let digits = |text: &str| {
            let end = text.find(|ch: char| !ch.is_ascii_digit());
            let (number, rest) = text.split_at(end.unwrap_or(text.len()));
            Some((number.parse::<u64>().ok()?, rest.to_owned()))
        };
        let (mut hour, mut rest) = digits(after)?;
        let mut minute = 0;
        if let Some(minutes) = rest.strip_prefix(':') {
            (minute, rest) = digits(minutes)?;
        }
        let half = rest.trim_start();
        if half.starts_with("am") || half.starts_with("pm") {
            hour = hour % 12 + if half.starts_with("pm") { 12 } else { 0 };
        }
        if hour > 23 || minute > 59 {
            return None;
        }
        let at = now - now % 86_400 + hour * 3600 + minute * 60;
        Some(if at <= now { at + 86_400 } else { at } + 60)
    };
    told().unwrap_or(unknown)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;

    fn record(folder: &Path) -> Value {
        serde_json::from_str(&std::fs::read_to_string(folder.join("model-pause.json")).unwrap())
            .unwrap()
    }

    fn put(folder: &Path, until: u64, reason: &str, since: u64) {
        std::fs::write(
            folder.join("model-pause.json"),
            format!("{{\"until\": {until}, \"reason\": \"{reason}\", \"since\": {since}}}"),
        )
        .unwrap();
    }

    #[test]
    fn what_a_failed_question_says_names_why() {
        for (said, word) in [
            ("Failed to authenticate. API Error: 401 {}", "login"),
            ("Invalid API key \u{b7} Please run /login", "login"),
            ("OAuth token has expired", "login"),
            ("API Error: 402 {\"error\":\"budget_exhausted\"}", "budget"),
            ("Your credit balance is too low", "budget"),
            ("API Error: 529 Overloaded", "network"),
            ("API Error: Request timed out.", "network"),
            ("API Error: Connection error.", "network"),
            ("You've hit your 5-hour limit \u{b7} resets 10am", "limit"),
            (
                "You've hit your weekly limit \u{b7} out of usage credits",
                "limit",
            ),
            ("API Error: 429 rate_limit_error", "limit"),
        ] {
            assert_eq!(word_of(said), Some(word), "{said}");
        }
        for said in ["", "Prompt is too long", "API Error: 404 model not found"] {
            assert_eq!(word_of(said), None, "{said}");
        }
    }

    #[test]
    fn a_limit_lasts_until_the_time_it_names() {
        // 2026-12-27 12:00 UTC.
        let noon = 1_798_372_800;
        let named = |said: &str| ends(said, noon) - noon;
        assert_eq!(named("limit \u{b7} resets 3pm (UTC)"), 3 * 3600 + 60);
        assert_eq!(
            named("limit \u{b7} resets at 10:40am (UTC)"),
            22 * 3600 + 40 * 60 + 60
        );
        assert_eq!(
            named("limit \u{b7} resets 14:30 (UTC)"),
            2 * 3600 + 30 * 60 + 60
        );
        assert_eq!(named("API Error: 429 rate_limit_error"), BUSY_S);
        assert_eq!(named("limit \u{b7} resets 3pm (Europe/Berlin)"), LIMIT_S);
    }

    #[test]
    fn a_pause_holds_until_one_question_is_answered() {
        let folder = tempfile::tempdir().unwrap();
        let pause = Pause::new(Some(folder.path().to_owned()));
        let unasked = || -> Result<(), String> { panic!("nothing is asked") };
        assert_eq!(pause.may_ask(unasked), Ok(()));
        pause.fail("login", "Invalid API key");
        let told = record(folder.path());
        assert_eq!(
            (told["reason"].as_str(), told["by"].as_str()),
            (Some("login"), Some("jsspector"))
        );
        assert_eq!(pause.may_ask(unasked), Err(refused("login")));
        // Its time is over: the question goes on while another process asks it.
        put(folder.path(), now() - 1, "login", 5);
        let other = Pause::new(Some(folder.path().to_owned()));
        let asked = pause.may_ask(|| {
            assert_eq!(
                other.may_ask(unasked),
                Err(refused("login")),
                "the others wait"
            );
            Err("API Error: 529 Overloaded".to_owned())
        });
        assert_eq!(asked, Err(refused("network")));
        let told = record(folder.path());
        assert_eq!(
            (told["reason"].as_str(), told["since"].as_u64()),
            (Some("network"), Some(5))
        );
        assert!(told["until"].as_u64().unwrap() > now() + TROUBLE_S - 5);
        put(folder.path(), now() - 1, "network", 5);
        assert_eq!(pause.may_ask(|| Ok(())), Ok(()));
        assert!(!folder.path().join("model-pause.json").exists());
    }

    #[test]
    fn an_answer_says_nothing_of_a_limit_and_old_records_hold() {
        let folder = tempfile::tempdir().unwrap();
        let pause = Pause::new(Some(folder.path().to_owned()));
        pause.fail("limit", "You've hit your weekly limit");
        pause.answered();
        assert_eq!(pause.held(), Some("limit"));
        // A file of an older version without `since`, and one that says nothing.
        std::fs::write(
            folder.path().join("model-pause.json"),
            format!("{{\"until\": {}, \"reason\": \"usage limit\"}}", now() + 60),
        )
        .unwrap();
        assert_eq!(pause.held(), Some("limit"));
        pause.fail("network", "");
        assert_eq!(
            record(folder.path())["reason"].as_str(),
            Some("network"),
            "it lasts longer"
        );
        std::fs::write(
            folder.path().join("model-pause.json"),
            format!("{{\"until\": {}}}", now() + 60),
        )
        .unwrap();
        assert_eq!(
            pause.held(),
            Some("limit"),
            "a record without a reason holds as the others' do"
        );
        put(folder.path(), now() - 9 * 86_400, "login", 1);
        assert_eq!((pause.held(), pause.due()), (None, None));
    }

    #[test]
    fn without_a_shared_folder_the_pause_is_this_process_own() {
        let pause = Pause::new(None);
        pause.fail("budget", "API Error: 402");
        assert_eq!(pause.held(), Some("budget"));
        assert_eq!(Pause::new(None).held(), None);
    }
}

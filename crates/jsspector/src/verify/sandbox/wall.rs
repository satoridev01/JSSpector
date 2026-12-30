//! A list of attacks against an app that refuses every one of them with the same words.

use crate::verify::payload::Attempt;
use std::collections::BTreeSet;

/// So many requests in a row with a refusal that is known, and the rest of the list is not sent.
const HEIGHT: usize = 25;

/// The refusals of one finding. A new one starts the count again, as every other answer does: a
/// value that the router stops and one that the handler stops may take turns. So does a request to
/// a path or an input that had none yet: the list for a plain server walks through all of them, and
/// each but the right one is unknown to it. A request that ran the line in question ends it for good:
/// from then on every attack may be the one that works.
#[derive(Debug, Default)]
pub(super) struct Wall {
    /// The whole list is wanted: see [`Self::off`].
    off: bool,
    refusals: BTreeSet<(u16, BTreeSet<String>)>,
    places: BTreeSet<String>,
    same: usize,
    passed: bool,
    /// Every request that was answered.
    pub(super) sent: usize,
    /// The refusals of an upload after which the file was looked for in vain.
    unfound: BTreeSet<(u16, BTreeSet<String>)>,
}

/// What makes a refusal: its class, and the words that are its own.
fn refusal(attempt: &Attempt, status: Option<u16>, body: &str) -> Option<(u16, BTreeSet<String>)> {
    status
        .filter(|status| *status >= 400)
        .map(|status| (status / 100, words_of_its_own(attempt, body)))
}

impl Wall {
    /// None at all, for the proof of a fix: that is the claim that nothing of the list gets through.
    pub(super) fn off() -> Self {
        Self {
            off: true,
            ..Self::default()
        }
    }

    /// What went before does not count.
    pub(super) fn forget(&mut self) {
        *self = Self {
            off: self.off,
            ..Self::default()
        };
    }

    pub(super) fn stands(&self) -> bool {
        !self.off && !self.passed && self.same >= HEIGHT
    }

    /// Requests of another kind follow: they get the same number of tries.
    pub(super) fn again(&mut self) {
        self.same = 0;
    }

    /// Whether an uploaded file is worth looking for. After the same refusal it was in none of the
    /// places a moment ago; but an app may store it and refuse the request all the same, with the
    /// words that it has for every error. So the search is left out only where nothing was stored:
    /// the marker was not hit, or, without a marker (`hit` is `None`), there is no such route.
    pub(super) fn worth_a_search(
        &mut self,
        attempt: &Attempt,
        status: Option<u16>,
        body: &str,
        hit: Option<bool>,
    ) -> bool {
        let nothing_stored = match hit {
            Some(hit) => !hit,
            None => matches!(status, Some(404 | 405)),
        };
        let new = refusal(attempt, status, body).is_none_or(|refusal| self.unfound.insert(refusal));
        new || !nothing_stored
    }

    pub(super) fn answered(
        &mut self,
        attempt: &Attempt,
        status: Option<u16>,
        body: &str,
        hit: bool,
    ) {
        self.sent += 1;
        self.passed |= hit;
        // Whoever refuses the sender does so everywhere.
        let moved =
            self.places.insert(place(&attempt.target)) && !matches!(status, Some(401 | 403 | 429));
        self.same =
            match refusal(attempt, status, body).map(|refusal| self.refusals.insert(refusal)) {
                Some(new) if new || moved => 1,
                Some(_) => self.same + 1,
                None => 0,
            };
    }
}

/// Where a request goes: the path as far as it holds no value, and the names of the inputs. A plain
/// word as a value (`action=load`) chooses a branch of the server, so it belongs to them.
fn place(target: &str) -> String {
    let plain = |text: &&str| {
        !matches!(*text, "" | "." | "..")
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let folders = path.split('/').skip(1).take_while(plain);
    let inputs = query.split(['&', '=']).filter(plain);
    let words: Vec<&str> = folders.chain(["?"]).chain(inputs).collect();
    words.join("/")
}

/// The words of an answer that are neither the request's own nor changed from one to the next, as
/// the number of a request is.
fn words_of_its_own(attempt: &Attempt, body: &str) -> BTreeSet<String> {
    let words = |text: &str| -> BTreeSet<String> {
        text.split(|c: char| !c.is_alphanumeric())
            .filter(|word| !word.is_empty() && !word.chars().any(|c| c.is_ascii_digit()))
            .map(str::to_lowercase)
            .collect()
    };
    let mut sent = words(&unescaped(&attempt.target));
    sent.extend(words(&unescaped(
        attempt.body.as_deref().unwrap_or_default(),
    )));
    let end = body
        .char_indices()
        .nth(4096)
        .map_or(body.len(), |(at, _)| at);
    words(body.get(..end).unwrap_or(body))
        .difference(&sent)
        .cloned()
        .collect()
}

/// A request's text with its `%2f` as the sign that it stands for.
fn unescaped(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&first, after)) = rest.split_first() {
        let sign = (first == b'%')
            .then(|| after.get(..2))
            .flatten()
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        bytes.push(sign.unwrap_or(first));
        rest = if sign.is_some() {
            after.get(2..).unwrap_or_default()
        } else {
            after
        };
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::payload::Signal;

    fn attempt(target: &str) -> Attempt {
        Attempt {
            verb: "GET",
            target: target.to_owned(),
            body: None,
            headers: Vec::new(),
            signal: Signal::InResponse,
        }
    }

    /// Sends `count` requests that are answered by `answer`.
    fn send(wall: &mut Wall, count: usize, status: u16, answer: &dyn Fn(usize) -> String) {
        for at in 0..count {
            let request = attempt(&format!("/files?name=%2e%2e%2fsecret{at}/etc/passwd"));
            wall.answered(&request, Some(status), &answer(at), false);
        }
    }

    #[test]
    fn the_same_refusal_many_times_is_a_wall() {
        let mut wall = Wall::default();
        // The answer repeats the value and has a number of its own.
        let refused =
            |at: usize| format!("{{\"error\":\"Bad name ../secret/etc/passwd\",\"id\":{at}}}");
        send(&mut wall, HEIGHT - 1, 400, &refused);
        assert!(!wall.stands());
        send(&mut wall, 1, 400, &refused);
        assert!(wall.stands());
        // Requests of another kind get their own tries.
        wall.again();
        assert!(!wall.stands());
        send(&mut wall, HEIGHT, 400, &refused);
        assert!(wall.stands());
    }

    #[test]
    fn each_path_and_input_of_a_plain_server_is_tried_before_a_wall_stands() {
        // One value for each of 40 places, as the list for a server that reads its own address.
        let walk = |wall: &mut Wall, status: u16, value: &str| {
            for at in 0..40 {
                let input = ["day", "page"][at % 2];
                let request = attempt(&format!("/api/p{}?{input}={value}", at / 2));
                wall.answered(&request, Some(status), "not found", false);
            }
        };
        let mut wall = Wall::default();
        walk(&mut wall, 404, "%2Fetc%2Fpasswd");
        assert!(!wall.stands());
        walk(&mut wall, 404, "..%2Fetc%2Fpasswd");
        assert!(wall.stands());
        // Whoever has to sign in first is stopped at each of them.
        let mut wall = Wall::default();
        walk(&mut wall, 401, "%2Fetc%2Fpasswd");
        assert!(wall.stands());
    }

    #[test]
    fn a_value_in_the_path_is_no_place_of_its_own() {
        for value in [
            "%2Fetc%2Fpasswd",
            "../../etc/passwd",
            "/etc/passwd",
            "a%27b",
        ] {
            assert_eq!(place(&format!("/files/{value}")), "files/?", "{value}");
            assert_eq!(place(&format!("/files?name={value}")), "files/?/name");
        }
        assert_eq!(place("/run?x;id;#"), "run/?");
        assert_ne!(place("/a?action=load&u=%2F"), place("/a?action=save&u=%2F"));
        assert_eq!(place("http://marker/token"), place("//marker/token"));
    }

    #[test]
    fn the_proof_of_a_fix_sends_the_whole_list() {
        let mut wall = Wall::off();
        send(&mut wall, 3 * HEIGHT, 400, &|_| "Bad name".to_owned());
        assert!(!wall.stands());
        wall.forget();
        send(&mut wall, 3 * HEIGHT, 400, &|_| "Bad name".to_owned());
        assert!(!wall.stands());
    }

    #[test]
    fn two_refusals_that_take_turns_are_a_wall_too() {
        let mut wall = Wall::default();
        let turns = |at: usize| ["Bad name", "No such page"][at % 2].to_owned();
        send(&mut wall, HEIGHT, 404, &turns);
        assert!(!wall.stands());
        send(&mut wall, 1, 404, &turns);
        assert!(wall.stands());
    }

    #[test]
    fn a_file_is_looked_for_once_after_each_refusal() {
        let mut wall = Wall::default();
        let mut search =
            |status, body: &str, hit| wall.worth_a_search(&attempt("/a"), status, body, hit);
        assert!(search(Some(404), "No such page", None));
        assert!(!search(Some(404), "No such page", None));
        assert!(search(Some(404), "No such product", None));
        // Whoever takes the file is asked each time.
        assert!(search(Some(201), "stored", None) && search(Some(201), "stored", None));
        assert!(search(None, "", None) && search(None, "", None));
        // One error for a wrong field and for a file that was stored: only the marker tells.
        assert!(search(Some(500), "Something went wrong", None));
        assert!(search(Some(500), "Something went wrong", None));
        assert!(!search(Some(500), "Something went wrong", Some(false)));
        assert!(search(Some(500), "Something went wrong", Some(true)));
    }

    #[test]
    fn another_answer_or_a_hit_is_no_wall() {
        let mut wall = Wall::default();
        send(&mut wall, HEIGHT - 1, 400, &|_| "Bad name".to_owned());
        send(&mut wall, 1, 400, &|_| "Too long".to_owned());
        send(&mut wall, HEIGHT - 2, 400, &|_| "Bad name".to_owned());
        assert!(!wall.stands());

        // An answer is none, whatever it says.
        let mut wall = Wall::default();
        send(&mut wall, 3 * HEIGHT, 200, &|_| "not found".to_owned());
        assert!(!wall.stands());

        // Neither is no answer at all.
        let mut wall = Wall::default();
        for _ in 0..2 * HEIGHT {
            wall.answered(&attempt("/a"), None, "", false);
        }
        assert!(!wall.stands());

        let mut wall = Wall::default();
        wall.answered(&attempt("/a"), Some(500), "failed", true);
        send(&mut wall, 3 * HEIGHT, 400, &|_| "Bad name".to_owned());
        assert!(!wall.stands());
    }
}

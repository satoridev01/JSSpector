//! The records that a route of the running app takes.
//!
//! A route of one record answers 404 as long as there is none, and a fresh app has none. An id comes
//! from the app's own list of that resource, or from a record that is made on the app's own route for
//! it: with the fields that its handler reads, those that its refusal names, and a visitor's account
//! where it asks for one. Never by another route, and nothing is ever deleted.
//!
//! An app that starts again may have lost its records, so an attack that is sent again gets a new one.

use super::routes::{Served, alike, request, segments, slots};
use super::*;
use crate::verify::plan;
use crate::verify::reach::{self, NamedField};

/// So long a record is looked for or made, and on so many routes of each kind.
const RECORD_TIME: Duration = Duration::from_secs(30);
const RECORD_ROUTES: usize = 2;

/// The records that this run knows of the running app.
#[derive(Default)]
pub(super) struct Records {
    list: Vec<Record>,
    /// Where none was found and none could be made, and whether the sender was signed in.
    without: Vec<(String, bool)>,
}

impl Records {
    /// The app was started again, or another process of it is asked: what it kept in its memory is
    /// gone.
    pub(super) fn restarted(&mut self) {
        for record in &mut self.list {
            record.lost = true;
        }
    }

    fn at(&self, place: &[Option<String>], slot: &str) -> Option<&Record> {
        let same = |record: &&Record| record.place == place && record.slot == slot;
        self.list.iter().find(same)
    }
}

/// A record that this run looked up or made.
#[derive(Debug, Clone)]
struct Record {
    /// The words of the path up to it, `None` for each id on the way: `api`, `users`, `None`, `notes`.
    place: Vec<Option<String>>,
    /// The name that the route has for its id.
    slot: String,
    /// Every id that it had, the present one last.
    ids: Vec<String>,
    /// The request that made it; `None` for one of the app's own list.
    made: Option<Attempt>,
    lost: bool,
}

/// The id of a record, and the request that made it.
type Got = (String, Option<Attempt>);

impl Session {
    /// Whether a 404 may mean that there is no such record: the path has the id of one, and the app is
    /// not known to have no such route.
    pub(super) fn may_miss_a_record(&self, probe: &Probe) -> bool {
        if open_slots(probe).is_empty() {
            return false;
        }
        let verb = probe.method.verb(&probe.entry);
        let table = self.served_routes();
        table.is_empty()
            || table
                .iter()
                .any(|route| alike(&route.path, &probe.path) && route.takes(probe.method, verb))
    }

    /// The probe with the id of a record in each place of its path that has one.
    pub(super) fn with_a_record(
        &self,
        probe: &Probe,
        credential: Option<&SessionCred>,
    ) -> Option<Probe> {
        if !self.may_miss_a_record(probe) {
            return None;
        }
        let mut next = probe.clone();
        for slot in open_slots(probe) {
            let Some((place, collection)) = place_of(&next, &slot) else {
                continue;
            };
            let dress = |request: Attempt| self.with_credential(&request, credential);
            let tried = (collection, credential.is_some());
            if let Some(id) = self.record_in(place, tried, &slot, &dress) {
                next.path_fillers.retain(|(name, _)| *name != slot);
                next.path_fillers.push((slot, id));
            }
        }
        (next != *probe).then_some(next)
    }

    fn record_in(
        &self,
        place: Vec<Option<String>>,
        tried: (String, bool),
        slot: &str,
        dress: &dyn Fn(Attempt) -> Attempt,
    ) -> Option<String> {
        let records = self.records.borrow();
        if let Some(record) = records.at(&place, slot) {
            return record.ids.last().cloned();
        }
        if records.without.contains(&tried) {
            return None;
        }
        drop(records);
        let found = reach::aside(|| self.get_or_make(&tried.0, slot, dress));
        let mut records = self.records.borrow_mut();
        let Some((id, made)) = found else {
            records.without.push(tried);
            return None;
        };
        records.list.push(Record {
            place,
            slot: slot.to_owned(),
            ids: vec![id.clone()],
            made,
            lost: false,
        });
        Some(id)
    }

    /// The probe with the ids of the records that are known already.
    pub(super) fn with_known_records(&self, probe: &Probe) -> Probe {
        let mut next = probe.clone();
        for slot in open_slots(probe) {
            let records = self.records.borrow();
            let id = place_of(&next, &slot)
                .and_then(|(place, _)| records.at(&place, &slot)?.ids.last().cloned());
            next.path_fillers.extend(id.map(|id| (slot, id)));
        }
        next
    }

    /// The id of a record of `collection` (`/api/devices`): the first of the app's own list, else one
    /// that is made on the app's own route for it.
    fn get_or_make(
        &self,
        collection: &str,
        slot: &str,
        dress: &dyn Fn(Attempt) -> Attempt,
    ) -> Option<Got> {
        let started = std::time::Instant::now();
        let table = self.served_routes();
        let lists = routes_of(collection, "GET", &table);
        let listed = || {
            lists.iter().take(RECORD_ROUTES).find_map(|(path, _)| {
                let (body, status, _) = self.fetch_meta(&dress(request("GET", path, None)))?;
                if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                    eprintln!("[verify] records of {path} -> {status:?}");
                }
                let found = status.is_some_and(|status| (200..300).contains(&status));
                found.then(|| record_id(&body, slot, collection)).flatten()
            })
        };
        if let Some(id) = listed() {
            return Some((id, None));
        }
        for (path, route) in routes_of(collection, "POST", &table)
            .iter()
            .take(RECORD_ROUTES)
        {
            if started.elapsed() > RECORD_TIME {
                break;
            }
            let fields = route.map(|route| self.fields_of(route)).unwrap_or_default();
            let Some((make, answer)) = self.make_one(path, &fields, dress) else {
                continue;
            };
            // Who makes it may name it. A table that counts its rows itself begins with 1.
            let own = || {
                let sent: serde_json::Value = serde_json::from_str(make.body.as_deref()?).ok()?;
                plain_id(sent.get(slot).or_else(|| sent.get("id"))?)
            };
            let id = record_id(&answer, slot, collection)
                .or_else(listed)
                .or_else(own)
                .unwrap_or_else(|| "1".to_owned());
            return Some((id, Some(make)));
        }
        None
    }

    /// Makes a record on the app's own route for it, with these fields and those that it asks for. The
    /// request that the app took, and its answer.
    pub(super) fn make_one(
        &self,
        path: &str,
        fields: &[String],
        dress: &dyn Fn(Attempt) -> Attempt,
    ) -> Option<(Attempt, String)> {
        let nonce = fresh_nonce();
        let mut make = dress(request("POST", path, Some(&body_with(fields, &nonce))));
        let mut answer = self.submit(&make, &nonce)?;
        // Many routes that anybody may read take a new record from an account only.
        if matches!(answer.status, Some(401 | 403))
            && !signed(&make)
            && let Some(session) = self.session_of_a_visitor()
        {
            make = self.with_credential(&make, Some(&session));
            answer = self.submit(&make, &nonce)?;
        }
        // An app with pages takes a form, and no JSON.
        if matches!(answer.status, Some(400 | 415 | 422 | 500))
            && let Some(form) = payload::urlencoded_twin(&make)
        {
            make = form;
            answer = self.submit(&make, &nonce)?;
        }
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!("[verify] record made at {path} -> {:?}", answer.status);
        }
        answer.accepted().then(|| {
            make.body = answer.sent;
            (make, answer.body)
        })
    }

    /// The session of an account that any visitor can make. The finding's own requests go without it.
    fn session_of_a_visitor(&self) -> Option<SessionCred> {
        let before = reach::signed_in(None);
        let session = self.obtain_session(&self.usual_sign_in());
        reach::signed_in(before);
        session.map(|(session, _)| session)
    }

    /// The fields of the body that the handler of `route` reads: from its own text, else from the
    /// project's function that the route names.
    pub(super) fn fields_of(&self, route: &Served) -> Vec<String> {
        let own = plan::body_fields(&route.text);
        if !own.is_empty() {
            return own;
        }
        // `router.post('/', asyncHandler(createDevice))`: the names in the line that registers it.
        let line = route.at.first().and_then(|(file, line)| {
            let file = self.local_path(file).ok().filter(|file| file.is_file())?;
            let source = std::fs::read_to_string(file).ok()?;
            let line = usize::try_from(*line).ok()?.checked_sub(1)?;
            source.lines().nth(line).map(str::to_owned)
        });
        let named = line.as_deref().unwrap_or_default();
        let mut names: Vec<&str> = named
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
            .chain(route.handlers.iter().map(String::as_str))
            .filter(|name| name.len() > 3)
            .collect();
        names.reverse();
        names.truncate(6);
        plan::body_fields_of_function(&self.root, &names)
    }

    /// `attempt` with the ids that the records in its path have now. One that the app has lost with its
    /// last start is looked up or made again first, by whoever sends the attempt.
    pub(super) fn on_living_records(&self, attempt: &Attempt) -> Option<Attempt> {
        let count = self.records.borrow().list.len();
        if count == 0 || matches!(attempt.verb, "MCP" | "SOCKET") {
            return None;
        }
        let (path, query) = match attempt.target.find('?') {
            Some(at) => attempt.target.split_at(at),
            None => (attempt.target.as_str(), ""),
        };
        let mut words: Vec<String> = path.split('/').skip(1).map(str::to_owned).collect();
        for index in 0..count {
            let record = self.records.borrow().list.get(index).cloned()?;
            let depth = record.place.len();
            if !record.is_in(&words) {
                continue;
            }
            if record.lost && !reach::is_aside() {
                let collection = format!("/{}", words.get(..depth)?.join("/"));
                let dress = |request: Attempt| signed_like(attempt, request);
                let found = reach::aside(|| self.get_or_make(&collection, &record.slot, &dress));
                let mut records = self.records.borrow_mut();
                let record = records.list.get_mut(index)?;
                record.lost = false;
                if let Some((id, made)) = found {
                    record.ids.retain(|known| *known != id);
                    record.ids.push(id);
                    record.made = made;
                }
            }
            let records = self.records.borrow();
            let now = records.list.get(index)?.ids.last()?;
            words.get_mut(depth)?.clone_from(now);
        }
        let target = format!("/{}{query}", words.join("/"));
        (target != attempt.target).then(|| Attempt {
            target,
            ..attempt.clone()
        })
    }

    /// The proof with the words that say where the id in its path is from: whoever reads it has other
    /// records.
    pub(super) fn say_whose_record(&self, outcome: Outcome) -> Outcome {
        let Outcome::Verified { how, mut poc } = outcome else {
            return outcome;
        };
        let path = poc.target.split('?').next().unwrap_or_default();
        let words: Vec<String> = path.split('/').skip(1).map(str::to_owned).collect();
        for record in &self.records.borrow().list {
            let Some(id) = words
                .get(record.place.len())
                .filter(|_| record.is_in(&words))
            else {
                continue;
            };
            let from = match &record.made {
                Some(make) => format!(
                    "one that was made before with `{} {}` and the body `{}`",
                    make.verb,
                    make.target,
                    make.body.as_deref().unwrap_or_default()
                ),
                None => "the first of the application's own list".to_owned(),
            };
            poc.evidence.push_str(&format!(
                "; `{id}` in the path is the id of a record of the application, {from}"
            ));
        }
        Outcome::Verified { how, poc }
    }
}

impl Record {
    /// Whether the words of a path have this record in its place.
    fn is_in(&self, path: &[String]) -> bool {
        let same = |(word, sent): (&Option<String>, &String)| {
            word.as_ref().is_none_or(|word| word == sent)
        };
        self.place.iter().zip(path).all(same)
            && path
                .get(self.place.len())
                .is_some_and(|id| self.ids.contains(id))
    }
}

/// The words of the path of `probe` up to `slot`, and what a request has there.
pub(super) fn place_of(probe: &Probe, slot: &str) -> Option<(Vec<Option<String>>, String)> {
    let (before, _) = probe
        .path
        .split_once(&format!("{{{slot}}}"))
        .filter(|(before, _)| before.ends_with('/'))?;
    let word = |word: &str| (!word.contains('{')).then(|| word.to_owned());
    let place = segments(before).into_iter().map(word).collect();
    Some((place, payload::fill_remaining(before, &probe.path_fillers)))
}

/// `request` with the session of `attempt`, and nothing of its attack.
fn signed_like(attempt: &Attempt, mut request: Attempt) -> Attempt {
    let is = |name: &str, wanted: &str| name.eq_ignore_ascii_case(wanted);
    let bearer = attempt.headers.iter().find_map(|(name, value)| {
        let value = value.strip_prefix("Bearer ");
        value.filter(|_| is(name, "authorization"))
    });
    let session = attempt.headers.iter().filter(|(name, value)| {
        is(name, "cookie") || is(name, "authorization") || bearer == Some(value)
    });
    request.headers.extend(session.cloned());
    request
}

/// The ids in the path of `probe` that neither the attack nor the source gives a value.
fn open_slots(probe: &Probe) -> Vec<String> {
    let attacked = match &probe.entry {
        Entry::PathParam(name) => Some(name.as_str()),
        Entry::Url => return Vec::new(),
        _ => None,
    };
    let given = |slot: &str| {
        probe
            .path_fillers
            .iter()
            .any(|(name, value)| name == slot && !reach::is_no_records_id(value))
            || probe
                .appended_param
                .as_ref()
                .is_some_and(|appended| appended.name == slot)
    };
    slots(&probe.path)
        .into_iter()
        .filter(|slot| attacked != Some(slot.as_str()) && !given(slot))
        .collect()
}

/// `device`, `devices`, `getAllDevices` and `device-list` are the same resource.
fn resource(word: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for c in word.chars() {
        if parts.is_empty() || c.is_ascii_uppercase() || !c.is_ascii_alphanumeric() {
            parts.push(String::new());
        }
        if let Some(part) = parts.last_mut().filter(|_| c.is_ascii_alphanumeric()) {
            part.push(c.to_ascii_lowercase());
        }
    }
    parts.retain(|part| {
        !["", "get", "all", "list", "create", "add", "new", "by"].contains(&part.as_str())
    });
    let whole = parts.concat();
    let stem = |ending: &str| whole.strip_suffix(ending);
    if let Some(stem) = stem("ies") {
        return format!("{stem}y");
    }
    ["sses", "xes", "ches", "shes"]
        .iter()
        .find_map(|ending| {
            stem(ending).map(|stem| format!("{stem}{}", &ending[..ending.len() - 2]))
        })
        .or_else(|| {
            let stem = stem("s").filter(|stem| !stem.ends_with(['s', 'u', 'i']))?;
            Some(stem.to_owned())
        })
        .unwrap_or(whole)
}

/// The routes that list the records of `collection` (`GET`) or make one (`POST`), nearest first: on the
/// collection's own path, on one below it that says so, and on that of the same resource under another
/// name. Without a table there is only the path itself.
pub(super) fn routes_of<'t>(
    collection: &str,
    verb: &str,
    table: &'t [Served],
) -> Vec<(String, Option<&'t Served>)> {
    let own = segments(collection);
    let Some(last) = own.last() else {
        return Vec::new();
    };
    if table.is_empty() {
        return vec![(collection.trim_end_matches('/').to_owned(), None)];
    }
    let below: &[&str] = match verb {
        "GET" => &["all", "list"],
        _ => &["create", "add", "new", "save", "register"],
    };
    let mut found: Vec<(u8, String, &Served)> = Vec::new();
    for route in table {
        if !route.methods.iter().any(|method| method == verb) {
            continue;
        }
        let words = segments(&route.path);
        // Its own ids are those of the path that is asked for.
        let filled: Vec<&str> = words
            .iter()
            .enumerate()
            .map(|(at, word)| match own.get(at) {
                Some(sent) if word.starts_with('{') => *sent,
                _ => *word,
            })
            .collect();
        if filled.iter().any(|word| word.contains('{')) {
            continue;
        }
        let parent = own.len() - 1;
        let same = |to: usize| {
            filled.len() >= to
                && filled
                    .iter()
                    .zip(&own)
                    .take(to)
                    .all(|(one, other)| one.eq_ignore_ascii_case(other))
        };
        let rank = if filled.len() == own.len() && same(own.len()) {
            0
        } else if filled.len() == own.len() + 1
            && same(own.len())
            && filled.last().is_some_and(|word| below.contains(word))
        {
            1
        } else if filled.len() == own.len()
            && same(parent)
            && filled
                .last()
                .is_some_and(|word| resource(word) == resource(last))
        {
            2
        } else {
            continue;
        };
        found.push((rank, format!("/{}", filled.join("/")), route));
    }
    found.sort_by_key(|(rank, ..)| *rank);
    found.dedup_by(|one, other| one.1 == other.1);
    found
        .into_iter()
        .map(|(_, path, route)| (path, Some(route)))
        .collect()
}

/// A JSON body with a plausible value for each of these fields.
pub(super) fn body_with(fields: &[String], nonce: &str) -> String {
    let named: Vec<NamedField> = fields
        .iter()
        .take(24)
        .map(|name| NamedField::named(name))
        .collect();
    reach::fill_body("{}", &named, &[], nonce).unwrap_or_else(|| "{}".to_owned())
}

/// A value that can stand in a path as the id of a record.
fn plain_id(value: &serde_json::Value) -> Option<String> {
    let text = match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => number.to_string(),
        _ => return None,
    };
    let fits = (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:@~".contains(&byte))
        && text != "."
        && text != "..";
    fits.then_some(text)
}

/// The id in the first link of a page to a record of `collection`, or in a redirect to one.
fn linked_id(page: &str, collection: &str) -> Option<String> {
    let start = format!("{}/", collection.trim_end_matches('/'));
    page.split(&start).skip(1).find_map(|rest| {
        let id: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c))
            .collect();
        let word = ["", "new", "create", "add", "edit", "all", "list", "search"];
        (!word.contains(&id.as_str()) && id.len() <= 128).then_some(id)
    })
}

/// The id of the first record in an answer of the app: `[{"id":7}]`, `{"data":{"_id":"65f..."}}`,
/// `{"insertedId":7}`. `slot` is the name that the route has for it, which comes first.
pub(super) fn record_id(body: &str, slot: &str, collection: &str) -> Option<String> {
    use serde_json::Value;
    let kind = segments(collection)
        .last()
        .map(|word| resource(word))
        .unwrap_or_default();
    let letters = |name: &str| name.to_ascii_lowercase().replace(['_', '-'], "");
    let mut names = vec![letters(slot)];
    names.extend(["id", "uuid", "uid"].map(str::to_owned));
    names.push(format!("{kind}id"));
    names.extend(["insertedid", "insertid", "lastid", "key", "slug"].map(str::to_owned));
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return linked_id(body, collection);
    };
    // The record itself comes before what it holds.
    let mut level = vec![&value];
    for _ in 0..4 {
        let found = level
            .iter()
            .filter_map(|one| one.as_object())
            .find_map(|one| {
                names.iter().find_map(|name| {
                    one.iter()
                        .find(|(member, _)| letters(member) == *name)
                        .and_then(|(_, value)| plain_id(value))
                })
            });
        // A list of names, else.
        let found = found.or_else(|| {
            let mut firsts = level.iter().filter_map(|one| one.as_array()?.first());
            firsts.find_map(plain_id)
        });
        if found.is_some() {
            return found;
        }
        let mut below: Vec<(bool, &Value)> = Vec::new();
        for one in &level {
            match one {
                Value::Array(items) => below.extend(items.iter().take(3).map(|one| (true, one))),
                Value::Object(object) => below.extend(
                    // `{"user": {...}, "device": {...}}`: the one that was asked for first.
                    object
                        .iter()
                        .take(40)
                        .map(|(name, one)| (resource(name) == kind || name == "data", one)),
                ),
                _ => {}
            }
        }
        below.retain(|(_, one)| one.is_object() || one.is_array());
        below.sort_by_key(|(own, _)| !own);
        level = below.into_iter().map(|(_, one)| one).collect();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::super::routes::tests::table;
    use super::*;

    #[test]
    fn only_an_id_that_nobody_gave_a_value_is_looked_for() {
        let mut probe = Probe::call(
            Method::Put,
            "/api/{user}/docs/{name}/{page}".to_owned(),
            Entry::PathParam("name".to_owned()),
            jss_core::VulnClass::PathTraversal,
        );
        probe.path_fillers = vec![("page".to_owned(), "first".to_owned())];
        assert_eq!(open_slots(&probe), ["user"]);
        // One that only has the form of an id is no record's.
        probe.path_fillers = vec![("page".to_owned(), "507f1f77bcf86cd799439011".to_owned())];
        assert_eq!(open_slots(&probe), ["user", "page"]);
    }

    #[test]
    fn a_record_is_made_with_the_session_of_the_attack_and_nothing_else_of_it() {
        let header = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        let mut attack = request("PUT", "/api/devices/7?name=payload", Some("{}"));
        attack.headers.extend([
            header("authorization", "Bearer abc"),
            header("x-access-token", "abc"),
            header("X-Attack", "payload"),
        ]);
        let made = signed_like(&attack, request("POST", "/api/devices", Some("{}")));
        assert_eq!(
            made.headers,
            [
                header("Content-Type", "application/json"),
                header("authorization", "Bearer abc"),
                header("x-access-token", "abc"),
            ]
        );
    }

    #[test]
    fn the_routes_of_a_resource_are_those_of_its_records() {
        let table = table(&serde_json::json!([
            {"m": ["GET"], "p": "/api/users/:user/devices", "s": true},
            {"m": ["GET"], "p": "/api/users/:user/devices/:id", "s": true},
            {"m": ["GET"], "p": "/api/users/:user/getAllDevices", "s": true},
            {"m": ["GET"], "p": "/api/users/:user/devices/list", "s": true},
            {"m": ["POST"], "p": "/api/users/:user/devices/reset", "s": true},
            {"m": ["POST"], "p": "/api/users/:user/devices", "s": true},
            {"m": ["DELETE"], "p": "/api/users/:user/devices", "s": true},
        ]));
        let routes = |verb: &str| -> Vec<String> {
            let found = routes_of("/api/users/7/devices/", verb, &table);
            found.into_iter().map(|(path, _)| path).collect()
        };
        assert_eq!(
            routes("GET"),
            [
                "/api/users/7/devices",
                "/api/users/7/devices/list",
                "/api/users/7/getAllDevices"
            ]
        );
        assert_eq!(routes("POST"), ["/api/users/7/devices"]);
        // Without a table there is only the path itself.
        assert_eq!(routes_of("/notes/", "POST", &[]).len(), 1);
        for (one, other) in [
            ("addresses", "address"),
            ("categories", "category"),
            ("statuses", "statuse"),
        ] {
            assert_eq!(resource(one), resource(other), "{one}");
        }
    }

    #[test]
    fn the_id_of_a_record_is_read_from_a_list_and_from_what_was_made() {
        let id = |body: &str, slot: &str| record_id(body, slot, "/api/devices/");
        let found = |id: &str| Some(id.to_owned());
        assert_eq!(id(r#"[{"name":"a","id":7}]"#, "id"), found("7"));
        assert_eq!(
            id(r#"{"total":1,"items":[{"_id":"65f0"}]}"#, "deviceId"),
            found("65f0")
        );
        assert_eq!(id(r#"[{"id":7,"serial":"x-1"}]"#, "serial"), found("x-1"));
        assert_eq!(
            id(r#"{"device":{"id":2},"account":{"id":1}}"#, "id"),
            found("2")
        );
        assert_eq!(id(r#"{"ok":true,"insertId":3}"#, "id"), found("3"));
        assert_eq!(id(r#"{"names":["one","two"]}"#, "name"), found("one"));
        for body in [
            "[]",
            "{}",
            r#"[{"id":"../../etc"}]"#,
            r#"{"id":null}"#,
            "no",
        ] {
            assert_eq!(id(body, "id"), None, "{body}");
        }
        let page = "<a href=\"/api/devices/new\">New</a> <a href='/api/devices/a1/edit'>";
        assert_eq!(id(page, "id"), found("a1"));
        let redirect = "Found. Redirecting to /api/devices/12";
        assert_eq!(id(redirect, "id"), found("12"));
    }
}

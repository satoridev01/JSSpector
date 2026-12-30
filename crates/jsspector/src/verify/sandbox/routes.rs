//! The routes that the running app names itself, for a finding whose request it answers with 404 or
//! 405.
//!
//! The route reader does not see every mount: a loop or another file may hand a router to the app. The
//! framework of the running app has them all. `route_recorder.js` notes what it is given, with the line
//! that registers each route; a finding came in by the same line, so its route is known even where
//! several end alike. An app whose framework is not watched may have an OpenAPI document; one without is
//! asked below the prefixes that its source mounts something at. A 405 names the methods of its route.
//!
//! This only brings the same attack to the same line. What the app says about itself is a stranger's
//! data: its paths are the paths of requests to this very app, and nothing else.

use super::*;
use crate::verify::plan::{self, ReflectedXss};
use crate::verify::reach::{self, Step};
use jss_core::Finding;
use std::rc::Rc;

/// Loaded ahead of the app: notes the routes that it gives its framework.
pub(super) const RECORDER_JS: &str = include_str!("route_recorder.js");
/// Written by the recorder, one file for each process of the app.
const READ_TABLE: &str = "cat /tmp/jsspector-routes-*.json 2>/dev/null | head -c 4194304";
const MAX_ROUTES: usize = 4000;
/// A table that is nearly full may have left something out.
const NEARLY_FULL: usize = 3000;
const MAX_PATH: usize = 300;
/// How many of the app's routes are asked for one finding, and for how long: an app may leave a request
/// without an answer.
const MAX_TRIES: usize = 4;
const ROUTE_TIME: Duration = Duration::from_secs(30);
/// An app may add routes after it listens: once its database answers, for example. And a second app of
/// the same process may listen later than the first.
const TABLE_WAIT: Duration = Duration::from_millis(1500);
const TABLE_PAUSE: Duration = Duration::from_millis(300);

/// What is known about the routes of the running app.
#[derive(Default)]
pub(super) struct Known {
    /// Read once for each start of the app.
    table: Option<Rc<Vec<Served>>>,
    learned: Learned,
    /// The remedy that sent the finding to another route than the source shows, as long as nothing says
    /// that it helped.
    unsaid: Option<&'static str>,
    /// Why no request of the finding can meet its route.
    nowhere: Option<String>,
    /// Where the finding's route is served, when that is another port than the app was found at.
    port: Option<u16>,
}

/// What comes with the code of an app, so that it holds for every start of it and for its next finding.
#[derive(Default, Clone)]
pub struct Learned {
    /// The routes of findings that were looked for: as the source has them, and where the app does.
    found: Vec<(String, Found)>,
    /// The routes of the app's OpenAPI document, once one was looked for.
    documented: Option<Rc<Vec<Served>>>,
}

/// What became of the search for a route.
#[derive(Debug, Clone)]
enum Found {
    /// Where the source has it, as far as the app says.
    There,
    Elsewhere(Route),
    /// The app was not given it when it started: a feature that is switched off, or code that nothing
    /// loads any more.
    Nowhere(String),
}

/// Where a request goes, and the remedy that tells it.
#[derive(Debug, Clone)]
struct Route {
    method: Method,
    path: String,
    port: Option<u16>,
    by: &'static str,
}

/// A route of the running app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Served {
    /// `GET`, ..., `ANY`, or `USE` for a middleware.
    pub(super) methods: Vec<String>,
    /// As a template: `/api/devices/{id}`. Empty for one that has no such form, like a regular expression.
    pub(super) path: String,
    /// The app's own lines that registered it, nearest first.
    pub(super) at: Vec<(String, u32)>,
    pub(super) handlers: Vec<String>,
    /// The beginning of the handler's text, and how many lines it has.
    pub(super) text: String,
    pub(super) lines: u32,
    /// Its line tells which file the route is from: a file of the checkout, and no place that registers
    /// the routes of others (the start of a NestJS app, a loop over a folder).
    pub(super) placed: bool,
    /// Its line is one of a file that the checkout does not have: what a build made of the source.
    pub(super) built: bool,
    /// `false` when nobody saw its router being mounted: then it may be served below another path.
    pub(super) mounted: bool,
    /// The ports of the app that has it, where they are known.
    pub(super) ports: Vec<u16>,
}

/// A row as `route_recorder.js` writes it.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Row {
    m: Vec<String>,
    p: String,
    at: Vec<String>,
    h: Vec<String>,
    b: String,
    n: u32,
    s: bool,
    o: Vec<u16>,
}

/// What the source says of the route that leads to a finding.
struct Meant<'a> {
    method: Method,
    verb: &'static str,
    path: &'a str,
    /// The port that the app was found at.
    port: u16,
    at: Option<&'a jss_core::EntryLoc>,
    /// The line there.
    registers: String,
    function: &'a str,
    /// The finding's own file, with its text and the line that reads the request.
    file: &'a str,
    source: String,
    /// The same text with the markers that the app's image has in it.
    marked: Option<String>,
    line: u32,
    /// Where the source names no registration: the lines that name the handler, and with what method.
    named: Vec<(String, u32, String)>,
    /// Whether an app that listens nowhere was given its time to do so.
    waited: bool,
}

/// A route of the app that may be the one meant.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Way {
    method: Method,
    path: String,
    port: Option<u16>,
    /// Other apps of the process listen, and the one that has this route does not, or not yet.
    unheard: bool,
    likely: Likely,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Likely {
    /// One of several, or another method than the source has.
    Perhaps,
    /// Its path ends as the source has it, and nothing speaks for another file.
    Probably,
    /// The finding came in by the very registration of this route.
    Surely,
}

/// Removes what an app that ran on this computer before has left in the table's place. A container has
/// a place of its own.
pub(super) fn remove_tables() {
    for entry in std::fs::read_dir("/tmp").into_iter().flatten().flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let process = name
            .strip_prefix("jsspector-routes-")
            .and_then(|rest| rest.strip_suffix(".json"));
        let number = |id: &str| id.bytes().all(|byte| byte.is_ascii_digit() || byte == b'-');
        if process.is_some_and(number) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

impl Session {
    /// `probe` on the route that the running app has for the finding, when the source does not show it.
    /// The attacked input and its value stay what they are.
    pub fn on_its_route(&self, finding: &Finding, probe: &Probe) -> Probe {
        self.forget_the_last_route();
        // A value that another request saves has two routes; they stay as they are.
        if probe.method.is_remote_call()
            || probe.method.is_upgrade()
            || probe.stored_write.is_some()
        {
            return probe.clone();
        }
        let ask = |method: Method, path: &str| self.first_request(&moved(probe, method, path));
        let meant = self.meant(finding, probe.method, &probe.entry, &probe.path);
        match self.route_for(meant, &ask) {
            Some(route) => moved(probe, route.method, &route.path),
            None => probe.clone(),
        }
    }

    /// The same for a page that shows the value.
    pub fn page_on_its_route(&self, finding: &Finding, probe: &ReflectedXss) -> ReflectedXss {
        self.forget_the_last_route();
        // The router that has this one is in the browser.
        if probe.in_browser.is_some() {
            return probe.clone();
        }
        let to = |method: Method, path: &str| {
            let mut on = probe.clone();
            rename_entry(&mut on.entry, &slots(&probe.path), &slots(path));
            (on.method, on.path) = (method, path.to_owned());
            on
        };
        let ask = |method: Method, path: &str| {
            let on = to(method, path);
            let (target, body) = crate::verify::reflected::benign_request(&on, "jsspector");
            let kind = body
                .iter()
                .map(|body| ("Content-Type".to_owned(), body.content_type.to_owned()));
            Attempt {
                verb: method.verb(&on.entry),
                target,
                headers: kind.collect(),
                body: body.map(|body| body.text),
                signal: Signal::InResponse,
            }
        };
        let meant = self.meant(finding, probe.method, &probe.entry, &probe.path);
        match self.route_for(meant, &ask) {
            Some(route) => to(route.method, &route.path),
            None => probe.clone(),
        }
    }

    /// What was found out for one finding says nothing of the next.
    fn forget_the_last_route(&self) {
        let mut known = self.routes.borrow_mut();
        (known.unsaid, known.nowhere, known.port) = (None, None, None);
    }

    /// The app was started again, or another process of it is asked.
    pub(super) fn note_other_process(&self) {
        self.routes.borrow_mut().table = None;
        self.records.borrow_mut().restarted();
    }

    /// Login and sign-up paths, each list with those first that the app serves: below the prefix that
    /// it has them at.
    pub(super) fn served_first(
        &self,
        (login, register): (Vec<String>, Vec<String>),
    ) -> (Vec<String>, Vec<String>) {
        let table = self.served_routes();
        let served = |paths: Vec<String>| {
            let mut all: Vec<String> = Vec::new();
            for path in &paths {
                let own = segments(path);
                let ends = |route: &&Served| {
                    route.takes(Method::Post, "POST")
                        && !route.path.contains('{')
                        && !own.is_empty()
                        && ends_in(&segments(&route.path), &own)
                };
                all.extend(table.iter().filter(ends).map(|route| route.path.clone()));
            }
            all.extend(paths);
            let mut seen = std::collections::BTreeSet::new();
            all.retain(|path| seen.insert(path.clone()));
            all
        };
        (served(login), served(register))
    }

    /// What this app's code taught, for the next session of the same app.
    pub fn learned_routes(&self) -> Learned {
        self.routes.borrow().learned.clone()
    }

    pub fn knows_routes(&self, learned: Learned) {
        self.routes.borrow_mut().learned = learned;
    }

    fn meant<'a>(
        &self,
        finding: &'a Finding,
        method: Method,
        entry: &Entry,
        path: &'a str,
    ) -> Meant<'a> {
        let source = |file: &str| std::fs::read_to_string(self.root.join(file)).unwrap_or_default();
        let at = finding.entry_at.as_ref();
        let registers = at.and_then(|at| {
            let line = usize::try_from(at.line).ok()?.checked_sub(1)?;
            source(&at.file).lines().nth(line).map(str::to_owned)
        });
        Meant {
            method,
            verb: method.verb(entry),
            path,
            port: self.port,
            at,
            registers: registers.unwrap_or_default(),
            function: finding.function.rsplit('.').next().unwrap_or_default(),
            file: &finding.file,
            source: source(&finding.file),
            marked: self
                .marks
                .as_ref()
                .and_then(|marks| marks.contents(&finding.file))
                .map(str::to_owned),
            line: finding.source.line,
            named: Vec::new(),
            waited: false,
        }
    }

    /// The app's routes that may be the one meant; `None` when it is served as the source has it.
    fn ways_to(&self, meant: &mut Meant) -> Option<Vec<Way>> {
        let started = std::time::Instant::now();
        loop {
            let table = self.served_routes();
            if meant.at.is_none() {
                meant.named = self.lines_with_the_handler(meant, &table);
            }
            let ways = nearest(meant, &table);
            if !ways.iter().flatten().any(|way| way.unheard) {
                return ways;
            }
            meant.waited = started.elapsed() > TABLE_WAIT;
            if !meant.waited {
                std::thread::sleep(TABLE_PAUSE);
                self.routes.borrow_mut().table = None;
            }
        }
    }

    /// The registrations that name the finding's handler: `router.post('/', auth, createUser)`, in a file
    /// that speaks of the finding's. With the method of each.
    fn lines_with_the_handler(
        &self,
        meant: &Meant,
        table: &[Served],
    ) -> Vec<(String, u32, String)> {
        let names = handlers_around(&meant.source, meant.line, meant.function);
        let own = std::path::Path::new(meant.file).file_stem();
        let own = own.and_then(|own| own.to_str()).unwrap_or_default();
        let mut sources: std::collections::BTreeMap<&str, String> = Default::default();
        let mut found = Vec::new();
        for (file, line) in table.iter().filter_map(|route| route.at.first()) {
            let source = sources.entry(file).or_insert_with(|| {
                let path = self.local_path(file).ok().filter(|path| path.is_file());
                let source = path.and_then(|path| std::fs::read_to_string(path).ok());
                source.filter(|text| text.contains(own)).unwrap_or_default()
            });
            for name in &names {
                if let Some(method) = registered_as(source, *line, name) {
                    found.push((file.clone(), *line, method));
                }
            }
        }
        found
    }

    fn route_for(&self, mut meant: Meant, ask: &dyn Fn(Method, &str) -> Attempt) -> Option<Route> {
        // Where the source names no registration, two handlers may have got the same path.
        let at = match meant.at {
            Some(at) => (at.file.as_str(), at.line),
            None => (meant.file, meant.line),
        };
        let key = format!("{} {} {at:?}", meant.verb, meant.path);
        let known = self.routes.borrow();
        let before = known.learned.found.iter().find(|(one, _)| *one == key);
        let before = before.map(|(_, found)| found.clone());
        drop(known);
        // One request for the record of this finding, which the answer may still change.
        let before = before.map(|found| match found {
            Found::Nowhere(_) => match self.asked(&ask(meant.method, meant.path)) {
                Some((Step::NoRoute, ..)) => found,
                _ => Found::There,
            },
            found => found,
        });
        let found = before.unwrap_or_else(|| {
            // Requests that only look for the route are no part of the list that follows.
            self.wall.borrow_mut().forget();
            let failed = self.driver_errors.borrow().len();
            let found = self.look_for_route(&mut meant, ask);
            self.wall.borrow_mut().forget();
            // An app that gave no answer has not said that there is no such route.
            if self.driver_errors.borrow().len() == failed {
                let mut known = self.routes.borrow_mut();
                known.learned.found.push((key, found.clone()));
            }
            found
        });
        self.forget_the_last_route();
        let mut known = self.routes.borrow_mut();
        match found {
            Found::There => None,
            Found::Elsewhere(route) => {
                known.unsaid = Some(route.by);
                known.port = route.port;
                Some(route)
            }
            Found::Nowhere(reason) => {
                known.nowhere = Some(reason);
                None
            }
        }
    }

    /// The port that the finding's requests go to. One process may have an app for its users at one and
    /// another for its operator at a second.
    pub(super) fn port_of_route(&self) -> u16 {
        self.routes.borrow().port.unwrap_or(self.port)
    }

    /// After a new start: the app may open that port later than its first.
    pub(super) fn await_port_of_route(&self) {
        let Some(port) = self.routes.borrow().port else {
            return;
        };
        let script = format!(
            "const net=require('net'),end=Date.now()+15000,hosts=['127.0.0.1','::1'];\
             (function look(at){{const one=net.connect({port},hosts[at%2]);one.on('connect',()=>process.exit(0));\
             one.on('error',()=>Date.now()>end?process.exit(1):setTimeout(look,50,at+1))}})(0)"
        );
        let _ = self.exec(&self.app, &["node", "-e", &script]);
    }

    pub(super) fn has_a_port_of_its_own(&self) -> bool {
        self.routes.borrow().port.is_some()
    }

    /// Why the finding is not attacked: nothing that is sent can meet a route that is not there.
    pub(super) fn route_is_nowhere(&self) -> Option<Outcome> {
        let reason = self.routes.borrow().nowhere.clone()?;
        Some(Outcome::Skipped { reason })
    }

    fn look_for_route(&self, meant: &mut Meant, ask: &dyn Fn(Method, &str) -> Attempt) -> Found {
        let started = std::time::Instant::now();
        let Some(ways) = self.ways_to(meant) else {
            return Found::There;
        };
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            let served = self.served_routes().len();
            let asked = (meant.verb, meant.path);
            eprintln!("[verify] routes served={served} for {asked:?}: {ways:?}");
        }
        let sure = ways.iter().filter(|way| way.likely == Likely::Surely);
        let ways = match (sure.count(), ways.first()) {
            // The app is asked only where its own table does not settle it.
            (1, Some(way)) => return Found::Elsewhere(way.clone().into()),
            (0, _) => match self.ways_after_asking(meant, ways, ask) {
                Ok(ways) => ways,
                Err(found) => return found,
            },
            _ => ways,
        };
        let mut answers = None;
        for way in ways.iter().take(MAX_TRIES) {
            if started.elapsed() > ROUTE_TIME {
                break;
            }
            self.routes.borrow_mut().port = way.port;
            let Some((step, ..)) = self.asked(&ask(way.method, &way.path)) else {
                break;
            };
            if step == Step::Reached {
                return Found::Elsewhere(way.clone().into());
            }
            if reach::met_a_route(step) {
                answers.get_or_insert(way);
            }
        }
        // The right one may answer 404 itself: there is no such record yet.
        answers
            .or_else(|| ways.first().filter(|way| way.likely == Likely::Surely))
            .map_or(Found::There, |way| Found::Elsewhere(way.clone().into()))
    }

    /// The routes that are worth a try after the app was asked for the one that the source has. `Err` when
    /// its answer settles the search.
    fn ways_after_asking(
        &self,
        meant: &mut Meant,
        mut ways: Vec<Way>,
        ask: &dyn Fn(Method, &str) -> Attempt,
    ) -> Result<Vec<Way>, Found> {
        let asked = self.asked(&ask(meant.method, meant.path));
        let (step, status, allowed) = asked.ok_or(Found::There)?;
        // Where the app has no such route, a gate or the page for every other path may answer.
        let elsewhere = ways
            .first()
            .is_some_and(|way| way.likely == Likely::Probably);
        if step == Step::Reached || step != Step::NoRoute && !elsewhere {
            return Err(Found::There);
        }
        if status == Some(405)
            && let Some(route) = self.by_allowed_method(meant, allowed, ask)
        {
            return Err(Found::Elsewhere(route));
        }
        if ways.is_empty() {
            ways = self.later_routes(meant).ok_or(Found::There)?;
        }
        let table = self.served_routes();
        if ways.is_empty() && meant.is_missing_in(&table) {
            // Without its place: the reason of a finding goes into logs that hold no path.
            return Err(Found::Nowhere(format!(
                "the running application has no such route: its framework was given {} when it started, and this one is not among them",
                table.len()
            )));
        }
        if !table.is_empty() || !meant.has_words() {
            return Ok(ways);
        }
        self.look_for_a_document();
        ways = self.ways_to(meant).unwrap_or_default();
        if ways.is_empty() {
            // An app that says nothing itself: below the prefixes that its source mounts.
            let mut prefixes = plan::mount_prefixes(&self.root);
            // Those of the sign-in come first there.
            prefixes.sort_by_key(|prefix| prefix.contains("auth"));
            prefixes.retain(|prefix| !meant.path.starts_with(prefix.as_str()));
            ways.extend(prefixes.iter().map(|prefix| Way {
                method: meant.method,
                path: format!("{prefix}{}", meant.path),
                port: None,
                unheard: false,
                likely: Likely::Perhaps,
            }));
        }
        Ok(ways)
    }

    /// Looks at the app's own table again for a while: it may only just have got the route.
    fn later_routes(&self, meant: &mut Meant) -> Option<Vec<Way>> {
        let started = std::time::Instant::now();
        loop {
            std::thread::sleep(TABLE_PAUSE);
            self.routes.borrow_mut().table = None;
            let ways = self.ways_to(meant)?;
            if !ways.is_empty() || started.elapsed() > TABLE_WAIT {
                return Some(ways);
            }
        }
    }

    /// The routes that the app's framework was given, or those of its document where there are none.
    pub(super) fn served_routes(&self) -> Rc<Vec<Served>> {
        if self.routes.borrow().table.is_none() {
            let root = match &self.runtime {
                Runtime::Docker => "/app/".to_owned(),
                Runtime::Local { .. } => {
                    let root = self.root.canonicalize().unwrap_or_default();
                    format!("{}/", root.display())
                }
            };
            let in_checkout = |file: &str| self.local_path(file).is_ok_and(|file| file.is_file());
            let read = self.exec(&self.app, &["sh", "-c", READ_TABLE]);
            let table = read
                .map(|read| served(&String::from_utf8_lossy(&read.stdout), &root, &in_checkout))
                .unwrap_or_default();
            self.routes.borrow_mut().table = Some(Rc::new(table));
        }
        let known = self.routes.borrow();
        let table = known.table.as_ref().filter(|table| !table.is_empty());
        table
            .or(known.learned.documented.as_ref())
            .cloned()
            .unwrap_or_default()
    }

    /// Looks for the app's OpenAPI document, once, where the project speaks of one.
    fn look_for_a_document(&self) {
        const PLACES: [&str; 8] = [
            "/openapi.json",
            "/swagger.json",
            "/api-docs",
            "/api/openapi.json",
            "/docs/json",
            "/documentation/json",
            "/api-json",
            "/doc",
        ];
        if self.routes.borrow().learned.documented.is_some() {
            return;
        }
        let mut speaks_of_one = false;
        plan::for_each_project_source(&self.root, |source| {
            speaks_of_one |= source.contains("openapi") || source.contains("swagger");
        });
        let started = std::time::Instant::now();
        let read = |place: &&str| {
            if started.elapsed() > ROUTE_TIME {
                return None;
            }
            let (body, status, _) = self.fetch_meta(&request("GET", place, None))?;
            (status == Some(200))
                .then(|| documented(&body))
                .filter(|table| !table.is_empty())
        };
        let table = speaks_of_one.then(|| reach::aside(|| PLACES.iter().find_map(read)));
        let table = Rc::new(table.flatten().unwrap_or_default());
        self.routes.borrow_mut().learned.documented = Some(table);
    }

    /// How far a request gets, with its status and the methods that a 405 allows.
    fn asked(&self, attempt: &Attempt) -> Option<(Step, Option<u16>, String)> {
        let output = self.drive(attempt).ok()?;
        let (step, status) = self.step_of_last(attempt, &output);
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] route asked {} {} -> {status:?}",
                attempt.verb, attempt.target
            );
        }
        let allowed = driver_header(&String::from_utf8_lossy(&output.stderr), "allow");
        Some((step, status, allowed.unwrap_or_default()))
    }

    /// The method that the route takes, as its own answer names it.
    fn by_allowed_method(
        &self,
        meant: &Meant,
        mut allowed: String,
        ask: &dyn Fn(Method, &str) -> Attempt,
    ) -> Option<Route> {
        if allowed.is_empty() {
            let options = request("OPTIONS", &payload::fill_remaining(meant.path, &[]), None);
            allowed = reach::aside(|| self.asked(&options)).map(|(_, _, allowed)| allowed)?;
        }
        for method in methods_named(&allowed, meant.verb) {
            let (step, ..) = self.asked(&ask(method, meant.path))?;
            if reach::met_a_route(step) {
                return Some(Route {
                    method,
                    path: meant.path.to_owned(),
                    port: None,
                    by: "method",
                });
            }
        }
        None
    }

    /// The finding's request met a route: then the one that it was sent to instead has helped.
    pub(super) fn note_route(&self, step: Step) {
        if reach::met_a_route(step) && !reach::is_aside() {
            let unsaid = self.routes.borrow_mut().unsaid.take();
            if let Some(remedy) = unsaid {
                reach::helped(remedy);
            }
        }
    }
}

impl From<Way> for Route {
    fn from(way: Way) -> Self {
        Self {
            method: way.method,
            path: way.path,
            port: way.port,
            by: "routes",
        }
    }
}

impl Meant<'_> {
    /// Whether the path tells more than that something is filled in there.
    fn has_words(&self) -> bool {
        segments(self.path)
            .iter()
            .any(|word| !word.starts_with('{'))
    }

    /// Whether the app would have this route in its table, and has not. The line has to be one that
    /// registers a route, the table has to know its routes by the lines of the checkout (those of a
    /// build are others), and none of them may be from the same file.
    fn is_missing_in(&self, table: &[Served]) -> bool {
        const REGISTER: [&str; 9] = [
            ".get(", ".post(", ".put(", ".patch(", ".delete(", ".all(", ".use(", ".route(", ".del(",
        ];
        let of_the_file = |route: &Served| {
            let file = self.at.map_or(self.file, |at| &at.file);
            route.at.iter().any(|(own, _)| same_module(own, file))
        };
        REGISTER.iter().any(|call| self.registers.contains(call))
            && table.len() < NEARLY_FULL
            && table.iter().any(|route| route.placed)
            && !table.iter().any(|route| route.built || of_the_file(route))
    }

    /// Whether the line that registers `route` names the finding's handler, for this method.
    fn is_named_by(&self, route: &Served) -> bool {
        self.named.iter().any(|(file, line, method)| {
            let here = route.at.first();
            here.is_some_and(|(own, at)| own == file && at == line)
                && (method == "ALL" || route.methods.iter().any(|one| one == method))
        })
    }

    /// Whether the handler of `route` is the one that reads the request for the finding: its text stands
    /// in the finding's file, around that line.
    fn is_read_by(&self, route: &Served) -> bool {
        let stands_in = |source: &str, text: &str| {
            text.len() > 40
                && source.match_indices(text).any(|(at, _)| {
                    let before = source.get(..at).unwrap_or_default();
                    let first = 1 + before.matches('\n').count();
                    let line = usize::try_from(self.line).unwrap_or_default();
                    let lines = usize::try_from(route.lines).unwrap_or_default();
                    (first..first + lines).contains(&line)
                })
        };
        // The marker of the finding stands in the running text, not in the file. Those of all findings, one of
        // which may be near the beginning, stand in the text that the image was made with.
        let marker = "((function(){try{";
        let text = route.text.split(marker).next().unwrap_or_default();
        stands_in(&self.source, text)
            || (self.marked.as_deref()).is_some_and(|marked| stands_in(marked, &route.text))
    }
}

/// The names of the functions around this line of `source`, the nearest first: `function name() {`,
/// `const name = wrap(async (req, res) => {`, `exports.name = `, `name: async (req, res) => {`,
/// `async name(req, res) {`.
fn handlers_around(source: &str, line: u32, function: &str) -> Vec<String> {
    let plain = |name: &str| {
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'))
    };
    if plain(function) {
        return vec![function.to_owned()];
    }
    let before = usize::try_from(line).unwrap_or_default();
    let lines: Vec<&str> = source.lines().take(before).collect();
    let mut names = Vec::new();
    // What stands around a line is indented less, and what stands beside that is not.
    let indent = |text: &str| text.len() - text.trim_start().len();
    let mut within = lines.last().map_or(0, |text| indent(text));
    for text in lines.iter().rev().take(200) {
        let opens = text.trim_end().ends_with('{')
            && ["=>", "function", "(req", "(ctx"]
                .iter()
                .any(|sign| text.contains(sign));
        if !opens || indent(text) >= within {
            continue;
        }
        within = indent(text);
        let head = text.split(['=', '(', ':']).next().unwrap_or_default();
        let name = head.trim().rsplit([' ', '.', '*']).next();
        if let Some(name) = name.filter(|name| plain(name) && names.len() < 3) {
            names.push(name.to_owned());
        }
    }
    names
}

/// The method that the statement at this line registers the handler `name` with: `POST` for
/// `router.route('/').post(createUser).get(auth, listUsers)`.
fn registered_as(source: &str, line: u32, name: &str) -> Option<String> {
    let line = usize::try_from(line).ok()?.checked_sub(1)?;
    let lines: Vec<&str> = source.lines().skip(line).take(12).collect();
    let text = lines.join("\n");
    let end = text.find(";\n").unwrap_or(text.len());
    let statement = text.get(..end)?;
    let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$');
    let at = statement.match_indices(name).map(|(at, _)| at).find(|at| {
        let before = statement.get(..*at).unwrap_or_default();
        let after = statement.get(at + name.len()..).unwrap_or_default();
        !before.ends_with(word) && !after.starts_with(word)
    })?;
    let calls = statement.get(..at)?.rsplit('.');
    calls
        .filter_map(|call| call.split_once('('))
        .map(|(call, _)| call.trim().to_ascii_uppercase())
        .find(|call| ["GET", "POST", "PUT", "PATCH", "DELETE", "ALL"].contains(&call.as_str()))
}

pub(super) fn request(verb: &'static str, target: &str, body: Option<&str>) -> Attempt {
    Attempt {
        verb,
        target: target.to_owned(),
        body: body.map(str::to_owned),
        headers: body
            .map(|_| ("Content-Type".to_owned(), "application/json".to_owned()))
            .into_iter()
            .collect(),
        signal: Signal::InResponse,
    }
}

/// The rows of `route_recorder.js`, each process's in a line of its own.
fn served(output: &str, root: &str, in_checkout: &dyn Fn(&str) -> bool) -> Vec<Served> {
    /// So many routes of one line are not its own.
    const OF_ONE_LINE: usize = 4;
    let mut table: Vec<Served> = Vec::new();
    let mut loose: Vec<Served> = Vec::new();
    let rows = output
        .lines()
        .filter_map(|line| serde_json::from_str::<Vec<Row>>(line).ok())
        .flatten();
    for row in rows.take(MAX_ROUTES) {
        let place = |at: &String| {
            let (file, line) = at.rsplit_once(':')?;
            let file = file.strip_prefix(root).unwrap_or(file);
            Some((file.to_owned(), line.parse().ok()?))
        };
        let route = Served {
            methods: row.m,
            path: plain_path(&jss_frontend::routes::openapi_path(&row.p)).unwrap_or_default(),
            at: row.at.iter().filter_map(place).collect(),
            handlers: row.h,
            text: row.b,
            lines: row.n,
            placed: false,
            built: false,
            mounted: row.s,
            ports: row.o,
        };
        let known = if row.s { &mut table } else { &mut loose };
        if !known.contains(&route) {
            known.push(route);
        }
    }
    // `app.use('/api', (req, res, next) => router(req, res, next))`: nothing says which router is meant,
    // so each one that nobody mounted may be below each such path.
    let mut prefixes: Vec<(String, Vec<u16>)> = table
        .iter()
        .filter(|route| !["", "/"].contains(&route.path.as_str()))
        .filter(|route| route.methods.iter().any(|method| method == "USE"))
        .map(|route| (route.path.clone(), route.ports.clone()))
        .collect();
    prefixes.dedup();
    prefixes.truncate(6);
    for route in loose.iter().filter(|route| !route.path.is_empty()) {
        table.extend(prefixes.iter().map(|(prefix, ports)| {
            Served {
                path: format!("{prefix}{}", route.path)
                    .trim_end_matches('/')
                    .to_owned(),
                ports: ports.clone(),
                ..route.clone()
            }
        }));
    }
    table.extend(loose);
    table.truncate(MAX_ROUTES);
    let mut lines: std::collections::BTreeMap<(String, u32), (bool, Vec<String>)> =
        std::collections::BTreeMap::new();
    for route in &table {
        if let Some(at) = route.at.first() {
            let line = lines
                .entry(at.clone())
                .or_insert_with(|| (in_checkout(&at.0), Vec::new()));
            if !line.1.contains(&route.path) {
                line.1.push(route.path.clone());
            }
        }
    }
    for route in &mut table {
        let line = route.at.first().and_then(|at| lines.get(at));
        route.placed = line.is_some_and(|(known, paths)| *known && paths.len() <= OF_ONE_LINE);
        route.built = line.is_some_and(|(known, _)| !known);
    }
    table
}

/// The routes of an OpenAPI or Swagger document, below the path that it says it is served at.
fn documented(text: &str) -> Vec<Served> {
    let Ok(document) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let server = document
        .pointer("/servers/0/url")
        .and_then(serde_json::Value::as_str)
        .map(|url| match url.split_once("://") {
            Some((_, rest)) => rest.find('/').map_or("", |at| &rest[at..]),
            None => url,
        });
    let base = document
        .get("basePath")
        .and_then(serde_json::Value::as_str)
        .or(server)
        .unwrap_or_default()
        .trim_end_matches('/');
    let mut table = Vec::new();
    let paths = document.get("paths").and_then(serde_json::Value::as_object);
    for (path, operations) in paths.into_iter().flatten() {
        let Some(path) = plain_path(&format!("{base}{path}")) else {
            continue;
        };
        for (method, operation) in operations.as_object().into_iter().flatten() {
            let method = method.to_ascii_uppercase();
            if parse_method(&method).is_none() || table.len() >= MAX_ROUTES {
                continue;
            }
            let name = operation
                .get("operationId")
                .and_then(serde_json::Value::as_str);
            table.push(Served {
                methods: vec![method],
                path: path.clone(),
                at: Vec::new(),
                handlers: name.map(str::to_owned).into_iter().collect(),
                text: String::new(),
                lines: 0,
                placed: false,
                built: false,
                mounted: true,
                ports: Vec::new(),
            });
        }
    }
    table
}

/// `path` when it is one that a request can have, without a slash at its end.
fn plain_path(path: &str) -> Option<String> {
    let plain = path.starts_with('/')
        && path.len() <= MAX_PATH
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/-_.~{}@:+,=%!".contains(&byte));
    let words = segments(path);
    (plain && !words.iter().any(|word| matches!(*word, "." | "..")))
        .then(|| format!("/{}", words.join("/")))
}

pub(super) fn segments(path: &str) -> Vec<&str> {
    path.split('/').filter(|word| !word.is_empty()).collect()
}

/// The names of the places in a path that a request fills in.
pub(super) fn slots(path: &str) -> Vec<String> {
    path.split('{')
        .skip(1)
        .filter_map(|rest| rest.split('}').next())
        .map(str::to_owned)
        .collect()
}

/// Whether two words of a path are the same, whatever the names of their slots.
fn same_word(one: &str, other: &str) -> bool {
    let shape = |word: &str| {
        let mut shape = String::new();
        let mut name = false;
        for c in word.chars() {
            name = c == '{' || name && c != '}';
            if !name || c == '{' {
                shape.push(c.to_ascii_lowercase());
            }
        }
        shape
    };
    shape(one) == shape(other)
}

/// Whether two paths are the same, whatever the names of their slots.
pub(super) fn alike(one: &str, other: &str) -> bool {
    let (one, other) = (segments(one), segments(other));
    one.len() == other.len() && ends_in(&one, &other)
}

fn ends_in(long: &[&str], short: &[&str]) -> bool {
    long.len() >= short.len()
        && long
            .iter()
            .rev()
            .zip(short.iter().rev())
            .all(|(one, other)| same_word(one, other))
}

/// Whether two files are the same module, one as written and the other as built:
/// `src/routes/devices.ts` and `dist/routes/devices.js`.
fn same_module(one: &str, other: &str) -> bool {
    let words = |path: &str| -> Vec<String> {
        let stem = path.rsplit_once('.').map_or(path, |(stem, _)| stem);
        segments(stem)
            .into_iter()
            .filter(|word| {
                ![
                    "src", "dist", "build", "out", "lib", "esm", "cjs", "compiled",
                ]
                .contains(word)
            })
            .map(str::to_owned)
            .collect()
    };
    words(one) == words(other)
}

fn parse_method(name: &str) -> Option<Method> {
    Some(match name {
        "GET" => Method::Get,
        "POST" => Method::Post,
        "PUT" => Method::Put,
        "PATCH" => Method::Patch,
        "DELETE" => Method::Delete,
        _ => return None,
    })
}

/// The methods that an `Allow` header names besides `sent`. Never `DELETE`: a request that only finds
/// out whether it is taken may take a whole folder with it.
fn methods_named(allowed: &str, sent: &str) -> Vec<Method> {
    let named: Vec<String> = allowed
        .split(',')
        .map(|name| name.trim().to_ascii_uppercase())
        .collect();
    ["POST", "PUT", "PATCH", "GET"]
        .into_iter()
        .filter(|name| *name != sent && named.iter().any(|named| named == name))
        .filter_map(parse_method)
        .collect()
}

impl Served {
    /// Whether the route takes a request with this method.
    pub(super) fn takes(&self, method: Method, verb: &str) -> bool {
        let has = |name: &str| self.methods.iter().any(|method| method == name);
        match method {
            Method::Use => has("USE"),
            _ => has("ANY") || has(verb),
        }
    }

    /// The method to send where the source names none (`ANY`), or another one than the route takes.
    fn other_method(&self) -> Option<Method> {
        ["GET", "POST", "PUT", "PATCH", "DELETE"]
            .into_iter()
            .find(|name| self.methods.iter().any(|method| method == name))
            .and_then(parse_method)
    }
}

/// The app's routes that may be the one meant, nearest first; `None` when it is among them as it is.
fn nearest(meant: &Meant, table: &[Served]) -> Option<Vec<Way>> {
    let own = segments(meant.path);
    let words = meant.has_words();
    let on_line = |route: &Served| match meant.at {
        Some(at) => route
            .at
            .iter()
            .any(|(file, line)| *line == at.line && *file == at.file),
        None => meant.is_read_by(route) || meant.is_named_by(route),
    };
    // Where the source shows no registration, it may stand beside the finding: an upload's storage.
    let file = meant.at.map_or(meant.file, |at| &at.file);
    let in_module = |route: &Served| {
        let registered = route.at.first();
        registered.is_some_and(|(registered, _)| same_module(registered, file))
    };
    // A table that has routes of the finding's module tells it from the others, and so does a route
    // whose own file is known.
    let known_module = table.iter().any(in_module);
    // One line may register many routes (a loop over a list of them).
    let mut on_the_line: Vec<&str> = table
        .iter()
        .filter(|route| on_line(route))
        .map(|route| route.path.as_str())
        .collect();
    on_the_line.sort_unstable();
    on_the_line.dedup();
    let some_listen = !meant.waited && table.iter().any(|route| !route.ports.is_empty());
    let mut ranked: Vec<(u8, usize, usize, Way)> = Vec::new();
    for route in table.iter().filter(|route| !route.path.is_empty()) {
        let path = segments(&route.path);
        let (line, module) = (on_line(route), in_module(route));
        let ends = ends_in(&path, &own);
        let named = !meant.function.is_empty()
            && route
                .handlers
                .iter()
                .any(|handler| handler == meant.function);
        let takes = route.takes(meant.method, meant.verb);
        // Without a registration in the source its method is a guess as well.
        let fits = takes || line && meant.at.is_none();
        let rank = match (line, module, ends, fits) {
            (true, _, true, true) => 0,
            (_, true, true, true) => 1,
            (true, _, _, true) => 2,
            (_, true, _, true) if named => 3,
            (_, _, true, true) if words && !known_module && !route.placed => 4,
            (true, _, true, _) | (_, true, true, _) => 5,
            (_, _, _, true) if named && !known_module => 6,
            (_, _, true, _) if words && !known_module && !route.placed => 7,
            _ => continue,
        };
        let port = route.ports.first().copied();
        let port = port.filter(|_| !route.ports.contains(&meant.port));
        let unheard = some_listen && route.ports.is_empty();
        if takes && port.is_none() && !unheard && alike(&route.path, meant.path) {
            if route.mounted {
                return None;
            }
            // The app is asked for it as the source has it before any other.
            continue;
        }
        let method = if takes {
            Some(meant.method)
        } else {
            route.other_method()
        };
        let Some(method) = method else { continue };
        let renamed = slots(&route.path)
            .iter()
            .rev()
            .zip(slots(meant.path).iter().rev())
            .filter(|(one, other)| one != other)
            .count();
        // `POST /` is the end of every path: only the line tells which one is meant.
        let alone = on_the_line.len() == 1;
        let likely = match rank {
            _ if !route.mounted => Likely::Perhaps,
            0 | 1 if !own.is_empty() => Likely::Surely,
            0 | 2 if alone => Likely::Surely,
            4 => Likely::Probably,
            _ => Likely::Perhaps,
        };
        // A guess deletes nothing that the source does not say the finding's route deletes.
        if !takes && method == Method::Delete && likely != Likely::Surely {
            continue;
        }
        let way = Way {
            method,
            path: route.path.clone(),
            port,
            unheard,
            likely,
        };
        ranked.push((rank, renamed, path.len(), way));
    }
    ranked.sort_by_key(|(rank, renamed, length, way)| {
        (std::cmp::Reverse(way.likely), *rank, *renamed, *length)
    });
    let mut ways: Vec<Way> = Vec::new();
    for (_, _, _, way) in ranked {
        let same = |known: &Way| {
            (known.method, &known.path, known.port) == (way.method, &way.path, way.port)
        };
        if !ways.iter().any(same) {
            ways.push(way);
        }
    }
    Some(ways)
}

/// The entry's name in the route as the app has it: slots keep their places, counted from the end.
fn rename_entry(entry: &mut Entry, before: &[String], after: &[String]) {
    if let Entry::PathParam(name) = entry
        && let Some(new) = renamed(name, before, after)
    {
        *name = new;
    }
}

fn renamed(name: &str, before: &[String], after: &[String]) -> Option<String> {
    let at = before.iter().position(|slot| slot == name)?;
    let from_end = before.len() - at;
    after.get(after.len().checked_sub(from_end)?).cloned()
}

/// `probe` sent to this route of the running app.
fn moved(probe: &Probe, method: Method, path: &str) -> Probe {
    let (before, after) = (slots(&probe.path), slots(path));
    let mut on = probe.clone();
    rename_entry(&mut on.entry, &before, &after);
    for (name, _) in &mut on.path_fillers {
        if let Some(new) = renamed(name, &before, &after) {
            *name = new;
        }
    }
    if let Some(appended) = &mut on.appended_param
        && let Some(new) = renamed(&appended.name, &before, &after)
    {
        appended.name = new;
    }
    // The other routes of the same handler are below the same prefix.
    let (own, now) = (segments(&probe.path), segments(path));
    if ends_in(&now, &own) {
        let prefix = now.get(..now.len() - own.len()).unwrap_or_default();
        for other in &mut on.alt_paths {
            if !prefix.is_empty() {
                *other = format!("/{}{other}", prefix.join("/"));
            }
        }
    }
    (on.method, on.path) = (method, path.to_owned());
    on
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// A table as the recorder writes it.
    pub(in crate::verify::sandbox) fn table(rows: &serde_json::Value) -> Vec<Served> {
        served(&rows.to_string(), "/app/", &|file| {
            !file.starts_with("dist/")
        })
    }

    fn at(file: &str, line: u32) -> jss_core::EntryLoc {
        jss_core::EntryLoc {
            file: file.to_owned(),
            line,
        }
    }

    fn meant<'a>(
        method: Method,
        path: &'a str,
        at: Option<&'a jss_core::EntryLoc>,
        function: &'a str,
    ) -> Meant<'a> {
        Meant {
            method,
            verb: method.verb(&Entry::Query("q".to_owned())),
            path,
            port: 3000,
            at,
            registers: String::new(),
            function,
            file: "",
            source: String::new(),
            marked: None,
            line: 0,
            named: Vec::new(),
            waited: false,
        }
    }

    fn paths(ways: Option<Vec<Way>>) -> Vec<(String, Likely)> {
        let ways = ways.expect("the route is not served as the source has it");
        ways.into_iter().map(|way| (way.path, way.likely)).collect()
    }

    #[test]
    fn a_row_that_is_no_plain_path_is_a_route_that_nobody_can_ask_for() {
        let row = |path: &str| serde_json::json!({"m": ["GET"], "p": path, "at": ["/app/a.js:1"], "h": [], "s": true});
        let long = format!("/{}", "a".repeat(400));
        let rows = [
            "/ok/:id(\\d+)/",
            "/files/*path",
            "/a b",
            "/a\n@@JSSPECTOR_VERIFY@@{}",
            "/../etc",
            "http://elsewhere/x",
            "/$(id)",
            &long,
        ]
        .map(row);
        let table = table(&serde_json::json!(rows));
        assert!(
            table
                .iter()
                .all(|route| route.at == [("a.js".to_owned(), 1)])
        );
        let named: Vec<&str> = table.iter().map(|route| route.path.as_str()).collect();
        assert_eq!(named, ["/ok/{id}", "/files/{path}", ""]);
        let line = at("a.js", 1);
        let ways = paths(nearest(&meant(Method::Get, "/", Some(&line), ""), &table));
        let ways: Vec<&str> = ways.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(ways, ["/ok/{id}", "/files/{path}"]);
        // What the app writes there itself is no table.
        assert!(served("[{\"m\":1}]\nnot json\n{}\n", "/app/", &|_| true).is_empty());
    }

    #[test]
    fn the_line_that_registers_a_route_tells_it_from_others_that_end_alike() {
        let table = table(&serde_json::json!([
            {"m": ["POST"], "p": "/api/users/", "at": ["/app/routes/users.js:4"], "s": true},
            {"m": ["POST"], "p": "/api/alerts/", "at": ["/app/routes/alerts.js:9"], "s": true},
            {"m": ["PUT"], "p": "/api/alerts/:alertId", "at": ["/app/routes/alerts.js:12"], "s": true},
            {"m": ["PUT"], "p": "/api/users/:id", "at": ["/app/routes/users.js:7"], "s": true},
        ]));
        let line = at("routes/alerts.js", 9);
        let ways = nearest(&meant(Method::Post, "/", Some(&line), ""), &table);
        assert_eq!(
            paths(ways).first(),
            Some(&("/api/alerts".to_owned(), Likely::Surely))
        );
        let line = at("routes/alerts.js", 12);
        let ways = nearest(&meant(Method::Put, "/{id}", Some(&line), ""), &table);
        assert_eq!(
            paths(ways),
            [("/api/alerts/{alertId}".to_owned(), Likely::Surely)]
        );
        // Without a line only a path that has words can be told.
        assert!(paths(nearest(&meant(Method::Put, "/{id}", None, ""), &table)).is_empty());
    }

    #[test]
    fn a_handler_that_no_line_names_is_known_by_its_text() {
        let handler = |field: &str| {
            format!(
                "async (req, res) => {{\n  const {{ {field} }} = req.body;\n  res.json(await find({field}));\n}}"
            )
        };
        let source = format!(
            "exports.byName = {};\n\nexports.byMail = {};\n",
            handler("name"),
            handler("mail")
        );
        let marked = handler("mail").replace(
            "find(mail)",
            "((function(){try{var g=Function('return this')();}})(),find(mail))",
        );
        let row = |path: &str, text: &str| serde_json::json!({"m": ["POST"], "p": path, "at": ["/app/routes.js:3"], "b": text, "n": 4, "s": true});
        let rows = serde_json::json!([row("/api/a", &handler("name")), row("/api/b", &marked)]);
        let found = Meant {
            source: source.clone(),
            line: 7,
            ..meant(Method::Post, "/users", None, "")
        };
        let ways = nearest(&found, &table(&rows));
        assert_eq!(paths(ways), [("/api/b".to_owned(), Likely::Surely)]);
        // A line of neither handler.
        let found = Meant { line: 5, ..found };
        assert!(paths(nearest(&found, &table(&rows))).is_empty());
        // The marker of another finding stands at the beginning of the handler.
        let early = |text: &str| {
            text.replace(
                "await find",
                ";((function(){try{var g=Function('return this')();}})(),await find",
            )
        };
        let rows = serde_json::json!([
            row("/api/a", &handler("name")),
            row("/api/b", &early(&handler("mail")))
        ]);
        let found = Meant { line: 7, ..found };
        assert!(paths(nearest(&found, &table(&rows))).is_empty());
        let marked = Some(source.replace(&handler("mail"), &early(&handler("mail"))));
        let found = Meant { marked, ..found };
        let ways = nearest(&found, &table(&rows));
        assert_eq!(paths(ways), [("/api/b".to_owned(), Likely::Surely)]);
        // An upload's storage is no handler: its route is in the same file.
        let storage = Meant {
            file: "routes.ts",
            ..meant(Method::Post, "/b", None, "")
        };
        let ways = nearest(&storage, &table(&rows));
        assert_eq!(paths(ways), [("/api/b".to_owned(), Likely::Surely)]);
    }

    #[test]
    fn a_route_that_is_served_as_the_source_has_it_is_left_alone() {
        let rows = |other: &str| {
            table(&serde_json::json!([
                {"m": ["GET"], "p": "/run", "at": ["/app/server.js:5"], "s": true},
                {"m": ["GET"], "p": "/run", "at": [other], "s": true},
                {"m": ["ANY"], "p": "/api/run", "at": ["/app/routes/run.js:3"], "s": true},
            ]))
        };
        let own = at("server.js", 5);
        assert!(nearest(&meant(Method::Get, "/run", Some(&own), ""), &rows("")).is_none());
        // The same path in another file is another route.
        let line = at("routes/run.js", 3);
        let ways = nearest(&meant(Method::Get, "/run", Some(&line), ""), &rows(""));
        assert_eq!(paths(ways), [("/api/run".to_owned(), Likely::Surely)]);
    }

    #[test]
    fn a_built_file_is_the_module_that_it_was_built_from() {
        assert!(same_module(
            "packages/api/dist/routes/a.js",
            "packages/api/src/routes/a.ts"
        ));
        assert!(!same_module("dist/routes/a.js", "src/admin/a.ts"));
        // Its lines are others, so the path has to end alike as well.
        let table = table(&serde_json::json!([
            {"m": ["GET"], "p": "/api/v1/jobs/:id", "at": ["/app/dist/routes/jobs.js:40"], "s": true},
            {"m": ["GET"], "p": "/api/v1/jobs/last", "at": ["/app/dist/routes/jobs.js:50"], "s": true},
            {"m": ["GET"], "p": "/other/jobs/:id", "at": ["/app/dist/routes/other.js:50"], "s": true},
        ]));
        let line = at("src/routes/jobs.ts", 12);
        let ways = nearest(&meant(Method::Get, "/jobs/{id}", Some(&line), ""), &table);
        assert_eq!(
            paths(ways),
            [("/api/v1/jobs/{id}".to_owned(), Likely::Surely)]
        );
    }

    #[test]
    fn a_route_whose_file_is_known_is_not_taken_for_one_of_another_file() {
        // Another app of the checkout has `/users`; this one registers its own in a file that is there.
        let of = |file: &str, count: usize| {
            let row = |at: usize| {
                let path = ["/api/users".to_owned(), format!("/api/other{at}")];
                serde_json::json!({"m": ["GET"], "p": path[at.min(1)], "at": [file], "s": true})
            };
            table(&serde_json::json!((0..count).map(row).collect::<Vec<_>>()))
        };
        let line = at("tools/admin.js", 3);
        let found = |table: &[Served]| {
            paths(nearest(
                &meant(Method::Get, "/users", Some(&line), ""),
                table,
            ))
        };
        assert!(found(&of("/app/routes/users.js:7", 1)).is_empty());
        // The line of a built file, or one that registers the routes of others, tells nothing.
        let users = || ("/api/users".to_owned(), Likely::Probably);
        assert_eq!(found(&of("/app/dist/main.js:7", 1)), [users()]);
        assert_eq!(found(&of("/app/main.js:7", 9)), [users()]);
    }

    #[test]
    fn a_route_is_nowhere_only_when_the_table_would_have_it() {
        let line = at("routes/old.js", 3);
        let missing = |registers: &str, file: &str| {
            let table = table(&serde_json::json!([
                {"m": ["GET"], "p": "/api/users", "at": ["/app/routes/users.js:7"], "s": true},
                {"m": ["GET"], "p": "", "at": [file], "s": true},
            ]));
            let found = Meant {
                registers: registers.to_owned(),
                ..meant(Method::Get, "/old", Some(&line), "")
            };
            assert!(paths(nearest(&found, &table)).is_empty());
            found.is_missing_in(&table)
        };
        let registers = "router.get('/old', (req, res) => {";
        assert!(missing(registers, "/app/routes/users.js:9"));
        // A server without a framework answers 404 for a file that is not there.
        let serves = "http.createServer((req, res) => {";
        assert!(!missing(serves, "/app/routes/users.js:9"));
        // What a build made of the source has other lines.
        assert!(!missing(registers, "/app/dist/main.js:7"));
        // It may be this one, whose path is a regular expression.
        assert!(!missing(registers, "/app/routes/old.js:3"));
    }

    #[test]
    fn a_route_of_the_apps_other_port_is_looked_for_there() {
        let ports = |ports: &[u16]| {
            table(&serde_json::json!([
                {"m": ["GET"], "p": "/api/jobs", "at": ["/app/admin.js:4"], "s": true, "o": ports},
            ]))
        };
        let line = at("admin.js", 4);
        let found = |ports_of: &[u16]| {
            nearest(
                &meant(Method::Get, "/api/jobs", Some(&line), ""),
                &ports(ports_of),
            )
        };
        assert!(found(&[3000]).is_none() && found(&[]).is_none() && found(&[8080, 3000]).is_none());
        let ways = found(&[4000]).unwrap();
        assert_eq!((ways[0].port, ways[0].likely), (Some(4000), Likely::Surely));
        // That app may listen later than the one that was found.
        let table = table(&serde_json::json!([
            {"m": ["GET"], "p": "/api/users", "at": ["/app/server.js:4"], "s": true, "o": [3000]},
            {"m": ["GET"], "p": "/api/jobs", "at": ["/app/admin.js:4"], "s": true, "o": []},
        ]));
        let mut job = meant(Method::Get, "/api/jobs", Some(&line), "");
        assert!(nearest(&job, &table).unwrap()[0].unheard);
        job.waited = true;
        assert!(nearest(&job, &table).is_none());
    }

    #[test]
    fn a_router_that_a_closure_hands_on_may_be_below_each_path_of_a_middleware() {
        let table = table(&serde_json::json!([
            {"m": ["USE"], "p": "/", "at": ["/app/server.js:2"], "h": ["json"], "s": true},
            {"m": ["USE"], "p": "/lazy", "at": ["/app/server.js:3"], "h": ["gate"], "s": true},
            {"m": ["GET"], "p": "/late", "at": ["/app/late.js:4"], "s": false},
        ]));
        let line = at("late.js", 4);
        // Nothing is sure: the app is asked for `/late` first.
        let ways = nearest(&meant(Method::Get, "/late", Some(&line), ""), &table);
        assert_eq!(paths(ways), [("/lazy/late".to_owned(), Likely::Perhaps)]);
    }

    #[test]
    fn a_guess_never_deletes() {
        let ways = |method: &str| {
            let table = table(&serde_json::json!([
                {"m": [method], "p": "/api/notes/:id", "at": ["/app/dist/main.js:9"], "s": true},
            ]));
            nearest(&meant(Method::Get, "/notes/{id}", None, ""), &table).unwrap()
        };
        assert_eq!(ways("PUT")[0].method, Method::Put);
        assert!(ways("DELETE").is_empty());
    }

    #[test]
    fn a_registration_names_its_handler_and_the_method_of_it() {
        let controller = "const find = require('./find');\n\
            const listUsers = wrap(async (req, res) => {\n  res.json(await find(req.query.q));\n});\n\
            exports.createUser = async (req, res) => {\n  const known = names.map((name) => {\n    return name;\n  });\n  if (known) {\n    res.json(req.body.name);\n  }\n};\n";
        assert_eq!(handlers_around(controller, 3, "<module>"), ["listUsers"]);
        assert_eq!(
            handlers_around(controller, 10, "<anonymous>"),
            ["known", "createUser"]
        );
        assert_eq!(handlers_around(controller, 10, "create"), ["create"]);
        let routes = "const router = Router();\n\
            router.route('/')\n  .get(auth, listUsers)\n  .post(users.createUser);\n\
            router.delete('/:id', removeUser);\n";
        let method = |line, name| registered_as(routes, line, name);
        assert_eq!(method(2, "listUsers").as_deref(), Some("GET"));
        assert_eq!(method(2, "createUser").as_deref(), Some("POST"));
        assert_eq!(method(5, "removeUser").as_deref(), Some("DELETE"));
        assert_eq!(method(2, "removeUser"), None);
        assert_eq!(method(5, "User"), None);
        let table = table(&serde_json::json!([
            {"m": ["GET"], "p": "/api/user", "at": ["/app/routes/users.js:2"], "s": true},
            {"m": ["POST"], "p": "/api/user", "at": ["/app/routes/users.js:2"], "s": true},
            {"m": ["DELETE"], "p": "/api/user/:id", "at": ["/app/routes/users.js:5"], "s": true},
        ]));
        let found = Meant {
            named: vec![("routes/users.js".to_owned(), 5, "DELETE".to_owned())],
            ..meant(Method::Post, "/userController", None, "")
        };
        let ways = nearest(&found, &table).unwrap();
        assert_eq!(ways[0].method, Method::Delete);
        assert_eq!(
            paths(Some(ways)),
            [("/api/user/{id}".to_owned(), Likely::Surely)]
        );
    }

    #[test]
    fn a_document_gives_the_routes_below_the_path_that_it_is_served_at() {
        let document = serde_json::json!({
            "servers": [{"url": "https://example.com/shop/"}],
            "paths": {
                "/orders/{id}": {"parameters": [], "patch": {"operationId": "change"}},
                "/orders/{id} && run": {"get": {}},
            },
        });
        let table = documented(&document.to_string());
        assert_eq!(table.len(), 1, "{table:?}");
        let ways = nearest(&meant(Method::Patch, "/orders/{order}", None, ""), &table);
        assert_eq!(
            paths(ways),
            [("/shop/orders/{id}".to_owned(), Likely::Probably)]
        );
        assert!(documented("<html>").is_empty() && documented("{}").is_empty());
    }

    #[test]
    fn a_method_that_deletes_is_never_tried() {
        let methods = methods_named("DELETE, put, GET,HEAD", "GET");
        assert_eq!(methods, [Method::Put]);
        assert!(methods_named("DELETE", "GET").is_empty());
    }

    #[test]
    fn a_probe_that_moves_keeps_its_input_and_the_value_under_attack() {
        let mut probe = Probe::call(
            Method::Get,
            "/{file}/{part}".to_owned(),
            Entry::PathParam("file".to_owned()),
            jss_core::VulnClass::PathTraversal,
        );
        probe.path_fillers = vec![("part".to_owned(), "first".to_owned())];
        probe.alt_paths = vec!["/other".to_owned()];
        let on = moved(&probe, Method::Post, "/api/{user}/docs/{name}/{page}");
        assert_eq!(on.entry, Entry::PathParam("name".to_owned()));
        assert_eq!(on.path_fillers, [("page".to_owned(), "first".to_owned())]);
        assert_eq!(on.alt_paths, ["/api/{user}/docs/other"]);
        assert_eq!(on.class, probe.class);
    }
}

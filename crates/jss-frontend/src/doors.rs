//! The ways into the code: every entry with the function that it runs, what the middlewares in front
//! of it have done to the request, and which entry reaches a finding.

use std::collections::{BTreeMap, BTreeSet};

use jss_core::ir::{CallGraph, FunctionId, Module, Settled, Used};
use jss_core::{Auth, EntryLoc, Finding, InputLoc, VulnClass};

use crate::declared::Parts;
use crate::routes::Route;

/// An entry and a function that it runs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Door {
    // Weakest authentication first: a function reached from a public route and from an admin
    // route is reachable without logging in.
    pub auth: Auth,
    pub label: String,
    pub function: FunctionId,
    pub at: EntryLoc,
    /// What the middlewares in front have done to the request.
    settled: Settled,
    /// The parts of the request that hold no field but those a schema declares here.
    declared: Parts,
}

impl Door {
    /// Whether what `finding` needs of the client is no longer the client's here, because a middleware
    /// writes it (`req.body.userId = token.id`) or checks it.
    pub fn settles(&self, finding: &Finding) -> bool {
        let inputs = &finding.source.inputs;
        // An operator of a query is an object.
        let text_will_do = finding.class == VulnClass::NosqlInjection;
        // Written as a whole, such a part sets nothing that the route does not mean to.
        let whole_will_do = finding.class == VulnClass::MassAssignment;
        !inputs.is_empty()
            && inputs.iter().all(|input| {
                holds(&self.settled.fields, input)
                    || text_will_do && holds(&self.settled.texts, input)
                    || whole_will_do && input.path.is_empty() && self.declared.contains(input.part)
            })
    }
}

/// Whether one of `fields` is `input`, or what it is a part of.
fn holds(fields: &BTreeSet<String>, input: &InputLoc) -> bool {
    fields.iter().any(|field| {
        let mut names = field.split('.');
        let mut path = input.path.iter();
        names.next() == Some(input.part)
            && names.all(|name| path.next().is_some_and(|step| step == name))
    })
}

/// The functions that `route` runs one after the other: its middlewares, then its handler.
fn runs(route: &Route) -> impl Iterator<Item = (&String, Auth)> {
    let before = route.handler_refs.iter();
    before
        .map(|(handler, auth)| (handler, *auth))
        .chain(std::iter::once((&route.handler_ref, route.auth)))
}

/// Every route's functions as doors. `closed` is what the check in front of a registration's
/// handler closes (see [`crate::declared::closed`]).
pub fn entries(
    routes: &[Route],
    by_file: &BTreeMap<&str, &Module>,
    closed: &BTreeMap<(String, u32, String), Parts>,
) -> Vec<Door> {
    let mut doors = Vec::new();
    for route in routes {
        let (file, line) = registered(route);
        let label = format!("{} {}", route.method, route.path);
        let mut settled = in_front(route, by_file);
        let behind_the_check = closed.get(&(file.clone(), line, route.method.clone()));
        for (at, (handler, auth)) in runs(route).enumerate() {
            // The handler runs last; what stands before the check reads the request as sent.
            let declared = behind_the_check
                .filter(|_| at == route.handler_refs.len())
                .cloned()
                .unwrap_or_default();
            let function = jss_core::ir::resolve_reference(by_file, &route.file, handler);
            if let Some(function) = &function {
                doors.push(Door {
                    auth,
                    label: label.clone(),
                    function: function.clone(),
                    at: EntryLoc {
                        file: file.clone(),
                        line,
                    },
                    settled: settled.clone(),
                    declared,
                });
            }
            pass(&mut settled, function.as_ref(), by_file);
        }
    }
    doors
}

/// Where `route` is registered: the helper's own call for one that a helper registers.
fn registered(route: &Route) -> (&String, u32) {
    match &route.at {
        Some((file, line)) => (file, *line),
        None => (&route.file, route.line),
    }
}

/// What the middlewares of the router leave of the request: `router.use(signedIn)` above the route.
fn in_front(route: &Route, by_file: &BTreeMap<&str, &Module>) -> Settled {
    let mut settled = Settled::default();
    let (file, line) = registered(route);
    let (Some(module), Some((router, path))) = (by_file.get(file.as_str()), &route.on) else {
        return settled;
    };
    let covers = |prefix: &str| {
        let rest = path.strip_prefix(prefix.trim_end_matches('/'));
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    let above = |used: &&Used| used.line < line && used.on.0 == *router && covers(&used.on.1);
    for handler in module
        .used
        .iter()
        .filter(above)
        .flat_map(|used| &used.handlers)
    {
        let function = jss_core::ir::resolve_reference(by_file, file, handler);
        pass(&mut settled, function.as_ref(), by_file);
    }
    settled
}

/// What is settled once `function` has run too. One that is not ours can have made the request anew:
/// `upload.single('file')` reads a body from what the client sent.
fn pass(settled: &mut Settled, function: Option<&FunctionId>, by_file: &BTreeMap<&str, &Module>) {
    let Some((file, name)) = function else {
        *settled = Settled::default();
        return;
    };
    let functions = by_file.get(file.as_str()).map(|module| &module.functions);
    let mut functions = functions.into_iter().flatten();
    if let Some(function) = functions.find(|function| function.name == *name) {
        settled.and(&function.settles);
    }
}

/// The ways in, and which of them reaches each function.
pub struct Doors<'a> {
    modules: &'a [Module],
    graph: &'a CallGraph,
    doors: Vec<Door>,
    reached: BTreeMap<FunctionId, usize>,
    /// For a request-sourced finding, prefer the route that actually forwards the request object
    /// into the function reading it. A route whose call graph reaches the function only by passing a
    /// freshly constructed object (a background job rebuilding `{ query, body }`) does not deliver the
    /// attacker's `req.query.<field>` there, so it is not a genuine HTTP entry; fall back to plain
    /// reachability when no route forwards a request (nothing is lost that was linked before).
    forwarding: BTreeMap<FunctionId, usize>,
}

impl<'a> Doors<'a> {
    pub fn of(modules: &'a [Module], graph: &'a CallGraph, mut doors: Vec<Door>) -> Self {
        doors.sort();
        let roots: Vec<FunctionId> = doors.iter().map(|door| door.function.clone()).collect();
        Self {
            reached: jss_core::ir::reachable(graph, &roots),
            forwarding: jss_core::ir::reachable_forwarding(modules, &roots),
            modules,
            graph,
            doors,
        }
    }

    /// The doors that do not settle what `finding` is about, by their numbers.
    pub fn open_to(&self, finding: &Finding) -> Vec<usize> {
        (0..self.doors.len())
            .filter(|&at| {
                self.doors
                    .get(at)
                    .is_some_and(|door| !door.settles(finding))
            })
            .collect()
    }

    pub fn only(&self, numbers: &[usize]) -> Self {
        let doors = numbers.iter().filter_map(|&at| self.doors.get(at));
        Self::of(self.modules, self.graph, doors.cloned().collect())
    }

    pub fn reaching(&self, function: &FunctionId) -> Option<&Door> {
        self.doors.get(*self.reached.get(function)?)
    }

    /// The entry that `finding` belongs to.
    pub fn to(&self, finding: &Finding) -> Option<&Door> {
        // The function of a token's finding is the one that checks it, not the one that signs.
        let of_the_check = finding.sink.file.as_ref();
        let of_the_check = of_the_check.filter(|_| finding.class == VulnClass::JwtForgery);
        let file = of_the_check.unwrap_or(&finding.file);
        let id = (file.clone(), finding.function.clone());
        let index = if finding.source.kind == "http" {
            self.forwarding.get(&id).or_else(|| self.reached.get(&id))
        } else {
            self.reached.get(&id)
        };
        // One handler for `GET` and `POST`: a value of the body comes with the one that has one.
        let of_body = finding.source.inputs.first();
        let of_body = of_body.is_some_and(|input| input.part == "body");
        let index = match finding.class {
            VulnClass::JwtForgery => self.plainest(*index?),
            _ => self.by_method(*index?, of_body),
        };
        self.doors.get(index)
    }

    /// Of the entries with the handler of `index` the one that shows best whether a token is taken: a
    /// `GET` of a path without parameters, which changes nothing and needs nothing to be there.
    fn plainest(&self, index: usize) -> usize {
        let function = self.doors.get(index).map(|door| &door.function);
        let same = self.doors.iter().enumerate();
        same.filter(|(_, door)| Some(&door.function) == function)
            .min_by_key(|(at, door)| {
                let label = &door.label;
                let changes = !label.starts_with("GET ");
                (changes, label.ends_with(" /"), label.contains('{'), *at)
            })
            .map_or(index, |(at, _)| at)
    }

    /// The entry `index`, or another one of the same handler, asking for the same login, whose method
    /// suits the value better: one that sends a body for a field of it, else a `GET` of the same path
    /// before a `DELETE`.
    fn by_method(&self, index: usize, of_body: bool) -> usize {
        let order: &[&str] = match of_body {
            true => &["POST", "PUT", "PATCH", "ANY", "ALL", "USE", "DELETE", "GET"],
            false => &["GET", "ANY", "ALL", "USE", "POST", "PUT", "PATCH", "DELETE"],
        };
        let parts = |at: usize| {
            let door = self.doors.get(at)?;
            let (method, path) = door.label.split_once(' ')?;
            let rank = order.iter().position(|known| *known == method)?;
            Some((rank, path, door.auth, &door.function))
        };
        let Some((_, path, auth, function)) = parts(index) else {
            return index;
        };
        let others = (0..self.doors.len()).filter_map(|at| {
            let (rank, other, needs, of) = parts(at)?;
            let suits = needs == auth && of == function && (of_body || other == path);
            suits.then_some((rank, other != path, at))
        });
        others.min().map_or(index, |(_, _, at)| at)
    }
}

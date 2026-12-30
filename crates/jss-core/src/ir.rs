//! JSSpector's owned intermediate representation: what each module says, lifetime-free and
//! independent of the parser.
//!
//! `jss-frontend` lowers every parsed file to a [`Module`]: its imports (resolved to files of the
//! scan root), exports, functions (parameters, calls with classified arguments, and the flows its
//! summaries found: parameter to sink, parameter to return value), entry points and router mounts.
//! Everything after lowering works on this IR: the cross-file linker ([`link`]) builds the call
//! graph from it, and the entry-point inventory is computed from it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Serialize;

use crate::finding::{Auth, Severity, VulnClass};

/// One source file, lowered.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Module {
    /// Root-relative path.
    pub file: String,
    pub imports: Vec<Import>,
    /// Export name (`default` for `module.exports =` / `export default`) to local name.
    pub exports: BTreeMap<String, String>,
    pub functions: Vec<Function>,
    /// Entry points registered here, before mount prefixes.
    pub entries: Vec<Entry>,
    /// Routers mounted under a prefix here.
    pub mounts: Vec<Mount>,
    /// What the routers of this file run in front of their routes, from the top down.
    #[serde(skip)]
    pub used: Vec<Used>,
    /// Files re-exported from here (`export * from './x'`).
    pub reexports: Vec<String>,
    /// Classes declared here with the classes and interfaces they extend or implement.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<ClassDecl>,
    /// Properties assigned an instance of one of our classes here (`config.database = new
    /// DatabaseController(..)`): (property, (defining file, class)).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<(String, (String, String))>,
    /// Constants and exports made by a call of one of our functions, with that function as it is
    /// written here: `exports.all = factory.getAll('notes')` is `all`, `factory.getAll`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub made: BTreeMap<String, String>,
    /// Instances of our classes that calls here hand to functions of other files.
    #[serde(skip)]
    pub handed: Vec<Handed>,
    /// What names here stand for because a caller hands it in: name -> (file, class). Filled by
    /// [`settle`].
    #[serde(skip)]
    pub instances: BTreeMap<String, (String, String)>,
}

/// `routes({ notes })` with `const notes = new Notes()`: what `notes` is in the called function.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Handed {
    /// The file of the called function (or class), and its export there.
    pub file: String,
    pub export: String,
    /// The argument's position, and the property of it that holds the instance.
    pub position: usize,
    pub field: Option<String>,
    /// Where the class is declared, and its name there.
    pub class: (String, String),
}

/// Gives each called function the names of the instances that are handed to it. A name that gets
/// two classes is left out.
pub fn settle(modules: &mut [Module]) {
    let handed: Vec<Handed> = modules.iter().flat_map(|m| m.handed.clone()).collect();
    let index: BTreeMap<String, usize> = modules
        .iter()
        .enumerate()
        .map(|(at, module)| (module.file.clone(), at))
        .collect();
    let mut names: BTreeMap<(usize, String), Option<(String, String)>> = BTreeMap::new();
    for given in handed {
        let Some((at, module)) = index
            .get(&given.file)
            .and_then(|&at| Some((at, modules.get(at)?)))
        else {
            continue;
        };
        let local = module.exports.get(&given.export).unwrap_or(&given.export);
        let constructor = format!("{local}.constructor");
        let name = given.field.or_else(|| {
            let mut functions = module.functions.iter();
            let called = functions.find(|f| f.name == *local || f.name == constructor)?;
            called.params.get(given.position).cloned()
        });
        let Some(name) = name.filter(|name| !name.is_empty()) else {
            continue;
        };
        names
            .entry((at, name))
            .and_modify(|known| {
                if known.as_ref() != Some(&given.class) {
                    *known = None;
                }
            })
            .or_insert(Some(given.class));
    }
    for ((at, name), class) in names {
        if let (Some(module), Some(class)) = (modules.get_mut(at), class) {
            module.instances.insert(name, class);
        }
    }
}

/// A class and its bases (`extends`, `implements`), each as (defining file, name there).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ClassDecl {
    pub name: String,
    pub bases: Vec<(String, String)>,
}

/// `import x from './y'` / `const x = require('./y')`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Import {
    pub local: String,
    pub specifier: String,
    /// The export bound (`None`: the whole module).
    pub export: Option<String>,
    /// The file of the scan root it resolves to.
    pub resolved: Option<String>,
}

/// A named function (or method, `Class.method`; or route handler, `GET /path`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct Function {
    pub name: String,
    pub line: u32,
    pub params: Vec<String>,
    pub calls: Vec<Call>,
    pub flows: Vec<Flow>,
    /// The local variable the function returns, when it returns one (`return router`).
    pub returns_local: Option<String>,
    /// It returns a request handler that is written in it, and walked as a part of it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub makes_handler: bool,
    /// What it has done to the request wherever it calls `next()`.
    #[serde(skip)]
    pub settles: Settled,
}

/// Stands among the middlewares of an entry for one that nobody can name.
pub const UNNAMED: &str = "<unnamed>";

/// `router.use('/mine', signedIn, limits)`: what runs in front of the routes that are registered below.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Used {
    /// The router, and the path from there.
    pub on: (String, String),
    pub handlers: Vec<String>,
    pub line: u32,
}

/// The fields of a request (`body.userId`) that whoever runs next need not doubt.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Settled {
    /// The server's own (`req.body.userId = token.id`), or checked.
    pub fields: BTreeSet<String>,
    /// A text, never an object (`if (typeof req.body.email !== 'string') return`).
    pub texts: BTreeSet<String>,
}

impl Settled {
    /// This is what was there when one `next()` ran: what holds is what held at each.
    pub fn at_another(&mut self, other: &Self) {
        self.fields.retain(|field| other.fields.contains(field));
        self.texts.retain(|field| other.texts.contains(field));
    }

    pub fn and(&mut self, other: &Self) {
        self.fields.extend(other.fields.iter().cloned());
        self.texts.extend(other.texts.iter().cloned());
    }
}

/// A call made by a function.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Call {
    /// The callee as written: `db.query`, `svc.find`, `exec`.
    pub callee: String,
    pub line: u32,
    pub args: Vec<Value>,
}

/// What a call argument is, as far as one file tells.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case", tag = "kind", content = "value")]
pub enum Value {
    Literal(String),
    /// The calling function's parameter at this index.
    Param(usize),
    /// Attacker-controlled data of this source kind.
    Source(String),
    Other,
}

/// What a parameter reaches: a sink, or the function's return value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Flow {
    pub param: usize,
    /// The parameter's field, when the function destructures it.
    pub field: Option<String>,
    pub to: FlowTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum FlowTarget {
    Sink {
        class: VulnClass,
        severity: Severity,
        api: String,
        /// File and line of the sink (it may be in another module).
        file: String,
        line: u32,
    },
    Return,
}

/// An entry point as registered (mount prefixes are applied by the inventory).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Entry {
    pub receiver: Option<String>,
    /// The file that declares `receiver`, when it is another file's router.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver_file: Option<String>,
    pub method: String,
    pub path: String,
    pub handler: String,
    /// Named middleware that runs before the final handler, with the authentication already in
    /// force when that middleware begins. These are reachable from the same entry without
    /// becoming duplicate routes in the inventory.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub handlers: Vec<EntryHandler>,
    pub line: u32,
    /// Where a helper's own `router.get(...)` call is, when the route is registered through
    /// one (`line` is then the call to the helper): file and line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<(String, u32)>,
    pub auth: Auth,
    pub kind: String,
    pub inputs: Vec<(String, String)>,
    /// For an inline handler walked as part of its enclosing function (`handler` names that
    /// function), the handler's first and last lines: the entry reaches the findings there only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lines: Option<(u32, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct EntryHandler {
    pub handler: String,
    pub auth: Auth,
}

/// `router.use('/prefix', child)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Mount {
    pub receiver: Option<String>,
    pub prefix: String,
    pub target: Option<String>,
    pub target_file: Option<String>,
    /// The export of `target_file` that is mounted (`require('./api').router`); its default
    /// export when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_export: Option<String>,
    /// Authentication middleware applied at the mount.
    pub auth: Auth,
    /// Line of the registration call, so a middleware-factory mount recovered as an entry locates
    /// at the `app.use(...)` site.
    #[serde(default)]
    pub line: u32,
}

/// A function, by module and name.
pub type FunctionId = (String, String);

/// The call graph across modules: caller -> callees, resolved through imports.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CallGraph {
    pub edges: BTreeMap<String, BTreeSet<String>>,
    /// Calls that resolved to a function of another module.
    pub cross_module: usize,
    /// Calls to a relative import whose target function was not found.
    pub unresolved: usize,
}

/// Links modules: resolves each call to a function of the same module or, through a resolved
/// import, of another one.
pub fn link(modules: &[Module]) -> CallGraph {
    let by_file: BTreeMap<&str, &Module> = modules.iter().map(|m| (m.file.as_str(), m)).collect();
    let mut graph = CallGraph::default();
    for module in modules {
        let local: BTreeSet<&str> = module.functions.iter().map(|f| f.name.as_str()).collect();
        let imports: BTreeMap<&str, &Import> = module
            .imports
            .iter()
            .map(|i| (i.local.as_str(), i))
            .collect();
        for function in &module.functions {
            for call in &function.calls {
                let target = resolve_call(&call.callee, &local, &imports, &by_file, &module.file);
                let caller = format!("{}#{}", module.file, function.name);
                match target {
                    Some((file, name)) => {
                        if file != module.file {
                            graph.cross_module += 1;
                        }
                        graph
                            .edges
                            .entry(caller)
                            .or_default()
                            .insert(format!("{file}#{name}"));
                    }
                    None => {
                        let head = call.callee.split('.').next().unwrap_or("");
                        if imports.get(head).is_some_and(|i| i.resolved.is_some()) {
                            graph.unresolved += 1;
                        }
                    }
                }
            }
        }
    }
    graph
}

/// The function `reference` (as written in `file`: `list`, `ctrl.list`, `Users.find`) names,
/// in that module or, through its imports, another.
pub fn resolve_reference(
    modules: &BTreeMap<&str, &Module>,
    file: &str,
    reference: &str,
) -> Option<FunctionId> {
    // A handler written in another file (a route a helper registers inline).
    if let Some(found) = elsewhere(reference, modules) {
        return Some(found);
    }
    let module = modules.get(file)?;
    let local: BTreeSet<&str> = module.functions.iter().map(|f| f.name.as_str()).collect();
    let imports: BTreeMap<&str, &Import> = module
        .imports
        .iter()
        .map(|i| (i.local.as_str(), i))
        .collect();
    resolve_call(reference, &local, &imports, modules, file)
        .or_else(|| resolve_conventional_namespace(modules, reference))
}

/// Resolve a namespaced controller loaded through a dynamic directory barrel. Applications often
/// populate an object at runtime (`ctrl[filename] = new require(filename)`) and register handlers as
/// `ctrl.Douban.delete`; no static import edge exists, but the class method and its same-named file
/// make the target unambiguous.
fn resolve_conventional_namespace(
    modules: &BTreeMap<&str, &Module>,
    reference: &str,
) -> Option<FunctionId> {
    let mut parts = reference.rsplit('.');
    let method = parts.next()?;
    let namespace = parts.next()?;
    if method.is_empty() || namespace.is_empty() || parts.next().is_none() {
        return None;
    }
    let function = format!("{namespace}.{method}");
    let mut candidates = modules.values().filter(|module| {
        Path::new(&module.file)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .is_some_and(|stem| stem == namespace)
            && module.functions.iter().any(|item| item.name == function)
    });
    let candidate = candidates.next()?;
    candidates
        .next()
        .is_none()
        .then(|| (candidate.file.clone(), function))
}

/// Functions reachable from `roots` through the call graph, each with the index of the first
/// root, in the order given, that reaches it: pass the roots in order of preference (the
/// weakest authentication first, so a helper reached from any public route counts as public).
pub fn reachable(graph: &CallGraph, roots: &[FunctionId]) -> BTreeMap<FunctionId, usize> {
    let mut seen: BTreeMap<FunctionId, usize> = BTreeMap::new();
    for (index, root) in roots.iter().enumerate() {
        let mut stack: Vec<FunctionId> = vec![root.clone()];
        while let Some(id) = stack.pop() {
            if seen.contains_key(&id) || seen.len() > 200_000 {
                continue;
            }
            seen.insert(id.clone(), index);
            if let Some(callees) = graph.edges.get(&format!("{}#{}", id.0, id.1)) {
                for callee in callees {
                    if let Some((file, name)) = callee.split_once('#') {
                        stack.push((file.to_owned(), name.to_owned()));
                    }
                }
            }
        }
    }
    seen
}

/// Like [`reachable`], but only follows a call that forwards an attacker-controlled request value
/// into the callee: an argument that is a source (`Value::Source`, the request object or a value
/// derived from it) or a parameter the caller itself received as a request-bearing argument
/// (`Value::Param` of a request-bearing index). Each reached function carries the index of the
/// first root, in order, that forwards a request to it.
///
/// This attributes an HTTP-sourced finding to the route that actually delivers the request object
/// to the function reading it, not merely any route whose call graph happens to reach that
/// function. A background job that rebuilds a synthetic `{ query, body }` object and passes it to
/// the same helper (`helper({ query: { tenant }, body })`) passes a freshly constructed object
/// (`Value::Other`), not the request, so it is not treated as a request entry — the attacker never
/// controls that helper's `req.query.<field>` on the job path.
pub fn reachable_forwarding(
    modules: &[Module],
    roots: &[FunctionId],
) -> BTreeMap<FunctionId, usize> {
    let by_file: BTreeMap<&str, &Module> = modules.iter().map(|m| (m.file.as_str(), m)).collect();
    // caller -> each resolved callee with the arguments the call passes.
    let mut calls: BTreeMap<FunctionId, Vec<(FunctionId, Vec<Value>)>> = BTreeMap::new();
    for module in modules {
        let local: BTreeSet<&str> = module.functions.iter().map(|f| f.name.as_str()).collect();
        let imports: BTreeMap<&str, &Import> = module
            .imports
            .iter()
            .map(|i| (i.local.as_str(), i))
            .collect();
        for function in &module.functions {
            let key = (module.file.clone(), function.name.clone());
            for call in &function.calls {
                if let Some(target) =
                    resolve_call(&call.callee, &local, &imports, &by_file, &module.file)
                {
                    calls
                        .entry(key.clone())
                        .or_default()
                        .push((target, call.args.clone()));
                }
            }
        }
    }
    let mut seen: BTreeMap<FunctionId, usize> = BTreeMap::new();
    for (index, root) in roots.iter().enumerate() {
        // A route handler receives the request/context as its first parameter.
        let mut stack: Vec<(FunctionId, BTreeSet<usize>)> =
            vec![(root.clone(), BTreeSet::from([0]))];
        let mut visited: BTreeSet<(FunctionId, Vec<usize>)> = BTreeSet::new();
        while let Some((id, req_params)) = stack.pop() {
            let visit_key = (id.clone(), req_params.iter().copied().collect::<Vec<_>>());
            if !visited.insert(visit_key) || visited.len() > 200_000 {
                continue;
            }
            seen.entry(id.clone()).or_insert(index);
            let Some(callees) = calls.get(&id) else {
                continue;
            };
            for (callee, args) in callees {
                let forwarded: BTreeSet<usize> = args
                    .iter()
                    .enumerate()
                    .filter_map(|(j, arg)| {
                        let carries = match arg {
                            Value::Source(_) => true,
                            Value::Param(i) => req_params.contains(i),
                            Value::Literal(_) | Value::Other => false,
                        };
                        carries.then_some(j)
                    })
                    .collect();
                if !forwarded.is_empty() {
                    stack.push((callee.clone(), forwarded));
                }
            }
        }
    }
    seen
}

/// How an export table names a namespace export: `users` -> `<namespace>:src/api/users.js`
/// (`exports.users = require('./users')`, `export * as users from './users'`).
pub const NAMESPACE: &str = "<namespace>:";

/// How an export table names a class member declared in another file (`module.exports = {
/// getRegistry: Registry.getInstance }`): `<at>:file#Registry.getInstance`.
pub const ELSEWHERE: &str = "<at>:";

/// The function an export-table value names when it points into another file.
fn elsewhere(value: &str, by_file: &BTreeMap<&str, &Module>) -> Option<FunctionId> {
    let (file, name) = value.strip_prefix(ELSEWHERE)?.split_once('#')?;
    by_file
        .get(file)?
        .functions
        .iter()
        .any(|f| f.name == name)
        .then(|| (file.to_owned(), name.to_owned()))
}

/// The handler that the constant `name` of `module` holds, when a call has made it: a part of the
/// called function (`const all = factory.getAll('notes')`), or the function that it returns by name.
fn made(
    name: &str,
    module: &Module,
    by_file: &BTreeMap<&str, &Module>,
    depth: usize,
) -> Option<FunctionId> {
    let maker = module.made.get(name)?;
    let local: BTreeSet<&str> = module.functions.iter().map(|f| f.name.as_str()).collect();
    let imports: BTreeMap<&str, &Import> = module
        .imports
        .iter()
        .map(|i| (i.local.as_str(), i))
        .collect();
    let (file, function) = resolve_in(maker, &local, &imports, by_file, &module.file, depth + 1)?;
    let functions = &by_file.get(file.as_str())?.functions;
    let maker = functions.iter().find(|f| f.name == function)?;
    if maker.makes_handler {
        return Some((file, function));
    }
    let returned = maker.returns_local.as_ref()?;
    functions
        .iter()
        .any(|f| f.name == *returned)
        .then(|| (file, returned.clone()))
}

fn resolve_call(
    callee: &str,
    local: &BTreeSet<&str>,
    imports: &BTreeMap<&str, &Import>,
    by_file: &BTreeMap<&str, &Module>,
    file: &str,
) -> Option<FunctionId> {
    resolve_in(callee, local, imports, by_file, file, 0)
}

/// Resolves `callee` in one module, following imports, export names, namespace re-exports
/// (`import * as watch from './watch'; export { watch }`) and barrels (`export * from`).
fn resolve_in(
    callee: &str,
    local: &BTreeSet<&str>,
    imports: &BTreeMap<&str, &Import>,
    by_file: &BTreeMap<&str, &Module>,
    file: &str,
    depth: usize,
) -> Option<FunctionId> {
    if local.contains(callee) {
        return Some((file.to_owned(), callee.to_owned()));
    }
    if depth > 6 {
        return None;
    }
    if let Some(module) = by_file.get(file)
        && let Some(found) = made(callee, module, by_file, depth)
    {
        return Some(found);
    }
    let (head, rest) = match callee.split_once('.') {
        Some((head, rest)) => (head, Some(rest)),
        None => (callee, None),
    };
    // `notes.finish(req)`, `this.notes.finish(req)` where a caller hands in what `notes` is.
    if !imports.contains_key(head)
        && let Some((holder, method)) = callee.rsplit_once('.')
        && let Some(name) = holder.rsplit('.').next()
        && let Some((declared, class)) = by_file.get(file).and_then(|m| m.instances.get(name))
        && let Some(module) = by_file.get(declared.as_str())
        && let name = format!("{class}.{method}")
        && module.functions.iter().any(|f| f.name == name)
    {
        return Some((declared.clone(), name));
    }
    let Some(import) = imports.get(head) else {
        // Neither defined nor imported here: a barrel's `export * from './x'` may re-export it
        // (followed through every level of barrels).
        return by_file.get(file)?.reexports.iter().find_map(|barrel| {
            let module = by_file.get(barrel.as_str())?;
            let names: BTreeSet<&str> = module.functions.iter().map(|f| f.name.as_str()).collect();
            let imports: BTreeMap<&str, &Import> = module
                .imports
                .iter()
                .map(|i| (i.local.as_str(), i))
                .collect();
            resolve_in(callee, &names, &imports, by_file, barrel, depth + 1)
        });
    };
    let target_file = import.resolved.as_deref()?;
    let target = by_file.get(target_file)?;
    let exported = |name: &str| {
        target
            .exports
            .get(name)
            .cloned()
            .unwrap_or_else(|| name.to_owned())
    };
    // `import { find } ...; find()`, `import svc ...; svc.find()`, `import { Users } ...; Users.find()`.
    let candidates: Vec<String> = match (import.export.as_deref(), rest) {
        (Some(export), None) => vec![exported(export)],
        // The last candidate: a method of the object a factory export returns
        // (`export const controller = () => ({ get() {} })`) is the function `get`.
        (Some(export), Some(method)) => vec![
            format!("{export}.{method}"),
            format!("{}.{method}", exported(export)),
            method.to_owned(),
        ],
        (None, Some(method)) => {
            let mut names = vec![method.to_owned()];
            if let Some(default) = target.exports.get("default") {
                names.push(format!("{default}.{method}"));
            }
            if let Some(name) = target.exports.get(method) {
                names.push(name.clone());
            }
            // `api.notes.list` with `exports.notes = { list: async (req, res) => ... }`.
            if let Some((object, member)) = method.split_once('.')
                && target.exports.contains_key(object)
            {
                names.push(member.to_owned());
            }
            names
        }
        (None, None) => target.exports.get("default").cloned().into_iter().collect(),
    };
    if let Some(name) = candidates
        .iter()
        .find(|name| target.functions.iter().any(|f| f.name == **name))
    {
        return Some((target_file.to_owned(), name.clone()));
    }
    if let Some(found) = candidates.iter().find_map(|name| elsewhere(name, by_file)) {
        return Some(found);
    }
    let handler = |name: &String| made(name, target, by_file, depth);
    if let Some(found) = candidates.iter().find_map(handler) {
        return Some(found);
    }
    // Not defined there: follow what the target itself imports or re-exports.
    let target_local: BTreeSet<&str> = target.functions.iter().map(|f| f.name.as_str()).collect();
    let target_imports: BTreeMap<&str, &Import> = target
        .imports
        .iter()
        .map(|i| (i.local.as_str(), i))
        .collect();
    let follow = match (import.export.as_deref(), rest) {
        (Some(export), None) => Some(exported(export)),
        (Some(export), Some(more)) => Some(format!("{}.{more}", exported(export))),
        (None, Some(more)) => {
            let (segment, remaining) = match more.split_once('.') {
                Some((segment, remaining)) => (segment, Some(remaining)),
                None => (more, None),
            };
            // `reports.cashReport.document` with `exports.cashReport = require('./cashReport')`:
            // `document` of that file.
            if let (Some(namespace), Some(remaining)) =
                (exported(segment).strip_prefix(NAMESPACE), remaining)
                && let Some(module) = by_file.get(namespace)
            {
                let names: BTreeSet<&str> =
                    module.functions.iter().map(|f| f.name.as_str()).collect();
                let imports: BTreeMap<&str, &Import> = module
                    .imports
                    .iter()
                    .map(|i| (i.local.as_str(), i))
                    .collect();
                let local = module
                    .exports
                    .get(remaining)
                    .cloned()
                    .unwrap_or_else(|| remaining.to_owned());
                return resolve_in(&local, &names, &imports, by_file, namespace, depth + 1);
            }
            Some(match remaining {
                Some(remaining) => format!("{}.{remaining}", exported(segment)),
                None => exported(segment),
            })
        }
        (None, None) => None,
    };
    if let Some(next) = &follow
        && let Some(found) = resolve_in(
            next,
            &target_local,
            &target_imports,
            by_file,
            target_file,
            depth + 1,
        )
    {
        return Some(found);
    }
    // Barrels: `export * from './x'`.
    let wanted = follow.or_else(|| candidates.first().cloned())?;
    target.reexports.iter().find_map(|barrel| {
        let module = by_file.get(barrel.as_str())?;
        let names: BTreeSet<&str> = module.functions.iter().map(|f| f.name.as_str()).collect();
        let imports: BTreeMap<&str, &Import> = module
            .imports
            .iter()
            .map(|i| (i.local.as_str(), i))
            .collect();
        resolve_in(&wanted, &names, &imports, by_file, barrel, depth + 1)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn function(name: &str, calls: &[&str]) -> Function {
        Function {
            name: name.to_owned(),
            calls: calls
                .iter()
                .map(|c| Call {
                    callee: (*c).to_owned(),
                    line: 1,
                    args: vec![Value::Source("http".to_owned())],
                })
                .collect(),
            ..Function::default()
        }
    }

    #[test]
    fn calls_link_through_imports_and_exports() {
        let routes = Module {
            file: "routes.js".to_owned(),
            imports: vec![Import {
                local: "svc".to_owned(),
                specifier: "./svc".to_owned(),
                export: None,
                resolved: Some("svc.js".to_owned()),
            }],
            functions: vec![
                function("GET /x", &["svc.find", "helper", "svc.missing"]),
                function("helper", &[]),
            ],
            ..Module::default()
        };
        let svc = Module {
            file: "svc.js".to_owned(),
            exports: BTreeMap::from([("find".to_owned(), "find".to_owned())]),
            functions: vec![function("find", &[])],
            ..Module::default()
        };
        let graph = link(&[routes, svc]);
        let callees = graph.edges.get("routes.js#GET /x").unwrap();
        assert!(callees.contains("svc.js#find"));
        assert!(callees.contains("routes.js#helper"));
        assert_eq!(graph.cross_module, 1);
        assert_eq!(graph.unresolved, 1);
    }

    #[test]
    fn references_follow_namespace_re_exports() {
        let app = Module {
            file: "app.js".to_owned(),
            imports: vec![Import {
                local: "api".to_owned(),
                specifier: "./api".to_owned(),
                export: None,
                resolved: Some("api/index.js".to_owned()),
            }],
            ..Module::default()
        };
        let index = Module {
            file: "api/index.js".to_owned(),
            imports: vec![Import {
                local: "watch".to_owned(),
                specifier: "./api.watch".to_owned(),
                export: None,
                resolved: Some("api/api.watch.js".to_owned()),
            }],
            exports: BTreeMap::from([("watch".to_owned(), "watch".to_owned())]),
            ..Module::default()
        };
        let watch = Module {
            file: "api/api.watch.js".to_owned(),
            exports: BTreeMap::from([("readFile".to_owned(), "readFile".to_owned())]),
            functions: vec![function("readFile", &[])],
            ..Module::default()
        };
        let modules = [app, index, watch];
        let by_file: BTreeMap<&str, &Module> =
            modules.iter().map(|m| (m.file.as_str(), m)).collect();
        assert_eq!(
            resolve_reference(&by_file, "app.js", "api.watch.readFile"),
            Some(("api/api.watch.js".to_owned(), "readFile".to_owned()))
        );
    }

    #[test]
    fn references_resolve_unique_dynamically_loaded_controller_namespaces() {
        let routes = Module {
            file: "routes.js".to_owned(),
            imports: vec![Import {
                local: "ctrl".to_owned(),
                specifier: "./controller".to_owned(),
                export: None,
                resolved: Some("controller/index.js".to_owned()),
            }],
            ..Module::default()
        };
        let index = Module {
            file: "controller/index.js".to_owned(),
            ..Module::default()
        };
        let controller = Module {
            file: "controller/Douban.js".to_owned(),
            functions: vec![function("Douban.delete", &[])],
            ..Module::default()
        };
        let modules = [routes, index, controller];
        let by_file: BTreeMap<&str, &Module> = modules
            .iter()
            .map(|module| (module.file.as_str(), module))
            .collect();

        assert_eq!(
            resolve_reference(&by_file, "routes.js", "ctrl.Douban.delete"),
            Some((
                "controller/Douban.js".to_owned(),
                "Douban.delete".to_owned()
            ))
        );
        assert_eq!(
            resolve_reference(&by_file, "routes.js", "ctrl.Douban.missing"),
            None
        );
    }

    #[test]
    fn references_follow_commonjs_namespace_exports_and_members_elsewhere() {
        // `const reports = require('./reports')` with `exports.cash = require('./cash')` in the
        // index: `reports.cash.document` is `document` of `reports/cash/index.js`, dots in the
        // path notwithstanding.
        let routes = Module {
            file: "config/routes.js".to_owned(),
            imports: vec![Import {
                local: "reports".to_owned(),
                specifier: "../reports".to_owned(),
                export: None,
                resolved: Some("reports/index.js".to_owned()),
            }],
            ..Module::default()
        };
        let index = Module {
            file: "reports/index.js".to_owned(),
            exports: BTreeMap::from([
                (
                    "cash".to_owned(),
                    format!("{NAMESPACE}reports/cash/index.js"),
                ),
                (
                    "registry".to_owned(),
                    format!("{ELSEWHERE}reports/registry.js#Registry.getInstance"),
                ),
            ]),
            ..Module::default()
        };
        let cash = Module {
            file: "reports/cash/index.js".to_owned(),
            exports: BTreeMap::from([("document".to_owned(), "document".to_owned())]),
            functions: vec![function("document", &[])],
            ..Module::default()
        };
        let registry = Module {
            file: "reports/registry.js".to_owned(),
            functions: vec![function("Registry.getInstance", &[])],
            ..Module::default()
        };
        let modules = [routes, index, cash, registry];
        let by_file: BTreeMap<&str, &Module> =
            modules.iter().map(|m| (m.file.as_str(), m)).collect();
        assert_eq!(
            resolve_reference(&by_file, "config/routes.js", "reports.cash.document"),
            Some(("reports/cash/index.js".to_owned(), "document".to_owned()))
        );
        assert_eq!(
            resolve_reference(&by_file, "config/routes.js", "reports.registry"),
            Some((
                "reports/registry.js".to_owned(),
                "Registry.getInstance".to_owned()
            ))
        );
    }
}

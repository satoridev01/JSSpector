//! The base that the client of a sink puts before each address, as an axios instance does.

use super::modules::Modules;
use super::recipe_runtime::call_arguments;
use super::sink_binding::{
    expression_end, expression_range, is_code_offset, line_col_offset, open_brackets, takes,
};
use jss_core::{FileClass, SinkLoc, SourceKind};
use jss_frontend::modules::module_bindings;
use std::collections::BTreeSet;
use std::path::Path;

/// The base of a client, by the name of its option.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Base {
    Own(String),
    /// One that the file of the sink gives, and not clearly to another client.
    Doubtful(&'static str),
}

/// The base that the client of `sink`, a call in `file`, has: one in the options of the call, one
/// where the client is made, in this file or in the one it comes from, or one for all clients of
/// its package. `read` gives a file as it was scanned.
pub(super) fn client_base(
    root: &Path,
    file: &str,
    sink: &SinkLoc,
    read: &dyn Fn(&str) -> Option<String>,
) -> Option<Base> {
    if !sink.api.starts_with("http-client") {
        return None;
    }
    let source = read(file)?;
    let at = line_col_offset(&source, sink.line, sink.col)?;
    let call = expression_range(&source, at, &sink.api);
    // `axios.create({ baseURL }).get(url)` is more than one call.
    let end = call.map_or_else(|| expression_end(&source, at), |(_, end)| Some(end));
    let call = source.get(at..end?)?;
    if let Some((_, option)) = given(call).next() {
        return Some(Base::Own(option.to_owned()));
    }
    let project = Project {
        root,
        modules: Modules::new(root, jss_core::files_below(root), read),
    };
    // `api.get`, `this.client.get`, `clients.web.get`, and `axios` alone.
    let callee = call.split(['(', '<']).next()?;
    let client = callee.rsplit_once('.').map_or(callee, |(client, _)| client);
    let mut known = false;
    for path in [client].into_iter().chain(options(call)) {
        match project.base_behind(file, &source, path, at) {
            Made::With(option, place) if place == file => {
                return Some(Base::Own(option.to_owned()));
            }
            Made::With(option, place) => return Some(Base::Own(format!("{option} in {place}"))),
            Made::Without => known |= path == client,
            Made::Unknown => {}
        }
    }
    let client = client.rsplit('.').next().unwrap_or_default();
    let packages = module_bindings(file, &source).into_iter();
    let packages = packages.filter(|import| project.modules.file(file, &import.module).is_none());
    let packages = packages.map(|import| import.local).collect::<Vec<_>>();
    let doubtful = given(&source).find(|(at, _)| match owner(&source, *at) {
        // One for all clients of a package, when nobody knows which package this one is of.
        Some((owner, _)) => !known && packages.iter().any(|package| package == owner),
        None => !is_of_one_call(&source, *at, client, known),
    });
    doubtful.map(|(_, option)| Base::Doubtful(option))
}

/// The names that the options of a call take over: `cms` of `api.get(url, { ...cms })`.
fn options(call: &str) -> impl Iterator<Item = &str> {
    let open = call.find('(');
    let arguments = open.and_then(|open| call_arguments(call, open));
    let arguments = arguments.unwrap_or_default().into_iter().enumerate();
    let parts = arguments.flat_map(|(index, argument)| {
        let argument = call.get(argument).unwrap_or_default();
        let is_object = argument.starts_with('{');
        let spread = argument.split("...").skip(1);
        let spread = spread.filter_map(|part| part.split([',', '}']).next());
        // The first one is the address.
        let whole = (index > 0 && !is_object).then_some(argument);
        spread.filter(move |_| is_object).chain(whole)
    });
    let paths = parts.flat_map(|part| part.split(|ch| !is_word(ch) && !".?!".contains(ch)));
    paths.filter(|path| path.starts_with(is_word))
}

/// What the code that makes a client says of its base.
enum Made {
    /// The option and the file that give it.
    With(&'static str, String),
    Without,
    /// Nobody can tell where the client comes from.
    Unknown,
}

struct Project<'a> {
    root: &'a Path,
    modules: Modules<'a>,
}

impl Project<'_> {
    /// The base behind `path`, as `file` names a client or its options at a place of its `source`.
    fn base_behind(&self, file: &str, source: &str, path: &str, at: usize) -> Made {
        let mut parts = path.split('.').map(|part| part.trim_matches(['?', '!']));
        let (first, last) = (parts.next().unwrap_or_default(), parts.next_back());
        let of_a_file = last.and_then(|last| {
            let bindings = module_bindings(file, source);
            let import = bindings.iter().find(|import| import.local == first)?;
            Some((
                self.modules.file(file, &import.module)?,
                last.to_owned(),
                usize::MAX,
            ))
        });
        let here = || (file.to_owned(), last.unwrap_or(first).to_owned(), at);
        self.base_of(of_a_file.unwrap_or_else(here))
    }

    /// The base of the client which a file knows by a name, at a place in it. The code that makes
    /// the client may name another one, or a function.
    fn base_of(&self, client: (String, String, usize)) -> Made {
        let mut open = vec![client];
        let mut seen = BTreeSet::new();
        let mut made = Made::Unknown;
        while let Some(client) = open.pop() {
            if !seen.insert(client.clone()) {
                continue;
            }
            let (file, name, at) = client;
            let Some(source) = (self.modules.read)(&file) else {
                continue;
            };
            if let Some(option) = given_to(&source, &[&name]) {
                return Made::With(option, file);
            }
            let bindings = module_bindings(&file, &source);
            if let Some(import) = bindings.into_iter().find(|import| import.local == name) {
                if let Some(other) = self.modules.file(&file, &import.module) {
                    let whole = ["default", "exports"].map(str::to_owned).to_vec();
                    let names = import.export.map_or(whole, |name| vec![name]).into_iter();
                    open.extend(names.map(|name| (other.clone(), name, usize::MAX)));
                } else if let Some((option, other)) = self.base_of_all(&import.module, &file) {
                    return Made::With(option, other);
                } else {
                    made = Made::Without;
                }
                continue;
            }
            // The last one above it: another function may have its own client with this name.
            let places = words(&source, &name).collect::<Vec<_>>();
            let (above, below): (Vec<_>, Vec<_>) = places.into_iter().partition(|word| *word < at);
            let mut places = above.into_iter().rev().chain(below);
            let code = places.find_map(|at| Some((at, code_of(&source, at, &name)?)));
            if let Some((at, code)) = code {
                if let Some((_, option)) = given(code).next() {
                    return Made::With(option, file);
                }
                open.extend(names(code).map(|name| (file.clone(), name.to_owned(), at)));
            }
        }
        made
    }

    /// The option and the file that give a base to all clients of the package `module`, in a
    /// program that has `file` too.
    fn base_of_all(&self, module: &str, file: &str) -> Option<(&'static str, String)> {
        let package = |file: &str| {
            let mut folders = Path::new(file).ancestors().skip(1);
            let has_manifest =
                |folder: &&Path| self.root.join(folder).join("package.json").is_file();
            folders.find(has_manifest).map(Path::to_owned)
        };
        let required = ['\'', '"'].map(|quote| format!("require({quote}{module}{quote})"));
        let gives = |other: &str| {
            let source = (self.modules.read)(other).filter(|source| source.contains("baseURL"))?;
            let bindings = module_bindings(other, &source);
            let own = bindings.iter().filter(|import| import.module == module);
            let names = own.map(|import| import.local.as_str());
            let names = names.chain(required.iter().map(String::as_str));
            given_to(&source, &names.collect::<Vec<_>>())
        };
        let mut files = self.modules.files.iter().filter(|other| {
            SourceKind::from_path(Path::new(other)).is_some()
                && jss_core::classify::classify_path(other) == FileClass::Source
        });
        files.find_map(|other| {
            let option = gives(other).filter(|_| package(other) == package(file))?;
            let together = self.modules.reaches(file, other) || self.modules.reaches(other, file);
            together.then(|| (option, other.clone()))
        })
    }
}

fn is_word(ch: char) -> bool {
    ch.is_alphanumeric() || "_$".contains(ch)
}

/// Where `name` stands as a whole word in `source`.
fn words<'a>(source: &'a str, name: &'a str) -> impl Iterator<Item = usize> + 'a {
    let places = source.match_indices(name).map(|(at, _)| at);
    places.filter(move |at| {
        let before = source.get(..*at).unwrap_or_default();
        let behind = source.get(at + name.len()..).unwrap_or_default();
        !name.is_empty() && !before.ends_with(is_word) && !behind.starts_with(is_word)
    })
}

/// Where `code` gives a base to something, and the name of the option: `{ baseURL: API }`,
/// `{ baseURL }`, `config.baseURL = API`, `axios.defaults['baseURL'] = API`.
fn given(code: &str) -> impl Iterator<Item = (usize, &'static str)> {
    let names = ["baseURL", "prefixUrl"].into_iter();
    let places = names.flat_map(|name| words(code, name).map(move |at| (at, name)));
    places.filter(|(at, name)| {
        let word = *at..at + name.len();
        let before = code.get(..word.start).unwrap_or_default();
        let behind = code.get(word.end..).unwrap_or_default();
        let plain = before.trim_end_matches(['\'', '"']);
        let behind = behind.trim_start_matches(['\'', '"', ']']).trim_start();
        let given = if plain.ends_with(['.', '[']) {
            let value = behind.trim_start_matches(['?', '|', '&']);
            value.starts_with('=') && !behind.starts_with("==")
        } else {
            let line = plain.rsplit('\n').next().unwrap_or_default().trim();
            let kind = behind.strip_prefix(':').map(str::trim_start);
            let kind = kind.and_then(|kind| kind.split(|ch| !is_word(ch)).next());
            // A key, and neither the value of another one nor a member of a type.
            (line.is_empty() || line.ends_with(['{', ',', '/']))
                && behind.starts_with([':', ',', '}'])
                && kind != Some("string")
                && open_brackets(before)
                    .next()
                    .is_some_and(|(open, ch)| ch == '{' && !takes(code, open, word))
        };
        given && is_code_offset(code, plain.len())
    })
}

/// The client whose requests all get the base that `source` gives at `at`, and how it gets it:
/// `api.defaults.baseURL = API`, `Object.assign(api.defaults, { baseURL: API })`,
/// `api.interceptors.request.use((config) => { config.baseURL = API; … })`.
fn owner(source: &str, at: usize) -> Option<(&str, &'static str)> {
    let before = source.get(..at)?;
    let defaults = |code: &'_ str| code.trim_end().strip_suffix(".defaults").map(str::len);
    let member = before.trim_end_matches(['.', '[', '\'', '"']);
    let mut calls = open_brackets(before).filter(|(_, ch)| *ch == '(');
    let of_a_call = |(open, _): (usize, char)| {
        let first = before.get(open + 1..)?.split(',').next()?;
        if let Some(end) = defaults(first) {
            return Some((open + 1 + end, "defaults.baseURL"));
        }
        let name = name_of_a_call(before.get(..open)?);
        let (client, _) = name.split_once(".interceptors.")?;
        Some((open - name.len() + client.len(), "baseURL"))
    };
    let all = defaults(member).map(|end| (end, "defaults.baseURL"));
    let (end, option) = all.or_else(|| calls.find_map(of_a_call))?;
    let client = before.get(..end)?;
    let name = client.rsplit(|ch| !is_word(ch)).next()?;
    if !name.is_empty() {
        return Some((name, option));
    }
    let required = client.get(client.rfind("require(")?..)?;
    (required.find(')') == Some(required.len() - 1)).then_some((required, option))
}

/// The option that gives a base to all requests of a client with one of these `names`.
fn given_to(source: &str, names: &[&str]) -> Option<&'static str> {
    let own = |client: &str| names.contains(&client);
    let mut direct = given(source).filter_map(|(at, _)| owner(source, at));
    let interceptors = words(source, "interceptors").filter(|at| is_code_offset(source, *at));
    let mut interceptors = interceptors.filter_map(|at| {
        let client = source.get(..at)?.strip_suffix('.')?;
        let client = client.rsplit(|ch| !is_word(ch)).next()?;
        // `api.interceptors.request.use(withBase)`
        let (_, given_function) = source.get(at..)?.split_once('(')?;
        let name = given_function.split(|ch| !is_word(ch)).next()?;
        let code = words(source, name).find_map(|at| code_of(source, at, name))?;
        Some((client, given(code).next()?.1))
    });
    let found = direct.find(|(client, _)| own(client));
    let found = found.or_else(|| interceptors.find(|(client, _)| own(client)));
    found.map(|(_, option)| option)
}

/// The name before the bracket of a call at the end of `code`: `axios.create`.
fn name_of_a_call(code: &str) -> &str {
    let before = code.trim_end_matches(|ch| is_word(ch) || ".?!".contains(ch));
    code.get(before.len()..).unwrap_or_default()
}

/// Whether the base that `source` gives at `at` is an option of a client that is made there or of
/// one request: `axios.create({ baseURL: API })`, `axios.get('/news', { baseURL: API })`. The first
/// says nothing where nobody is `known` to have made `client`.
fn is_of_one_call(source: &str, at: usize, client: &str, known: bool) -> bool {
    const REQUESTS: &[&str] = &["get", "post", "put", "patch", "delete", "head", "request"];
    let before = source.get(..at).unwrap_or_default();
    let call = open_brackets(before).find(|(_, ch)| *ch == '(');
    let Some((code, options)) = call.and_then(|(open, _)| before.split_at_checked(open)) else {
        return false;
    };
    let name = name_of_a_call(code);
    let method = name.rsplit('.').next().unwrap_or_default();
    let is_new = code.trim_end_matches(name).trim_end().ends_with("new");
    let makes = is_new
        || ["create", "extend"]
            .iter()
            .any(|word| method.starts_with(word));
    let asks = name == client || method != name && REQUESTS.contains(&method);
    let direct = !options.contains("=>") && !options.contains("function");
    direct && (makes && known || asks)
}

/// The code that makes `name`, which stands at `at`: its value, or the function or class itself.
fn code_of<'a>(source: &'a str, at: usize, name: &str) -> Option<&'a str> {
    let before = source.get(..at)?.trim_end();
    let behind = source.get(at + name.len()..)?;
    let declared = ["function", "class", "export"]
        .iter()
        .any(|word| before.ends_with(word));
    let of_another = before.ends_with('.')
        && !["this.", "exports."]
            .iter()
            .any(|own| before.ends_with(own))
        && name != "exports";
    let (kind, value) = behind.split_once('=').unwrap_or((behind, ""));
    let kind = kind.trim();
    let typed = kind.starts_with(':') && !kind.contains([',', ')', ';', '\n']);
    let start = if declared {
        behind
    } else if (kind.is_empty() || typed) && !value.is_empty() && !value.starts_with(['=', '>']) {
        value
    } else if before.ends_with(['{', ',']) {
        behind.trim_start().strip_prefix(':')?
    } else {
        return None;
    };
    let start = source.len() - start.trim_start().len();
    let code = source.get(start..expression_end(source, start)?)?;
    (!of_another && is_code_offset(source, at)).then_some(code)
}

/// The names that may make a client in `code`: `makeClient()`, `axios.create(options)`,
/// `{ ...options }`. The body of a function names more, and an object has more than one client.
fn names(code: &str) -> impl Iterator<Item = &str> {
    let whole = !code.contains("=>") && !code.contains("function");
    let mut end = 0;
    code.split(|ch| !is_word(ch)).filter_map(move |name| {
        let at = end;
        end += name.len();
        let behind = code.get(end..)?;
        end += behind.chars().next().map_or(0, char::len_utf8);
        let spread = code.get(..at)?.ends_with("...");
        let member = code.get(..at)?.ends_with('.') || code.starts_with('{');
        let part = behind.starts_with('.')
            && ![".create(", ".extend("]
                .iter()
                .any(|call| behind.starts_with(call));
        let counts = whole && !name.is_empty() && (spread || !member) && !part;
        (counts && is_code_offset(code, at)).then_some(name)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIRED: &str = "const axios = require('axios');\n";

    /// The base of the client that is called at `>>` in `source`, a file of `routes`.
    fn base(source: &str, others: &[(&str, &str)]) -> Option<String> {
        match found(source, others) {
            Some(Base::Own(base)) => Some(base),
            Some(Base::Doubtful(option)) => panic!("{option}? {source}"),
            None => None,
        }
    }

    fn found(source: &str, others: &[(&str, &str)]) -> Option<Base> {
        let dir = tempfile::tempdir().unwrap();
        let (before, behind) = source.split_once(">>").unwrap();
        let source = format!("{before}{behind}");
        let file = ("routes/a.js", source.as_str());
        for (path, text) in others.iter().chain(&[file, ("package.json", "{}")]) {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let line = before.rsplit('\n').next().unwrap();
        let sink = SinkLoc {
            file: None,
            api: "http-client.get".to_owned(),
            arg: "url".to_owned(),
            line: before.matches('\n').count() as u32 + 1,
            col: line.len() as u32 + 1,
        };
        let read = |file: &str| std::fs::read_to_string(dir.path().join(file)).ok();
        client_base(dir.path(), file.0, &sink, &read)
    }

    #[test]
    fn a_base_counts_when_it_is_the_one_of_the_client_in_the_sink() {
        for source in [
            "const api = axios.create({ baseURL: API });\n>>api.get(url);",
            "const api = axios.create({\n  // The CMS.\n  baseURL,\n});\n>>api.get(url);",
            "const api: Api = axios.create({ baseURL: API });\n>>api.get<Page>(url);",
            ">>axios.get(url, { baseURL: API });",
            ">>axios.create({ baseURL: API }).get(url);",
            "const options = { baseURL: API };\nconst api = axios.create(options);\n>>api.get(url);",
            "class Cms {\n  constructor() { this.http = axios.create({ baseURL: API }); }\n  page(url) { return >>this.http.get(url); }\n}",
            "const clients = { web: axios, cms: axios.create({ baseURL: API }) };\n>>clients.cms.get(url);",
            "async function client() {\n  return axios.create({ baseURL: API });\n}\nasync function page() {\n  const api = await client();\n  >>api.get(url);\n}",
            "let api;\nconst page = (url) => >>api.get(url);\napi = axios.create({ baseURL: API });",
            // In the options of the call.
            "const cms = { baseURL: API, timeout: 1 };\n>>axios.get(url, { ...cms, responseType: 'text' });",
            "const cms = { 'baseURL': API };\n>>axios.get(url, cms);",
            "const web = { baseURL: API };\nconst cms = { ...web, timeout: 1 };\n>>axios.get(url, Object.assign({}, cms));",
            "const all = { cms: { baseURL: API } };\n>>axios.post(url, page, { ...all.cms });",
            "const options = (more) => ({ baseURL: API, ...more });\n>>axios.get(url, options({ timeout: 1 }));",
            "function cms(options = { baseURL: API }) {\n  return axios.create(options);\n}\n>>cms().get(url);",
            "const cms = (options = { baseURL: API }) => axios.create(options);\n>>cms().get(url);",
            "axios.interceptors.request.use((config) => {\n  config.baseURL = API;\n  return config;\n});\n>>axios.get(url);",
            "axios.interceptors.request.use((config) => ({ ...config, baseURL: API }));\n>>axios.get(url);",
            "axios.interceptors.request.use(withBase);\nfunction withBase(config) {\n  config.baseURL = API;\n  return config;\n}\n>>axios.get(url);",
            "const api = axios.create();\napi.interceptors.request.use(function (config) {\n  if (!config.baseURL) { config.baseURL = API; }\n  return config;\n});\n>>api.get(url);",
        ] {
            let source = format!("{REQUIRED}{source}\n");
            assert_eq!(base(&source, &[]).as_deref(), Some("baseURL"), "{source}");
        }
        let got = "const cms = got.extend({ prefixUrl: API });\nconst api = cms.extend({ retry: 1 });\n>>api.get(url);\n";
        assert_eq!(base(got, &[]).as_deref(), Some("prefixUrl"));
        for source in [
            "axios.defaults.baseURL = API;\n>>axios.get(url);\n",
            "axios.defaults.baseURL = API;\nconst api = axios.create({ timeout: 1 });\n>>api.get(url);\n",
            "const api = axios.create();\napi.defaults.baseURL = API;\n>>api.get(url);\n",
            "Object.assign(axios.defaults, { baseURL: API, timeout: 1 });\n>>axios.get(url);\n",
            "axios.defaults['baseURL'] = API;\n>>axios.get(url);\n",
            "axios.defaults.baseURL ??= API;\n>>axios.get(url);\n",
        ] {
            let found = base(&format!("{REQUIRED}{source}"), &[]);
            assert_eq!(found.as_deref(), Some("defaults.baseURL"), "{source}");
        }
        assert_eq!(base(">>fetch(url);\n", &[]), None);
    }

    #[test]
    fn a_base_of_another_client_a_comment_or_a_text_does_not_count() {
        for source in [
            "const cms = axios.create({ baseURL: API });\n>>axios.get(url);",
            "const cms = axios.create({ baseURL: API });\nconst api = axios.create({ timeout: 1 });\n>>api.get(url);",
            "const news = () => {\n  const api = axios.create({ baseURL: API });\n};\nconst page = () => {\n  const api = axios.create();\n  >>api.get(url);\n};",
            "const clients = { web: axios, cms: axios.create({ baseURL: API }) };\n>>clients.web.get(url);",
            "// axios.defaults.baseURL = API;\nconst help = 'axios.defaults.baseURL = API';\n>>axios.get(url);",
            "const api = axios.create({ timeout: 1 /* no baseURL: API */ });\n>>api.get(url);",
            "cms.defaults.baseURL = API;\nif (axios.defaults.baseURL == API) stop();\n>>axios.get(url);",
            "const baseURL = req.query.url;\n>>axios.get(baseURL, { timeout: 1 });",
            "const { baseURL } = require('../config');\nconst cms = new Cms({ baseURL });\n>>axios.get(url);",
            "import { baseURL } from '../config';\nconst cms = createCms({ url: baseURL, baseURL });\n>>axios.get(url);",
            "const client = ({ baseURL, timeout }) => axios.create({ baseURL });\n>>axios.get(url);",
            "const baseURL = API;\nexport { baseURL };\n>>axios.get(url);",
            "const news = () => axios.get('/news', { baseURL: API });\n>>axios.get(url);",
            "const news = () => axios({ url: '/news', baseURL: API });\n>>axios.get(url);",
            "const got = require('got');\naxios.defaults.baseURL = API;\n>>got.get(url);",
            "const cms = axios.create();\nObject.assign(cms.defaults, { baseURL: API });\ncms.interceptors.request.use((config) => { config.baseURL = API; return config; });\n>>axios.get(url);",
            "type Options = { baseURL: string; timeout: number };\n>>axios.get(url);",
            "log(baseURL, { api: baseURL, old: config.baseURL });\n>>axios.get(url, { ...more });",
        ] {
            let source = format!("{REQUIRED}{source}\n");
            assert_eq!(base(&source, &[]), None, "{source}");
        }
    }

    #[test]
    fn a_base_in_the_file_of_the_sink_counts_unless_it_is_clearly_of_another_client() {
        for source in [
            "const { defaults } = axios;\ndefaults.baseURL = API;\n>>axios.get(url);",
            "const page = { baseURL: API };\n>>axios.get(url);",
            "setup({ baseURL: API });\n>>axios.get(url);",
            "axios.defaults = { ...axios.defaults, baseURL: API };\n>>axios.get(url);",
            "clients().defaults.baseURL = API;\n>>axios.get(url);",
            // Nobody knows what this client is.
            "axios.defaults.baseURL = API;\nconst page = (api) => >>api.get(url);",
            "clients.set('cms', axios.create({ baseURL: API }));\nconst page = (api) => >>api.get(url);",
            "clients.set('cms', axios.create({ baseURL: API }));\nconst page = (api) => >>api.get(url, { ...axios });",
        ] {
            let source = format!("{REQUIRED}{source}\n");
            let doubtful = Some(Base::Doubtful("baseURL"));
            assert_eq!(found(&source, &[]), doubtful, "{source}");
        }
        // The one of another file has to be sure.
        let setup = "module.exports = { baseURL: API };\n";
        let source = format!("{REQUIRED}require('../setup');\n>>axios.get(url);\n");
        assert_eq!(found(&source, &[("setup.js", setup)]), None);
    }

    #[test]
    fn a_client_of_another_file_has_the_base_that_it_gets_there() {
        let whole = "const api = require('../lib/api');\n>>api.get(url);\n";
        let named = "const { api } = require('../lib/api');\n>>api.get(url);\n";
        let of_all = "import * as clients from '../lib/api.js';\n>>clients.api.get(url);\n";
        let made = "const { makeClient } = require('../lib/api');\nconst api = makeClient();\n>>api.get(url);\n";
        let with = |client: &str| format!("{REQUIRED}{client}\n");
        for (source, client) in [
            (whole, "module.exports = axios.create({ baseURL: API });"),
            (
                whole,
                "const api = axios.create({ baseURL: API });\nmodule.exports = api;",
            ),
            (
                whole,
                "const api = axios.create({ baseURL: API });\nexport default api;",
            ),
            (
                named,
                "const api = axios.create({ baseURL: API });\nmodule.exports = { api };",
            ),
            (named, "exports.api = axios.create({ baseURL: API });"),
            (
                named,
                "module.exports = {\n  api: axios.create({ baseURL: API }),\n};",
            ),
            (of_all, "export const api = axios.create({ baseURL: API });"),
            (
                made,
                "const makeClient = () => axios.create({ baseURL: API });\nmodule.exports = { makeClient };",
            ),
        ] {
            let found = base(source, &[("lib/api.js", &with(client))]);
            assert_eq!(
                found.as_deref(),
                Some("baseURL in lib/api.js"),
                "{source}{client}"
            );
        }
        let options = "const { cms } = require('../lib/api');\n>>axios.get(url, { ...cms });\n";
        let client = with("exports.cms = { baseURL: API };");
        let found = base(&with(options), &[("lib/api.js", &client)]);
        assert_eq!(found.as_deref(), Some("baseURL in lib/api.js"));
        // Another one of that file, and a file with this name that is not imported.
        let two = "const api = axios.create();\nconst cms = axios.create({ baseURL: API });\nmodule.exports = { api, cms };";
        for source in [named, of_all] {
            assert_eq!(
                base(source, &[("lib/api.js", &with(two))]),
                None,
                "{source}"
            );
        }
        let one = with("module.exports = axios.create({ baseURL: API });");
        assert_eq!(base(whole, &[("api.js", &one)]), None);
        // What the file only passes on.
        let passed = "module.exports = require('./cms');\nconst { api } = require('./cms');\n";
        let found = base(
            named,
            &[
                ("lib/api.js", passed),
                (
                    "lib/cms.js",
                    &with("exports.api = axios.create({ baseURL: API });"),
                ),
            ],
        );
        assert_eq!(found.as_deref(), Some("baseURL in lib/cms.js"));
    }

    #[test]
    fn a_base_for_all_clients_counts_when_the_program_sets_it() {
        let sets = format!("{REQUIRED}axios.defaults.baseURL = API;\n");
        let alone = "require('axios').defaults.baseURL = API;\n";
        let page = format!("{REQUIRED}require('../setup');\n>>axios.get(url);\n");
        let plain = format!("{REQUIRED}>>axios.get(url);\n");
        let expected = Some("defaults.baseURL in setup.js".to_owned());
        for setup in [sets.as_str(), alone] {
            assert_eq!(base(&page, &[("setup.js", setup)]), expected);
        }
        let changes = "axios.interceptors.request.use((config) => ({ ...config, baseURL: API }));";
        let changes = format!("{REQUIRED}{changes}\n");
        let found = base(&page, &[("setup.js", &changes)]);
        assert_eq!(found.as_deref(), Some("baseURL in setup.js"));
        let named = "const withBase = (config) => ({ ...config, baseURL: API });";
        for (client, expected) in [
            ("axios", Some("baseURL in setup.js")),
            ("cms", None),
            ("// axios", None),
        ] {
            let uses = format!("{client}.interceptors.request.use(withBase, failed);");
            let changes = format!("{REQUIRED}const cms = axios.create();\n{named}\n{uses}\n");
            let found = base(&page, &[("setup.js", &changes)]);
            assert_eq!(found.as_deref(), expected, "{client}");
        }
        // Through one more file, and in the one that starts the program.
        let through = [
            ("setup.js", sets.as_str()),
            ("lib/http.js", "import '../setup';\n"),
        ];
        let page = format!("{REQUIRED}require('../lib/http');\n>>axios.get(url);\n");
        assert_eq!(base(&page, &through), expected);
        let main = format!("{sets}app.use(require('./routes/a'));\n");
        assert_eq!(base(&plain, &[("setup.js", &main)]), expected);
        // The one of the browser, of a test, of another package, and one that nobody loads.
        for file in ["client/main.js", "setup.js", "test/setup.js"] {
            assert_eq!(base(&plain, &[(file, &sets)]), None, "{file}");
        }
        let page = format!("{REQUIRED}require('../shared/setup');\n>>axios.get(url);\n");
        let shared = ("shared/setup.js", sets.as_str());
        assert!(base(&page, &[shared]).is_some());
        assert_eq!(base(&page, &[shared, ("shared/package.json", "{}")]), None);
        // A comment, and another package.
        let other = "const axios = require('axios-like');\naxios.defaults.baseURL = API;\n";
        for setup in ["// axios.defaults.baseURL = API;\n", other] {
            let page = format!("{REQUIRED}require('../setup');\n>>axios.get(url);\n");
            assert_eq!(base(&page, &[("setup.js", setup)]), None, "{setup}");
        }
    }
}

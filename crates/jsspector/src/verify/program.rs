//! How a new test starts the program itself. Many projects are one file that listens as soon as it is
//! loaded and exports nothing, so that a test has nothing to import. It runs the program as a process
//! of its own on a free port, waits until it listens, and ends it when the cases are over, also when
//! one of them fails. An MCP server that listens nowhere is spoken to by its stdin and stdout.
//!
//! What JSSpector knows of its own start of the app comes in as a [`Launch`]. Only what another
//! computer has too goes into the test: no name of the sandbox, no setting that is a secret, and no
//! database.

use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use super::code_style::literal;
use super::sandbox::normalize_rel;

/// How JSSpector started the app.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Launch {
    /// The folder that it ran in, from the root of the project.
    pub folder: PathBuf,
    /// The program and its arguments.
    pub command: Vec<String>,
    /// Where it listened. An MCP server over stdio does not.
    pub port: Option<u16>,
    /// Whether that is where JSSpector asked it to listen, with `PORT`.
    pub asked: bool,
    /// The settings that JSSpector made up for it.
    pub settings: Vec<Setting>,
    /// The services that ran beside it, by their names for people: `MongoDB`.
    pub services: Vec<String>,
    /// The names of the settings that told it where they are.
    pub variables: Vec<String>,
}

/// A setting that no file of the project has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub name: String,
    pub value: String,
    /// The value is an empty folder.
    pub folder: bool,
    /// The app did not start without it. The others are keys of services, which its code only reads.
    pub needed: bool,
}

/// Where a program listens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Port {
    /// The name of the setting that tells it.
    Setting(String),
    /// It is written in the code.
    Fixed(u16),
    /// Nowhere: it speaks over its stdin and stdout.
    None,
}

/// The app does not listen, or has ended, before the first case. No check of a test says that.
pub const NOT_STARTED: &str = "the app does not start";

/// The most seconds that a test waits for that.
const START: u32 = 30;

/// What a test runs to have the app.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Program {
    /// The folder that it runs in, from the root of the project.
    pub folder: PathBuf,
    /// Another runtime than the one that runs the test: `bun`.
    runtime: Option<String>,
    /// The options, the file and its arguments.
    arguments: Vec<String>,
    /// What its script sets.
    variables: Vec<(String, String)>,
    /// What makes its file on another computer, in that folder: `npm run build`.
    pub build: Option<String>,
}

impl Program {
    /// What starts the app of `launch`, whose code is below `root`, on another computer, which has the
    /// files that `shares` knows. `None` when only JSSpector can start it like that, or when a shell is
    /// needed for it.
    pub fn find(root: &Path, launch: &Launch, shares: &dyn Fn(&str) -> bool) -> Option<Self> {
        let manifest = |folder: &Path| -> Value {
            let manifest = std::fs::read(root.join(folder).join("package.json"));
            serde_json::from_slice(&manifest.unwrap_or_default()).unwrap_or_default()
        };
        let words = launch
            .command
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        // A file of JSSpector's, or a folder that it made for the app.
        let elsewhere = |word: &&str| word.starts_with('/') || word.contains("=/");
        if words.iter().any(elsewhere) {
            return None;
        }
        let own = manifest(&launch.folder);
        let program = match words.as_slice() {
            // What stands behind `--` the script does not have, and the app asked for it.
            ["npm", "run", name, more @ ..] | ["npm", name, more @ ..] => {
                let mut program = of_script(&own, name, 0)?;
                let more = more.iter().skip_while(|word| **word == "--");
                program
                    .arguments
                    .extend(more.map(|word| (*word).to_owned()));
                program
            }
            ["node", arguments @ ..] => Self {
                arguments: arguments.iter().map(|word| (*word).to_owned()).collect(),
                ..Self::default()
            },
            words if words.iter().all(|word| is_plain(word)) => of_words(&own, words, 0)?,
            _ => return None,
        };
        let program = program.ready(shares, &launch.folder, &own)?;
        // Where the file was started in its own folder, people start it as the package does.
        let mut folders = launch.folder.ancestors().skip(1);
        let package = folders.find(|at| root.join(at).join("package.json").is_file());
        let package = package.filter(|_| own.is_null());
        let usual = package.and_then(|folder| {
            let manifest = manifest(folder);
            let usual = of_script(&manifest, "start", 0)?;
            usual.ready(shares, folder, &manifest)
        });
        let file = program.path();
        Some(
            usual
                .filter(|usual| usual.path() == file)
                .unwrap_or(program),
        )
    }

    /// The program as it runs in `folder` of another computer, whose package is `manifest`.
    fn ready(
        mut self,
        shares: &dyn Fn(&str) -> bool,
        folder: &Path,
        manifest: &Value,
    ) -> Option<Self> {
        let is_there = |file: &str| {
            let file = normalize_rel(&folder.join(file));
            shares(&file.display().to_string())
        };
        self.arguments.retain(|word| {
            // JSSpector made it from the example, and nobody else has it.
            let file = word.strip_prefix("--env-file=");
            file.is_none_or(is_there) && word != "--watch"
        });
        let main = manifest.get("main").and_then(Value::as_str);
        let file = match self.file()? {
            "." | "./" => main.unwrap_or("index.js"),
            file => file,
        };
        let mut names = ["", ".js", ".cjs", ".mjs", "/index.js"].into_iter();
        let found = names.any(|ending| is_there(&format!("{file}{ending}")));
        if !found && self.build.is_none() {
            let scripts = manifest.get("scripts");
            let mut names = ["build", "compile"].into_iter();
            let made =
                names.find(|name| scripts.is_some_and(|scripts| scripts.get(name).is_some()));
            let locked = |lock: &str| {
                let mut folders = folder.ancestors();
                folders.any(|at| shares(&at.join(lock).display().to_string()))
            };
            let manager = match () {
                () if locked("yarn.lock") => "yarn",
                () if locked("pnpm-lock.yaml") => "pnpm",
                () => "npm",
            };
            self.build = Some(format!("{manager} run {}", made?));
        }
        self.folder = folder.to_path_buf();
        Some(self)
    }

    /// Its file, from the root of the project.
    pub fn path(&self) -> Option<PathBuf> {
        Some(normalize_rel(&self.folder.join(self.file()?)))
    }

    /// Its file, as the command names it.
    fn file(&self) -> Option<&str> {
        let mut value = false;
        let mut words = self.arguments.iter().map(String::as_str);
        words.find(|word| {
            let is_value = std::mem::replace(
                &mut value,
                ["-r", "--require", "--import", "--loader"].contains(word),
            );
            !is_value && !word.starts_with('-')
        })
    }

    /// The statements that start and end it, the built-in modules that they need, and the functions
    /// of the test runner. `here` is the folder of the program, seen from the test.
    pub fn statements(
        &self,
        port: &Port,
        settings: &[&Setting],
        here: Option<String>,
        framework: &str,
    ) -> Statements {
        let stdio = *port == Port::None;
        let (name, output) = if stdio {
            ("server", "['pipe', 'pipe', 'ignore']")
        } else {
            ("app", "'ignore'")
        };
        let folder = settings.iter().any(|setting| setting.folder);
        let options = [
            here.map(|here| format!("cwd: {here},")),
            self.environment(port, settings),
            Some(format!("stdio: {output},")),
        ];
        let options = options.into_iter().flatten().map(|option| {
            let lines = option.lines().map(|line| format!("    {line}\n"));
            lines.collect::<String>()
        });
        let options = options.collect::<String>();
        let runtime = self.runtime.as_deref().map(literal);
        let runtime = runtime.unwrap_or_else(|| "process.execPath".to_owned());
        let arguments = self.arguments.iter().map(|word| literal(word));
        let start = format!(
            "  {name} = spawn({runtime}, [{}], {{\n{options}  }});\n",
            arguments.collect::<Vec<_>>().join(", "),
        );
        let make = if folder {
            "  data = fs.mkdtempSync(path.join(os.tmpdir(), 'data-'));\n"
        } else {
            ""
        };
        let end = if folder {
            format!(
                "{{\n  {name}.kill('SIGKILL');\n  \
                 fs.rmSync(data, {{ recursive: true, force: true }});\n}}"
            )
        } else {
            format!("{name}.kill('SIGKILL')")
        };
        let data = if folder {
            "let data«: string»;\n"
        } else {
            ""
        };
        let mut modules = Vec::new();
        if folder {
            modules.extend(["fs", "os", "path"]);
        }
        if options.contains("path.") {
            modules.push("path");
        }
        if stdio {
            modules.push("readline");
        } else {
            modules.push("net");
        }
        let first = self.first_words(port);
        let (before, ready) = match port {
            Port::None => (String::new(), SPEAKS.to_owned()),
            Port::Setting(_) => (FREE_PORT.to_owned(), listening()),
            Port::Fixed(_) => (TAKEN_PORT.to_owned(), listening()),
        };
        let functions = match port {
            Port::None => ASK.to_owned(),
            Port::Setting(_) => format!("let port«: number»;\n\n{LISTENS}"),
            Port::Fixed(port) => format!("const port = {port};\n\n{LISTENS}"),
        };
        let hook = first_hook(framework, &format!("{before}{make}{start}{ready}"));
        let [before, after] = names_of_hooks(framework);
        Statements {
            modules,
            hooks: format!("{after}, {before}, "),
            named: if stdio {
                vec![("spawn", "child_process")]
            } else {
                vec![("spawn", "child_process"), ("once", "events")]
            },
            code: format!(
                "\n{first}let {name}«: ReturnType<typeof spawn>»;\n{data}{functions}\n\
                 {hook}\n{after}(() => {end});\n"
            ),
        }
    }

    /// What a reader has to know of it, as a comment.
    fn first_words(&self, port: &Port) -> String {
        let file = self.file().unwrap_or_default();
        let what = match port {
            Port::None => format!("`{file}` speaks over its stdin and stdout, one message a line."),
            Port::Setting(_) => {
                format!("`{file}` listens as soon as it is loaded: it runs here on a free port.")
            }
            Port::Fixed(_) => {
                format!("`{file}` listens as soon as it is loaded, always at the same port.")
            }
        };
        let build = self.build.as_ref();
        let build = build.map(|build| format!("// It is there after `{build}`.\n"));
        format!("// {what}\n{}", build.unwrap_or_default())
    }

    /// The variables of the program, beside those that the test has.
    fn environment(&self, port: &Port, settings: &[&Setting]) -> Option<String> {
        let mut variables = Vec::new();
        for (name, value) in &self.variables {
            variables.push((name.clone(), literal(value)));
        }
        if let Port::Setting(name) = port {
            variables.push((name.clone(), "String(port)".to_owned()));
        }
        for setting in settings {
            variables.push((setting.name.clone(), stand_in(setting)));
        }
        if variables.is_empty() {
            return None;
        }
        let plain = |name: &str| {
            name.chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        };
        let variables = variables.iter().map(|(name, value)| {
            let name = if plain(name) {
                name.clone()
            } else {
                literal(name)
            };
            format!("{name}: {value}")
        });
        let variables = variables.collect::<Vec<_>>();
        Some(match variables.as_slice() {
            [one] => format!("env: {{ ...process.env, {one} }},"),
            all => format!("env: {{\n  ...process.env,\n  {},\n}},", all.join(",\n  ")),
        })
    }
}

/// What a test has of a [`Program`].
#[derive(Debug, Clone, Default)]
pub struct Statements {
    /// The built-in modules that it imports whole, and functions of others.
    pub modules: Vec<&'static str>,
    pub named: Vec<(&'static str, &'static str)>,
    /// The functions of the test runner that it needs: `after, before, `.
    pub hooks: String,
    pub code: String,
}

/// Whether a TCP connection finds somebody at the port.
const LISTENS: &str = "async function listens() {
  const socket = net.connect(port, '127.0.0.1');
  const found = await once(socket, 'connect').then(() => true, () => false);
  socket.destroy();
  return found;
}
";

const FREE_PORT: &str = "  const free = net.createServer().listen(0, '127.0.0.1');
  await once(free, 'listening');
  port = «(»free.address()« as net.AddressInfo)».port;
  await once(free.close(), 'close');
";

const TAKEN_PORT: &str =
    "  if (await listens()) throw new Error(`another program listens at port ${port}`);
";

/// Requests to an MCP server, by their numbers.
const ASK: &str = "const waiting = new Map«<number, { resolve: Function, reject: Function }>»();

function tell(message«: object») {
  server.stdin«!».write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\\n`);
}

function ask(method«: string», params«: object»)«: Promise<any>» {
  const id = waiting.size + 1;
  tell({ id, method, params });
  return new Promise((resolve, reject) => {
    waiting.set(id, { resolve, reject });
    setTimeout(reject, 30000, new Error('the server does not answer')).unref();
  });
}
";

const SPEAKS: &str = "  server.on('exit', () => {
    waiting.forEach(({ reject }) => reject(new Error('the server has ended')));
  });
  readline.createInterface({ input: server.stdout«!» }).on('line', (line) => {
    if (!line.startsWith('{')) return;
    const { id, result, error } = JSON.parse(line);
    waiting.get(id)?.resolve(result || { isError: true, content: [{ text: error.message }] });
  });
  await ask('initialize', {
    protocolVersion: '2025-03-26',
    capabilities: {},
    clientInfo: { name: 'test', version: '1.0.0' },
  }).catch(() => {
    throw new Error('the app does not start');
  });
  tell({ method: 'notifications/initialized' });
";

/// Waits for the program, but not for one that has ended.
fn listening() -> String {
    let turns = START * 10;
    format!(
        "  for (let turn = 0; !(await listens()); turn += 1) {{\n    \
           if (app.exitCode !== null || turn > {turns}) throw new Error('{NOT_STARTED}');\n    \
           await new Promise((resolve) => setTimeout(resolve, 100));\n  \
         }}\n"
    )
}

/// The hooks of a runner that run before and after all cases of a file.
fn names_of_hooks(framework: &str) -> [&'static str; 2] {
    match framework {
        "jest" | "vitest" => ["beforeAll", "afterAll"],
        _ => ["before", "after"],
    }
}

/// The hook before all cases, which may take as long as the program needs: most runners stop one
/// after a few seconds.
fn first_hook(framework: &str, body: &str) -> String {
    let [name, _] = names_of_hooks(framework);
    let time = (START + 5) * 1000;
    match framework {
        "mocha" => {
            format!("{name}(async function start() {{\n  this.timeout({time});\n{body}}});\n")
        }
        "jest" | "vitest" => format!("{name}(async () => {{\n{body}}}, {time});\n"),
        _ => format!("{name}(async () => {{\n{body}}});\n"),
    }
}

/// The value of a setting in a test: as long as the one that worked, and no secret.
fn stand_in(setting: &Setting) -> String {
    let value = &setting.value;
    let hexadecimal = value.len() >= 16 && value.chars().all(|ch| ch.is_ascii_hexdigit());
    if setting.folder {
        "data".to_owned()
    } else if hexadecimal {
        format!("'0123456789abcdef'.repeat({})", value.len().div_ceil(16))
    } else if value.contains("://") && value.contains("jss") {
        "'http://localhost/'".to_owned()
    } else if value.to_ascii_lowercase().contains("jss") {
        "'example'".to_owned()
    } else {
        literal(value)
    }
}

/// Whether a shell leaves a word as it is.
fn is_plain(word: &str) -> bool {
    let plain = |ch: char| ch.is_ascii_alphanumeric() || "._-/:=@,+".contains(ch);
    !word.is_empty() && word.chars().all(plain)
}

/// The program that the script `name` of a package starts at its end. What stands before it makes
/// its file.
fn of_script(manifest: &Value, name: &str, depth: usize) -> Option<Program> {
    let script = manifest.get("scripts")?.get(name)?.as_str()?;
    let mut steps = script.split("&&").map(str::trim).collect::<Vec<_>>();
    let words = |step: &str| {
        let words = step.split_whitespace().map(str::to_owned);
        let words = words.collect::<Vec<_>>();
        words.iter().all(|word| is_plain(word)).then_some(words)
    };
    let last = words(steps.pop()?)?;
    let last = last.iter().map(String::as_str).collect::<Vec<_>>();
    let mut program = of_words(manifest, &last, depth + 1)?;
    let builds = steps.iter().map(|step| {
        let words = words(step)?;
        match words.first()?.as_str() {
            "npm" | "yarn" | "pnpm" => Some((*step).to_owned()),
            "tsc" => Some(format!("npx {step}")),
            _ => None,
        }
    });
    let builds = builds.collect::<Option<Vec<_>>>()?;
    let builds = builds.into_iter().chain(program.build.take());
    let builds = builds.collect::<Vec<_>>().join(" && ");
    program.build = (!builds.is_empty()).then_some(builds);
    Some(program)
}

/// The program in one command of a script: `NODE_ENV=production node dist/app.js`.
fn of_words(manifest: &Value, words: &[&str], depth: usize) -> Option<Program> {
    if depth > 4 {
        return None;
    }
    let mut variables = Vec::new();
    let mut rest = words;
    while let [first, others @ ..] = rest {
        if let Some((name, value)) = first.split_once('=').filter(|_| !first.starts_with('-')) {
            variables.push((name.to_owned(), value.to_owned()));
        } else if !["cross-env", "env", "npx", "--no-install"].contains(first) {
            break;
        }
        rest = others;
    }
    let owned = |words: &[&str]| {
        words
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>()
    };
    let plain = |start: &[&str], words: &[&str]| Program {
        arguments: [owned(start), owned(words)].concat(),
        ..Program::default()
    };
    // Programs that start another one again when a file changes, or when it ends.
    let file_alone = |words: &[&str]| {
        let [file] = words else {
            return None;
        };
        (!file.starts_with('-')).then(|| plain(&[], words))
    };
    let mut program = match rest {
        ["node", arguments @ ..] => plain(&[], arguments),
        ["pm2" | "forever" | "pm2-runtime", "start", arguments @ ..]
        | ["nodemon" | "node-dev" | "pm2-runtime", arguments @ ..] => file_alone(arguments)?,
        ["tsx", "watch", arguments @ ..] | ["tsx", arguments @ ..] => {
            plain(&["--import", "tsx"], arguments)
        }
        ["ts-node", "--esm", arguments @ ..] | ["ts-node-esm", arguments @ ..] => {
            plain(&["--loader", "ts-node/esm"], arguments)
        }
        ["ts-node", arguments @ ..] => plain(&["--require", "ts-node/register"], arguments),
        ["bun", "run", arguments @ ..] | ["bun", arguments @ ..] => Program {
            runtime: Some("bun".to_owned()),
            ..plain(&[], arguments)
        },
        ["npm" | "yarn" | "pnpm", "run", name] | ["npm" | "yarn" | "pnpm", name] => {
            of_script(manifest, name, depth)?
        }
        _ => return None,
    };
    variables.append(&mut program.variables);
    program.variables = variables;
    Some(program)
}

/// The names that a program may read its port from, and the port itself, the likeliest first.
/// `texts` are its files.
pub fn ports(launch: &Launch, texts: &[(String, String)]) -> Vec<Port> {
    /// Names that only sound like it.
    const MOST: usize = 3;
    let Some(port) = launch.port else {
        return vec![Port::None];
    };
    let number = port.to_string();
    // `API_PORT=4000` in `.env.example`
    let is_list = |path: &str| {
        let name = path.rsplit('/').next();
        name.is_some_and(|name| name.starts_with(".env"))
    };
    let (lists, code): (Vec<_>, Vec<_>) = texts.iter().partition(|(path, _)| is_list(path));
    let listed = lists.iter().flat_map(|(_, text)| text.lines());
    let listed = listed.filter_map(|line| {
        let (name, value) = line.split_once('=')?;
        let value = value.trim().trim_matches(['"', '\'']);
        (value == number).then(|| name.trim())
    });
    // `process.env.API_PORT || 4000`
    let near = code.iter().flat_map(|(_, text)| text.lines());
    let near = near
        .filter(|line| line.contains(&number))
        .flat_map(read_settings);
    let all = code.iter().flat_map(|(_, text)| read_settings(text));
    let all = all.filter(|name| name.contains("PORT")).collect::<Vec<_>>();
    let usual = all.iter().filter(|name| launch.asked && **name == "PORT");
    let others = all.iter().filter(|_| !launch.asked).take(MOST);
    let near = near.filter(|name| name.contains("PORT"));
    let names = usual
        .copied()
        .chain(listed)
        .chain(near)
        .chain(others.copied());
    let mut ports = Vec::new();
    for name in names.map(|name| Port::Setting(name.to_owned())) {
        if !ports.contains(&name) {
            ports.push(name);
        }
    }
    // Where no file has it, the system may have given the program any free one.
    if launch.asked || texts.iter().any(|(_, text)| text.contains(&number)) {
        ports.push(Port::Fixed(port));
    }
    ports
}

/// The settings that a piece of code reads: `process.env.PORT`, `process.env['PORT']`, and
/// `const { PORT = 3000 } = process.env`.
fn read_settings(code: &str) -> Vec<&str> {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let name = |rest| str::split(rest, |ch| !word(ch)).next().unwrap_or_default();
    let mut names = Vec::new();
    for (at, env) in code.match_indices("env") {
        let rest = &code[at + env.len()..];
        let rest = ["?.", ".", "['", "[\""]
            .iter()
            .find_map(|sign| rest.strip_prefix(sign));
        names.extend(rest.map(name));
    }
    for (at, _) in code.match_indices("= process.env") {
        let list = code[..at].trim_end().strip_suffix('}');
        let list = list.and_then(|list| list.rsplit_once('{'));
        let fields = list.iter().flat_map(|(_, list)| list.split(','));
        names.extend(fields.map(|field| name(field.trim_start())));
    }
    names.retain(|name| !name.is_empty());
    names
}

/// The settings to try, fewest first: none, those that the app asked for, and all.
pub fn settings(launch: &Launch) -> Vec<Vec<&Setting>> {
    let needed = launch.settings.iter().filter(|setting| setting.needed);
    let mut tries = vec![
        Vec::new(),
        needed.collect::<Vec<_>>(),
        launch.settings.iter().collect(),
    ];
    tries.dedup();
    tries
}

/// The way from the folder of a test to `folder`, both from the root of the project: `../server`.
pub fn way(from: &str, folder: &Path) -> String {
    let from = Path::new(from).components().collect::<Vec<_>>();
    let to = folder.components().collect::<Vec<_>>();
    let common = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    let up = from.iter().skip(common).map(|_| "..".to_owned());
    let down = to.iter().skip(common).filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
        _ => None,
    });
    let way = up.chain(down).collect::<Vec<_>>().join("/");
    if way.is_empty() { ".".to_owned() } else { way }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, files: &[(&str, &str)]) {
        for (file, text) in files {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
    }

    fn shares(root: &Path) -> impl Fn(&str) -> bool {
        move |file| root.join(file).is_file()
    }

    fn launch(command: &[&str]) -> Launch {
        Launch {
            command: command.iter().map(|word| (*word).to_owned()).collect(),
            port: Some(3000),
            asked: true,
            ..Launch::default()
        }
    }

    /// The words that start the program of a package with these scripts, its variables and its build.
    fn started(scripts: &Value, command: &[&str]) -> Option<(String, String)> {
        let dir = tempfile::tempdir().unwrap();
        let manifest = serde_json::json!({ "main": "server.js", "scripts": scripts });
        let manifest = manifest.to_string();
        write(
            dir.path(),
            &[
                ("package.json", &manifest),
                ("server.js", ""),
                ("src/app.ts", ""),
            ],
        );
        let program = Program::find(dir.path(), &launch(command), &shares(dir.path()))?;
        let words = program
            .variables
            .iter()
            .map(|(name, value)| format!("{name}={value}"));
        let words = words
            .chain(program.runtime.clone())
            .chain(program.arguments.clone());
        let words = words.collect::<Vec<_>>().join(" ");
        Some((words, program.build.unwrap_or_default()))
    }

    #[test]
    fn a_program_is_what_the_script_starts_at_its_end() {
        for (start, words, build) in [
            ("node server.js", "server.js", ""),
            ("node .", ".", ""),
            ("node --watch server --port 1", "server --port 1", ""),
            ("nodemon server.js", "server.js", ""),
            ("pm2-runtime start server.js", "server.js", ""),
            (
                "NODE_ENV=production node server.js",
                "NODE_ENV=production server.js",
                "",
            ),
            ("cross-env A=1 nodemon server.js", "A=1 server.js", ""),
            ("tsx watch src/app.ts", "--import tsx src/app.ts", ""),
            (
                "ts-node src/app.ts",
                "--require ts-node/register src/app.ts",
                "",
            ),
            ("bun run src/app.ts", "bun src/app.ts", ""),
            ("npm run serve", "B=2 server.js", ""),
            // Its file has to be made first.
            ("node dist/app.js", "dist/app.js", "npm run build"),
            (
                "npm run build && node dist/app.js",
                "dist/app.js",
                "npm run build",
            ),
            (
                "tsc -p . && node dist/app.js",
                "dist/app.js",
                "npx tsc -p .",
            ),
            // JSSpector made this file from the example.
            ("node --env-file=.env server.js", "server.js", ""),
        ] {
            let scripts = serde_json::json!({
                "start": start, "serve": "B=2 node server.js", "build": "tsc",
            });
            let found = started(&scripts, &["npm", "start"]);
            assert_eq!(found, Some((words.to_owned(), build.to_owned())), "{start}");
        }
        for start in [
            "node server.js | pino-pretty",
            "node server.js & node worker.js",
            "cp a b && node server.js",
            "nodemon --exec babel-node server.js",
            "next start",
            "node $FILE",
            "npm start",
        ] {
            let scripts = serde_json::json!({ "start": start });
            assert_eq!(started(&scripts, &["npm", "start"]), None, "{start}");
        }
        let none = serde_json::json!({});
        for (command, words) in [
            (&["node", "server.js"][..], Some("server.js")),
            // Only JSSpector has this one, nobody makes that one, and a shell reads the last one.
            (&["node", "/jss-express-host.mjs", "routes/a.js"], None),
            (&["node", "server.js", "--root", "/data"], None),
            (
                &["npx", "--no-install", "tsx", "src/app.ts", "serve"],
                Some("--import tsx src/app.ts serve"),
            ),
            (&["node", "dist/app.js"], None),
            (&["sh", "-c", "npm start || node server.js"], None),
        ] {
            let found = started(&none, command).map(|(words, _)| words);
            assert_eq!(found.as_deref(), words, "{command:?}");
        }
    }

    #[test]
    fn a_program_runs_where_its_package_starts_it() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            &[
                (
                    "package.json",
                    r#"{"scripts":{"start":"node src/server.js --all"}}"#,
                ),
                ("src/server.js", ""),
                ("src/other.js", ""),
            ],
        );
        let found = |file: &str| {
            let folder = PathBuf::from("src");
            let launch = Launch {
                folder,
                ..launch(&["node", file])
            };
            let program = Program::find(dir.path(), &launch, &shares(dir.path())).unwrap();
            (
                program.folder.display().to_string(),
                program.arguments.join(" "),
            )
        };
        assert_eq!(
            found("server.js"),
            (String::new(), "src/server.js --all".to_owned())
        );
        assert_eq!(found("other.js"), ("src".to_owned(), "other.js".to_owned()));
    }

    #[test]
    fn a_program_gets_its_port_as_it_reads_it() {
        let named = |names: &[&str], port: u16| {
            let names = names.iter().map(|name| Port::Setting((*name).to_owned()));
            names.chain([Port::Fixed(port)]).collect::<Vec<_>>()
        };
        for (port, asked, file, text, names) in [
            (
                3000,
                true,
                "a.js",
                "app.listen(process.env.PORT || 3000);",
                &["PORT"][..],
            ),
            (
                3000,
                true,
                "a.js",
                "const { HOST, PORT = 3000 } = process.env;",
                &["PORT"],
            ),
            (
                3000,
                true,
                "a.js",
                "app.listen(3000);\n// not env.PORTS",
                &[],
            ),
            (
                4000,
                false,
                "a.js",
                "listen(process.env.API_PORT ?? 4000);",
                &["API_PORT"],
            ),
            (4000, false, "a.js", "connect(process.env.DB || 4000);", &[]),
            (
                4000,
                false,
                ".env.example",
                "# The API\nWEB-PORT = '4000'\nA=40001\n",
                &["WEB-PORT"],
            ),
            // The likeliest one first.
            (
                4000,
                false,
                "a.js",
                "const db = process.env['DB_PORT'];\nlisten(process.env.API_PORT || 4000);",
                &["API_PORT", "DB_PORT"],
            ),
        ] {
            let launch = Launch {
                port: Some(port),
                asked,
                ..Launch::default()
            };
            let texts = [(file.to_owned(), text.to_owned())];
            assert_eq!(ports(&launch, &texts), named(names, port), "{text}");
        }
        // Without its setting it got any free port.
        let launch = Launch {
            port: Some(42675),
            ..Launch::default()
        };
        let texts = [(
            "a.js".to_owned(),
            "app.listen(process.env.WEB_PORT);".to_owned(),
        )];
        assert_eq!(
            ports(&launch, &texts),
            [Port::Setting("WEB_PORT".to_owned())]
        );
        let launch = Launch {
            port: None,
            ..Launch::default()
        };
        assert_eq!(ports(&launch, &[]), [Port::None]);
    }

    #[test]
    fn a_setting_of_a_test_is_no_secret_and_nothing_of_the_sandbox() {
        let setting = |value: &str, folder| Setting {
            name: "KEY".to_owned(),
            value: value.to_owned(),
            folder,
            needed: true,
        };
        let secret = "9f8e7d6c5b4a39281706f5e4d3c2b1a0";
        for (value, folder, text) in [
            (secret, false, "'0123456789abcdef'.repeat(2)"),
            ("http://jss-filler.test/", false, "'http://localhost/'"),
            ("jsspector", false, "'example'"),
            ("/jss-env/data_dir", true, "data"),
            ("1000", false, "'1000'"),
        ] {
            assert_eq!(stand_in(&setting(value, folder)), text);
        }
        let mut launch = launch(&["node", "server.js"]);
        assert_eq!(settings(&launch), [Vec::<&Setting>::new()]);
        let [first, mut second] = ["1", "2"].map(|value| setting(value, false));
        second.needed = false;
        launch.settings = vec![second.clone(), first.clone()];
        // As few as the app needs.
        assert_eq!(
            settings(&launch),
            [vec![], vec![&first], vec![&second, &first]]
        );
    }

    #[test]
    fn a_program_is_ended_with_what_it_was_given() {
        let folder = Setting {
            name: "DATA-DIR".to_owned(),
            value: "/jss-env/data".to_owned(),
            folder: true,
            needed: true,
        };
        let program = Program {
            arguments: vec!["server.js".to_owned()],
            ..Program::default()
        };
        let port = Port::Setting("PORT".to_owned());
        let written = |framework| {
            let here = Some("path.join(__dirname, '..')".to_owned());
            program.statements(&port, &[&folder], here, framework)
        };
        let node = written("node-test");
        for part in [
            "  data = fs.mkdtempSync(path.join(os.tmpdir(), 'data-'));\n",
            "    env: {\n      ...process.env,\n      PORT: String(port),\n      'DATA-DIR': data,\n    },\n",
            "after(() => {\n  app.kill('SIGKILL');\n  fs.rmSync(data, { recursive: true, force: true });\n});\n",
        ] {
            assert!(node.code.contains(part), "{part}\n{}", node.code);
        }
        // Most runners give a hook less time than an app needs to start.
        for (framework, hooks, part) in [
            ("jest", "afterAll, beforeAll, ", "}, 35000);\n\nafterAll("),
            ("vitest", "afterAll, beforeAll, ", "}, 35000);\n\nafterAll("),
            (
                "mocha",
                "after, before, ",
                "before(async function start() {\n  this.timeout(35000);\n",
            ),
        ] {
            let written = written(framework);
            assert_eq!(written.hooks, hooks);
            assert!(written.code.contains(part), "{framework}\n{}", written.code);
        }
    }

    #[test]
    fn the_way_to_the_program_starts_at_the_folder_of_the_test() {
        for (from, to, found) in [
            ("test", "", ".."),
            ("server/test", "server", ".."),
            ("test", "server", "../server"),
            ("web/src/__tests__", "api", "../../../api"),
            ("", "", "."),
        ] {
            assert_eq!(way(from, Path::new(to)), found, "{from} {to}");
        }
    }
}

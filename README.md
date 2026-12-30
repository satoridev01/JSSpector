# JSSpector

**JSSpector** is an auto-evolving security analyzer for JavaScript and TypeScript. It combines
deterministic static analysis with dynamic verification to find vulnerabilities that are not only
plausible in code, but demonstrably exploitable.

The scanner follows attacker-controlled data from an entry point, across functions and files, to a
dangerous sink. With dynamic verification enabled, it starts the application in a disposable
runtime, reproduces the effect with negative controls, proposes a minimal fix, and proves that the
same exploit no longer works while benign behavior remains intact.

AI may rank candidates and propose requests or patches, but it cannot declare a vulnerability real.
Only deterministic runtime evidence can verify an exploit or fix.

## Hack yourself. Fix yourself.

We built JSSpector as an open-source security tool and tested it against real-world JavaScript
repositories on GitHub, pushing forward what automated application security can do today.

We found real vulnerabilities, proved they were exploitable, and reported them to developers. Some
have already fixed them.

But why wait until vulnerable code is published?

Imagine bringing this entire process into your continuous integration pipeline. Every time you push
code, JSSpector detects potential vulnerabilities, attempts to exploit them, generates patches,
validates the fixes, and creates pull requests.

Automatically.

We believe automated exploitation and remediation is the future of software development.

Now imagine every developer doing this. Every repository. Every piece of software. We could change
the security of an entire interconnected world.

Don't just scan your code.

**Hack yourself. Fix yourself.**

## How it works

A scan has up to four stages. Each one only runs when the previous one succeeded, and each one can
be used on its own.

1. **Find** (`jsspector scan`). The code is parsed (JavaScript, TypeScript, JSX and Flow), entry
   points are discovered (HTTP routes with their full mounted paths, sockets, IPC, GraphQL, tRPC,
   MCP tools, queue processors, DOM sources), and attacker-controlled data is traced across
   functions and modules to dangerous sinks. Framework knowledge lives in YAML
   [packs](packs/). The result is a list of candidate findings, each with its source-to-sink path,
   route, authentication context and a stable fingerprint.
2. **Prove** (`--verify`). The application is built and started in a throwaway Docker container,
   with the databases and services it needs. JSSpector sends the request the finding implies and
   checks a concrete effect (a file read outside the root, a command that ran, a request that
   reached an internal host, and so on), always next to negative controls that must *not* trigger
   it. A finding is `verified` only when that evidence is captured. An application that does not
   start is given what its own output asks for (a setting, a file, a service, the build of a package
   that it needs) and started again, never with one of its checks switched off; `start` in the
   report says what it lacked, `given` which settings were made up.
3. **Fix**. For a verified finding, JSSpector looks for a minimal patch: first fixes already proven
   on the same code, then compiled fix strategies, then candidates proposed by an AI model. Each
   candidate is applied in the same sandbox; it is accepted only if the exploit stops working, a
   benign request keeps its behavior and none of [the project's tests](#the-projects-tests) breaks.
   The patch comes with a new test for them, when one can be proven.
4. **Learn**. What a proof teaches is kept as recipes: anonymous, reusable exploit and fix patterns
   that make later scans faster and cheaper (see
   [Verified self-improvement](#verified-self-improvement)).

## What it finds and what it can prove

| Vulnerability class | Rule id | Dynamic proof |
|---|---|---|
| Command injection | `command-injection` | HTTP |
| Code injection | `code-injection` | HTTP; browser when code is loaded from a URL |
| SQL injection | `sql-injection` | HTTP |
| NoSQL injection | `nosql-injection` | HTTP |
| Path traversal | `path-traversal` | HTTP |
| Server-side request forgery | `ssrf` | HTTP, also through a headless browser that the app drives (Puppeteer, Playwright) |
| Cross-site scripting | `xss` | DOM XSS and responses rendered in a headless browser; other forms are reported without proof |
| Prototype pollution | `prototype-pollution` | HTTP, with a read-back oracle |
| XML external entities | `xxe` | HTTP |
| Mass assignment | `mass-assignment` | HTTP |
| Server-side template injection | `template-injection` | HTTP |
| Forgeable authentication tokens | `jwt-forgery` | HTTP |
| Cross-origin access with credentials | `cross-origin-access` | HTTP |
| Unrestricted file upload | `unrestricted-upload` | HTTP |
| Open redirect | `open-redirect` | HTTP; browser for client-side redirects |
| Unsafe reflection | `unsafe-reflection` | HTTP |
| Regular expression denial of service | `redos` | HTTP |
| Access to another account's records | `broken-access-control` | HTTP, with two accounts |

"HTTP" means HTTP entry points, plus MCP servers (over HTTP, or over stdio through a bridge).
Findings the verifier cannot drive are still reported; verification skips them with a stated reason
and never guesses.

A route that requires a logged-in user is driven as a throwaway account registered through the app's
own routes. Where nobody can register, the verifier takes what the operator of an installation has:
the first account of a new installation, the value that the verifier itself gave to a setting such
as `API_KEY`, a token signed with such a value, or an account from the project's settings, seed
script or README. The report then says that a sender needs `admin`. A route that knows an ordinary
account and refuses it for its role stays closed: the verifier makes nobody an administrator to get
there.

A route that takes the id of a record and asks nowhere whose it is, is driven with two accounts: the
first one makes a record through the app's own routes, the second one reads, changes or deletes it. It
counts only where the app itself keeps the record from others: its list shows it to the first account
and not to the second, or another route of the same record refuses the second one.

The verifier starts an app in development mode, and its requests come from the computer that the app
runs on. A proof that takes nothing or an ordinary account is repeated with `NODE_ENV=production`, and
from another computer, where the source asks for the one or the other: a gate that is open in
development only, or to that computer only, proves nothing.

`jsspector explain <rule-id>` documents each rule, including the sink APIs that the packs define for
it.

JSSpector understands common Node.js and browser entry points, module systems and frameworks,
including Express, Fastify, Koa, Hono, Next.js, NestJS, Meteor, Socket.IO, Electron, GraphQL, tRPC,
MCP, n8n nodes, LLM tool definitions and job queues.

## Install

```sh
python3 -m pip install jsspector
jsspector --version
```

For an isolated global installation, use `pipx install jsspector`. Upgrade either installation with:

```sh
jsspector update
```

Native wheels are published for macOS and Linux on arm64 and x86_64. Archives, checksums and the
shell installer are available from [GitHub Releases](https://github.com/satoridev01/JSSpector/releases):

```sh
curl --proto '=https' --tlsv1.2 -LsSf \
  https://github.com/satoridev01/JSSpector/releases/latest/download/jsspector-installer.sh | sh
```

Static scanning needs nothing else. Dynamic verification needs Docker. AI-assisted fixing needs a
model CLI on the `PATH`; without one, verification still works, and a fix comes from a compiled
strategy or from a replay of one already proven for the same code.

## Quick start

Scan a local repository, or a GitHub repository pinned to a revision:

```sh
jsspector scan path/to/repo
jsspector scan --repo owner/repository@<commit>
```

Write JSON or SARIF and fail CI on high-severity findings:

```sh
jsspector scan . --format json --output jsspector.json
jsspector scan . --format sarif --output jsspector.sarif --fail-on high
```

Accept today's findings as a baseline, and from then on report only new ones:

```sh
jsspector scan . --write-baseline jsspector-baseline.json
jsspector scan . --baseline jsspector-baseline.json --fail-on high
```

Verify the findings dynamically and look for proven fixes:

```sh
jsspector scan . --verify --format json --output verified.json
```

List the entry points, or explain a rule or one finding:

```sh
jsspector routes .                 # table; --json, or --openapi for an OpenAPI 3.1 document
jsspector explain sql-injection
jsspector explain 3f2a9c . # a finding by fingerprint (or a unique prefix), with the code at every step
```

| Command | Purpose |
|---|---|
| `jsspector scan` | Find source-to-sink attack paths, and optionally verify and fix them |
| `jsspector routes` | Inventory HTTP, socket, IPC, GraphQL, tRPC, MCP and queue entry points |
| `jsspector explain` | Explain a rule or a finding |
| `jsspector online` | Research recently pushed public repositories autonomously |
| `jsspector evolve` | Repair scanner coverage against a pinned benchmark |
| `jsspector update` | Upgrade a pip or pipx installation from PyPI |

Run `jsspector <command> --help` for the complete, version-matched options.

### Reports and exit codes

Text, JSON and SARIF reports include stable fingerprints, the source-to-sink flow, route and
authentication context, remediation, completeness and, when verified, the exact structured proof and
fix result. Output is deterministic: the same tree gives the same report for any number of threads.

| Exit code | Meaning |
|---|---|
| 0 | The scan completed (and nothing reached `--fail-on`) |
| 1 | A finding not in the baseline is at or above `--fail-on` |
| 2 | Usage or configuration error |
| 3 | Engine error, or the analysis was incomplete |

A selected file that could not be parsed, or that hit an analysis cap, makes the scan incomplete
rather than silently clean: the report says `complete: false` and names the files, and the exit code
is 3 unless `--allow-incomplete` is given.

## Dynamic verification and fixes

`--verify` executes the target project, so treat it as running untrusted code. Docker is the
isolation boundary. By default verification is skipped when Docker is unavailable;
`--verify=strict` fails instead. `--local` runs the application directly in the current environment
and is refused on an ordinary host; it is meant only for an already disposable worker, such as a CI
or Satori job, with no reusable credentials or host files.

An app that drives a headless browser gets one for a finding at its page: the Chromium of the image
`mcr.microsoft.com/playwright:v1.49.1-jammy`, copied once into a Docker volume
(`jsspector-browser-…`) that all such apps read. Nothing is downloaded for it. Where neither the
image nor the volume is there, such a finding is skipped, and the reason names the image to pull.

Useful options:

| Option | Effect |
|---|---|
| `--verify-fingerprint FP` | Verify only this finding (repeatable; order is priority) |
| `--verify-until-first` | Stop after the first reproduced finding |
| `--verify-proofs N` | Stop after N reproduced findings that are worth a report |
| `--verify-seconds N` | Begin with no further finding after N seconds |
| `--no-fix` | Verify only; do not look for a fix |
| `--no-fix-llm` | No AI fix candidates: only compiled strategies, and fixes already proven for the same finding and file content |
| `--fix-model MODEL` | Model used for fix candidates |
| `--fix-attempts N` | AI fix candidates per verified finding (default 3) |
| `--fix-timeout S` | Budget to prove a fix for one finding (default 1200 s) |
| `--fix-orchestrated-timeout S` | Extra recovery budget after ordinary candidates fail (default 600 s) |
| `--no-project-tests` | Do not run code of the project's tests, and write no regression test |
| `--project-tests-timeout S` | Limit for each run of the project's tests (default 300 s); all runs of a scan together get four times as long |

A finding says who named its place in `origin`: `rules`, or `model` for one that `--proposals FILE`
brought in. The file holds what a model proposes, as
`{"proposals": [{"class", "file", "line", "call", "handler": {"file", "line", "name"}, "route":
{"method", "path"} or "tool", "input": {"where", "name"}}]}`, at most five. A proposal is dropped when
the code does not confirm it, and `proposals` in the report has the word for each one: `no-place` (no
source file of the project has the call there), `no-class` (nothing can prove the class through this
call), `no-route` (the route reader does not know the handler), `no-input` (the handler does not read
the input), `known` (a rule found it), `no-form` or `too-many`. One that is `taken` goes the way of
every other finding, and nothing in that way is softer for it. Its `missed` says why the rules do not
have it: they do not list the call (`no-rule`), they see no input there (`no-flow`), or no request can
carry the one they see (`no-way`).

In the JSON report, `source.inputs` of a finding names the places of a request that carry the value,
the likeliest first: its `part` (`query`, `body`, `params`, `headers`, `cookies`, `files`, `url`, or
`message` for the payload of an event or a tool) and the `path` to it, with `[]` for the element of a
list, `{}` for JSON in a text and `*` for a name that only the running code knows.

A finding that the verifier cannot drive says why in `undrivable`, also without
`--verify`: whoever verifies only a few findings can pick the others. For these `installs` names the
folders whose packages a verification installs, `.` for the root: whoever fetches packages before
needs the lock files of those and no others. A finding that was attacked has
`reach`: how far its requests got in the running application (`proven`, `reached`, `answered`,
`refused-input`, `sign-in`, `no-route`, `limited`, `server-error` or `no-answer`), which remedies
helped it, and what a sender `needs` (`nothing`, `account` or `admin`). An `account` is one that any
visitor can make. Everything else counts as `admin`: the first account of an installation, often its
administrator, and what only its operator has, like the value of a setting.

A 404 often means that the route is served elsewhere than the source shows. The verifier then asks the
app: the routes that its framework was given (Express, also below NestJS, Fastify, Koa's router) and,
for Express, at which port, else its OpenAPI document, else the prefixes that its source mounts
(`routes` among the remedies), or the methods that a 405 allows (`method`). For a route of one record
it takes an id from the app's own list, or makes a record on the app's own route for it (`record`); the
proof then says so. A finding whose route the framework was never given is not attacked further: `the
running application has no such route`.

For SQL injections, commands and paths `arrives` tells how the value came to the dangerous call: `as`
(`raw`, `changed`, `cut`, `absent` or `unseen`), the signs that were `lost` on the way, and its
`place`, such as `sql-single` (inside single quotes), `sql-bound` (a parameter) or `sh-arg` (an
argument of a program that no shell starts). It comes from one harmless request with a word of the
run in it. The place chooses the attacks; where none can work, the finding ends with
`no attack fits:` and the reason. A name that the application puts behind the value in a path becomes
the name of the planted file. It holds nothing of the application's text, and it is no evidence.

Where many projects are verified on one computer, these save downloads and share its strength:

| Variable | Purpose |
|---|---|
| `JSS_VERIFY_PACKAGE_STORE` | `1`: the npm and yarn packages of all image builds come from one BuildKit cache mount, which the project can only read; `0`: each build downloads its own. On by default only with `SPECTOR_SHARED` |
| `SPECTOR_SHARED` | A folder that several engines share. Image builds take a slot in its `slots/builds`; the file `count` there says how many there are. Its `model-pause.json` holds the pause of the model |

To send fix requests to an API instead of the model CLI's own login, set these in the environment
(never on the command line):

| Variable | Purpose |
|---|---|
| `LLM_API_KEY` | Key for a compatible model API |
| `LLM_BASE_URL` | That API's base URL; the CLI's default provider when unset |

```sh
# A router that serves many models
LLM_BASE_URL=https://openrouter.ai/api LLM_API_KEY=sk-or-... \
  jsspector scan . --verify --fix-model z-ai/glm-5.3-flash --format json
# A gateway or proxy that holds the real key
LLM_BASE_URL=https://llm.example.internal LLM_API_KEY=token jsspector scan . --verify
```

They replace `OPENROUTER`, which is no longer read. When the model cannot be asked (`limit`, `login`,
`budget` for HTTP 402, `network`, `program`), JSSpector stops asking and finishes with its
deterministic results; the affected fixes say `the model could not be asked (<word>)` and cost no
attempt. With `SPECTOR_SHARED` the pause is written to `model-pause.json` there, which the engines of
one computer read before every question: a limit ends at its time, anything else once one tiny
question is answered.

### The project's tests

A fix may not break a test of the project or change one in the same file, and it is delivered with a
new one. Both are run on copies of the scanned code, without the fix and with it, and the report has
their answers next to the diff:

- **`test_suite`**: the `test` script of the nearest `package.json` above the changed file. A fix is
  rejected when it breaks a test (it passes without the fix, fails with it twice, and passes without
  it once more) and when it makes the tests hang. Tests are compared by name for Jest, Vitest, Mocha
  and `node --test`, else by the exit code of the script as it is. The linters and type checkers of
  the script run after the tests: a fix is also rejected when the project compiles with TypeScript
  only without it, and the report names a linter that complains only with it. When the tests cannot
  run (a package or a database is missing, or they take longer than the limit), or their script hides
  that one fails (`jest || node notify.js`), the fix is still delivered, and the outcome is `not-run`
  with the reason.
- **`regression_test`**: one new file in the project's test folder, in its framework and its style.
  It sends the attack in its usual spellings, each with a harmless effect, and a normal request.
  The file is in the report only when it fails at its own checks without the fix, passes with it and
  leaves all files alone. JSSpector has templates for command injection, path traversal, open
  redirects, cross-origin grants and reflected cross-site scripting, also in the tools of an MCP
  server, and for prototype pollution of an exported function; a fix is rejected when one of their
  attacks still works, or a normal request gets another answer.
  A project without tests, or with a runner that JSSpector does not know, gets a file for the runner
  of Node (`node --test`), for which nothing has to be installed, and which `bun test` runs too.
  `command` runs it, and `package.json` stays as it is. `test_suite` says `not-found` where there are
  no other tests, and that only `command` runs the new one where the project's script names its files
  one by one. An app that exports nothing is started by its test as a process of its own, on a free
  port where the app reads one, and an MCP server over stdio is spoken to by its pipes. Such a test
  runs here without the databases that the app was attacked with, since another computer may not have
  them.
  For other findings, and where the project's own test uses a stand-in for the dangerous call, the
  AI model writes the test. It is refused when only one machine or one minute can pass it: when it
  names a file that Git ignores or a fixed place among the temporary files, or when it expects a
  time, a version or a word of the answer that stands neither in the request nor in the project.

With Docker the tests run offline. With `--local` they reach every network that the machine reaches.

## Configuration

Settings come from the command line, or from a YAML file that you opt into with `--config FILE`, or
with `--repo-config` from `.jsspector.yml` in the scanned directory. Command-line options win.

```yaml
# .jsspector.yml
min_severity: high
fail_on: high
exclude: ["scripts/", "*.min.js"]
include: [tests]          # also scan tests, examples, docs, generated, vendor, or all
disable: [prototype-pollution]
baseline: jsspector-baseline.json
packs: [security/our-framework.yaml]   # extra framework packs
auth:
  require: [requireLogin]  # middleware or guard names that require a logged-in user
  admin: [requireAdmin]    # ... that require an administrator
```

A scanned repository's own configuration is never read by default, because it could exclude or
disable exactly what would report it. For the same reason `jsspector-ignore` comments in the scanned
source are not trusted by `scan --repo`, or with `--no-inline-ignores`.

## Autonomous online research

```sh
jsspector online
```

`online` discovers public JavaScript repositories pushed during the last 24 hours (`--since`),
skips projects larger than 100 MiB or without a usable disclosure channel, scans them concurrently,
and attempts strict exploitation and fixing in disposable Docker environments. By default it
considers repositories with GitHub private vulnerability reporting disabled; use `--pvr any` to
include both.

Only peer-approved, dynamically verified exploits are synchronized to private Satori reports.
JSSpector never opens a public GitHub issue and never contacts maintainers itself. Contact metadata
is collected only from repository-owned security policy and package metadata or the public GitHub
owner profile, including an explicitly published LinkedIn social account. It never infers a profile
from a name or email; dependency, vendored and generated trees are excluded.

**What a pass needs:** Docker, GitHub access, the model CLI, the Satori CLI and a Satori profile
(`--satori-profile` or `SATORI_PROFILE`; `--local-only` keeps reports on disk instead), and, for
recipe learning, a clean JSSpector source checkout that can push (see below). GitHub tokens come
from `GITHUB_TOKENS` (several, separated by commas or spaces) or `GITHUB_TOKEN`, then from
`~/.config/jsspector/github-tokens` (one per line), then from the authenticated `gh` CLI; each token
adds its own rate-limit budget. Check everything before a production pass:

```sh
jsspector online --preflight   # every account and tool, and how to fix what is missing
jsspector online --estimate    # the concurrency this host supports, and why
jsspector online --calibrate   # a local-only measuring pass that later passes size themselves from
```

Every pass runs the same preflight and refuses to start when a check fails.

Run a bounded production pass while leaving time for in-flight verification, fixing, review and
synchronization to drain:

```sh
jsspector online --run-minutes 60 --run-drain-minutes 15
```

Without `--run-minutes`, the pass has no wall-clock deadline. `--experiment-minutes` runs a bounded
experiment with publication and recipe promotion disabled. Durable artifacts live under
`runs/jsspector-online` (`--out`), and repositories completed in earlier passes are skipped.

The terminal interface shows live capacity and outcomes (`--no-tui` prints plain logs instead):

| Key | Action |
|---|---|
| `+` / `-` | Add or remove a Docker verification slot (pins the count) |
| `a` | Return slot sizing to the automatic governor |
| `h` or `?` | Help |
| `q` | Request a bounded stop |

The online proof pipeline is deliberately ordered:

1. deterministic static analysis and native exploit planning;
2. replay of applicable anonymous exploit recipes;
3. one bounded alternative proposed by a fast model on the AI lane;
4. a rescue by a stronger model, only after positive sink or canary evidence;
5. deterministic exploit proof with negative controls;
6. a separate fix search and exploit/control replay, followed only on failure by an orchestrated
   recovery phase with independent repair strategies;
7. a restricted, adversarial peer review that can hold or reject the finding, its fix and the
   regression test: each is approved by the hash of its exact content;
8. private Satori synchronization and recipe promotion.

A repository has a few places for proofs. The findings whose class, sign-in and way of input were
proven most often go first, then the higher severity; one finding for each dangerous call gets a
place before a second value of one that has it, and of a slow regular expression only the best one,
at the end. With `JSSPECTOR_NO_MODEL=1` a pass asks no model: fixes by rule are still proven.

What an attack would reach but is no flaw is listed in the report with the outcome `by-design` or
`no-impact` and one sentence, and is not attacked: what the program offers its operator, what is
vulnerable on purpose, and a grant to other sites that only a token in a header protects. A proof says
in `second_look` what the same attack gave on the app started in production mode. A proven finding
whose fix or review the model could not be asked for waits in `waiting-proofs/` of the state folder
for thirty days.

`--find-by-model gaps` (or `SPECTOR_FIND_BY_MODEL=gaps`; off by default) adds a step for the
repositories that the rules leave empty: where no request reaches one of their findings, or the
application answered and none was proven, a model is asked once for at most five places that they
missed. It reads files of the checkout and nothing else, starts from the entry points of the route
reader, and names a call, a handler, a route and an input. `scan --proposals` drops what the code
does not confirm, and the rest is attacked, fixed and reviewed as above. `all` asks for every
repository, and `--find-by-model-most N` asks for no more than N in a pass. The log and the events count what was dropped, by one word each, and `model_proven` has
the class of each proven one and why the rules missed it.

Building and starting the application has its own three-minute budget. Exploitation gets 15 minutes
and may extend to 30 only after positive evidence. A verified exploit receives a separate
twenty-minute fix budget; if normal fixing fails, two differently directed candidates share an
additional ten-minute recovery budget, their changes are proved independently, and a final
synthesis may use both rejection histories. The runs of the project's tests do not count against
these budgets and may take twenty minutes more. A real exploit is still reported when no correct fix
is found. Docker storage is garbage-collected as the pass runs, and the pass stops safely if the
host would drop below `--min-free-gb` of free disk.

`--no-learn` still fixes but never promotes what it learned; `--no-evolve` neither fixes nor
learns. `--learn-locally DIR` learns into a folder of yours: the recipes of approved proofs help from
the next repository on, and nothing is committed, released or pushed.

## Verified self-improvement

JSSpector improves through three independent, bounded recipe corpora:

- **Detection recipes** add reviewed source, sink, propagation, sanitizer and negative-guard
  capabilities to static analysis.
- **Exploit recipes** select compiled request-shape, payload and oracle operators; concrete routes
  and values are recovered from the current checkout.
- **Fix recipes** select compiled structural codemods with explicit applicability and proof gates.

Public recipes cannot contain repository names, revisions, paths, concrete routes, payloads,
credentials, responses, tokens or canaries: their schema has no place for them, and what an AI model
wrote never reaches them. A proven fix that no compiled codemod reproduces stays private: it is
replayed exactly on the same file content, but it does not enter the public corpus.
Executable candidates require peer review plus positive and negative fixtures, and stable
capabilities additionally require independent repository shapes and a repository-level holdout. Any
regression quarantines the responsible recipe. Every reuse must still reproduce the vulnerability
and controls against the new checkout.

Approved online recipes enter the local corpus immediately. At the end of a pass they are
backtested, validated, committed, patch-versioned and pushed, and the release workflow publishes the
new version to PyPI. This needs `JSSPECTOR_SOURCE_ROOT` (or the checkout the binary was built from)
to be a clean checkout of a published branch that can push, plus the private benchmark described
below; otherwise run with `--no-learn`.

The same proof and review gates replay existing Satori findings, backfill missing proven fixes and
reject releases whose detection, exploitation or fixing coverage regresses.

Maintainers can compare no recipes, exploit-only, fix-only, exploit+fix and the complete corpus on
the same pinned benchmark (the runner is resumable and disables model fixing). The pinned targets
name third-party findings, so `corpus/regressions/` is private and git-ignored, never published:

```sh
python3 scripts/evolution/run-recipe-backtest.py \
  --bench target/self-heal/exploitability-regressions.json \
  --targets corpus/regressions/exploitability-targets.json \
  --out target/recipe-backtest --partition holdout --workers 12
```

Scanner blind spots use the separate benchmark workflow:

```sh
jsspector evolve --repo owner/repository
jsspector evolve --repo owner/repository --no-push
```

An evolution is accepted only after the pinned finding reproduces and the scanner tests and precision
holdouts pass. The repair agent can change only the static scanner, its tests and the packs; it
cannot modify the dynamic verifier or redefine the proof oracle, and a repair that names the
benchmark project is rejected.

## Repository layout

| Path | Contents |
|---|---|
| [`crates/jss-core`](crates/jss-core/) | Findings, severities, rules and the detection-recipe model |
| [`crates/jss-frontend`](crates/jss-frontend/) | Parsing, module resolution, entry points and taint analysis |
| [`crates/jsspector`](crates/jsspector/) | The CLI: reports, dynamic verification, fixing and recipes |
| [`packs/`](packs/) | Framework and library knowledge (sources, sinks, guards) as YAML |
| [`corpus/`](corpus/) | Public, anonymous detection, exploit and fix recipes |
| [`scripts/online/`](scripts/online/) | The `online` controller (embedded in the binary) and its tests |
| [`scripts/evolution/`](scripts/evolution/) | Recipe governance, backtests and self-heal tooling |
| [`xtask/`](xtask/) | Maintainer tasks: self-heal, recipe promotion, CVE replay |

## From source

```sh
git clone https://github.com/satoridev01/JSSpector.git
cd JSSpector
cargo build --release --locked -p jsspector
cargo test --workspace --locked
python3 -m unittest discover -s scripts/online/tests -p 'test_*.py'
```

Private findings, exact proofs and replay examples must never be committed to this repository, and
neither may the names of the projects JSSpector studied. See [SECURITY.md](SECURITY.md) for how to
report a vulnerability in JSSpector and how findings on third-party projects are handled.

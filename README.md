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
   it. A finding is `verified` only when that evidence is captured.
3. **Fix**. For a verified finding, JSSpector looks for a minimal patch: first fixes already proven
   on the same code, then candidates proposed by an AI model. Each candidate is applied in the same
   sandbox; it is accepted only if the exploit stops working and a benign request keeps its
   behavior.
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
| Server-side request forgery | `ssrf` | HTTP |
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

"HTTP" means HTTP entry points, plus MCP servers (over HTTP, or over stdio through a bridge). A
route that requires a logged-in user is driven as a throwaway account registered through the app's
own routes; a route that requires an administrator is not, because reaching it would mean forging
privileges. Findings the verifier cannot drive are still reported; verification skips them with a
stated reason and never guesses.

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
model CLI on the `PATH`; without one, verification still works and only replays fixes already
proven for the same code.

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

Useful options:

| Option | Effect |
|---|---|
| `--verify-fingerprint FP` | Verify only this finding (repeatable; order is priority) |
| `--verify-until-first` | Stop after the first reproduced finding |
| `--no-fix` | Verify only; do not look for a fix |
| `--no-fix-llm` | Only replay fixes already proven for the same finding and file content |
| `--fix-model MODEL` | Model used for fix candidates |
| `--fix-attempts N` | AI fix candidates per verified finding (default 3) |
| `--fix-timeout S` | Budget to prove a fix for one finding (default 1200 s) |
| `--fix-orchestrated-timeout S` | Extra recovery budget after ordinary candidates fail (default 600 s) |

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

They replace `OPENROUTER`, which is no longer read. When the endpoint answers HTTP 402 (no budget or
credit left), JSSpector stops asking for candidates and finishes with its deterministic results; the
affected fixes say `the AI budget is exhausted`.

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
7. a restricted, adversarial peer review that can hold or reject the finding;
8. private Satori synchronization and recipe promotion.

Building and starting the application has its own three-minute budget. Exploitation gets 15 minutes
and may extend to 30 only after positive evidence. A verified exploit receives a separate
twenty-minute fix budget; if normal fixing fails, two differently directed candidates share an
additional ten-minute recovery budget, their changes are proved independently, and a final
synthesis may use both rejection histories. A real exploit is still reported when no correct fix is
found. Docker storage is garbage-collected as the pass runs, and the pass stops safely if the host
would drop below `--min-free-gb` of free disk.

`--no-learn` still fixes but never promotes what it learned; `--no-evolve` neither fixes nor
learns.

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

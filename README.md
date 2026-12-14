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

## Quick start

Scan a local repository:

```sh
jsspector scan path/to/repo
```

Write JSON or SARIF and fail CI on high-severity findings:

```sh
jsspector scan . --format json --output jsspector.json
jsspector scan . --format sarif --output jsspector.sarif --fail-on high
```

Verify selected findings dynamically and attempt proven fixes:

```sh
jsspector scan . --verify --format json --output verified.json
```

Dynamic verification executes the target project. Docker is the default isolation boundary.
`--local` is intended only for an already disposable worker with no reusable credentials or host
filesystem access.

When no recorded fix applies, JSSpector asks the `claude` CLI for candidates; each one still has to
pass the same exploit and benign controls. By default it uses your Claude login. To use an API key
instead, set it in the environment, never on the command line:

| Variable | Purpose |
|---|---|
| `LLM_API_KEY` | Key for an Anthropic-compatible API |
| `LLM_BASE_URL` | That API's base URL; Anthropic's own when unset |

```sh
# OpenRouter
LLM_BASE_URL=https://openrouter.ai/api LLM_API_KEY=sk-or-... \
  jsspector scan . --verify --fix-model z-ai/glm-5.3-flash --format json
# A gateway or proxy that holds the real key
LLM_BASE_URL=https://llm.example.internal LLM_API_KEY=token jsspector scan . --verify
```

They replace `OPENROUTER`, which is no longer read. When the endpoint answers HTTP 402 (no budget
or credit left), JSSpector stops asking for candidates and finishes with its deterministic results;
the affected fixes say `the AI budget is exhausted`. `--no-fix-llm` never asks.

| Command | Purpose |
|---|---|
| `jsspector scan` | Find source-to-sink attack paths and optionally verify them |
| `jsspector routes` | Inventory HTTP, socket, IPC, GraphQL, tRPC, MCP and queue entry points |
| `jsspector explain` | Explain a rule or a finding by fingerprint |
| `jsspector online` | Research recently pushed public repositories autonomously |
| `jsspector evolve` | Repair scanner coverage against a pinned benchmark |
| `jsspector update` | Upgrade a pip or pipx installation from PyPI |

Run `jsspector <command> --help` for the complete, version-matched options.

## Autonomous online research

```sh
jsspector online
```

`online` discovers public JavaScript repositories pushed during the last 24 hours, skips projects
larger than 100 MiB or without a usable disclosure channel, scans them concurrently, and attempts
strict exploitation and fixing in disposable Docker environments. By default it considers
repositories with GitHub private vulnerability reporting disabled; use `--pvr any` to include both.

Only peer-approved, dynamically verified exploits are synchronized to private Satori reports.
JSSpector never opens a public GitHub issue. Contact metadata is collected only from repository-owned
security policy and package metadata or the public GitHub owner profile, including an explicitly
published LinkedIn social account. It never infers a profile from a name or email; dependency,
vendored and generated trees are excluded.

Check the host and accounts before a production pass:

```sh
jsspector online --estimate
jsspector online --preflight
```

Run a bounded production pass while leaving time for in-flight verification, fixing, review and
synchronization to drain:

```sh
jsspector online --run-minutes 60 --run-drain-minutes 15
```

Without `--run-minutes`, the pass has no wall-clock deadline. The TUI shows live capacity and
outcomes; `q` requests a bounded stop. Durable artifacts live under `runs/jsspector-online` by
default, and completed repositories are skipped on the next pass.

The online proof pipeline is deliberately ordered:

1. deterministic static analysis and native exploit planning;
2. replay of applicable anonymous exploit recipes;
3. one bounded Sonnet alternative on the AI lane;
4. an Opus rescue only after positive sink or canary evidence;
5. deterministic exploit proof with negative controls;
6. a separate fix search and exploit/control replay, followed only on failure by an orchestrated
   recovery phase with independent repair strategies;
7. restricted Opus peer review;
8. private Satori synchronization and recipe promotion.

Normal exploitation gets 15 minutes and may extend to 30 only after positive evidence. Building and
starting the application has its own three-minute budget, and a verified exploit receives a separate
twenty-minute fix budget. If normal fixing fails, two differently directed Sonnet candidates share
an additional ten-minute recovery budget; their changes are proved independently and a final
synthesis may use both rejection histories. A real exploit can still be reported when no correct
fix is found.

## Verified self-improvement

JSSpector improves through three independent, bounded recipe corpora:

- **Detection recipes** add reviewed source, sink, propagation, sanitizer and negative-guard
  capabilities to static analysis.
- **Exploit recipes** select compiled request-shape, payload and oracle operators; concrete routes
  and values are recovered from the current checkout.
- **Fix recipes** select compiled structural codemods with explicit applicability and proof gates.

Public recipes cannot contain repository names, revisions, paths, concrete routes, payloads,
credentials, responses, tokens or canaries. Exact replay evidence remains in the private local data
store. Guidance is inert; executable candidates require peer review plus positive and negative
fixtures, and stable capabilities additionally require independent repository shapes and a
repository-level holdout. Any regression quarantines the responsible recipe. Every reuse must still
reproduce the vulnerability and controls against the new checkout.

Approved online recipes enter the local corpus immediately. At the end of a pass they are validated,
committed, patch-versioned and pushed by default; the release workflow publishes the new version to
PyPI. `--no-evolve` disables online recipe learning.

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
holdouts pass. The repair agent cannot modify the dynamic verifier or redefine the proof oracle.

## Scanner behavior

JSSpector understands common Node.js and browser entry points, module systems and frameworks,
including Express, Fastify, Koa, Hono, Next.js, NestJS, Socket.IO, Electron, GraphQL, tRPC and MCP.
Rules cover command and code injection, SQL and NoSQL injection, path traversal, SSRF, XSS,
prototype pollution, XML external entities (XXE), mass assignment, server-side template injection,
forgeable authentication tokens, cross-origin access with credentials, unrestricted file upload,
open redirect, unsafe reflection and regular expression denial of service (ReDoS).

Text, JSON and SARIF output include stable fingerprints, source-to-sink flow, route and authentication
context, remediation, completeness and—when verified—the exact structured proof and fix result.
Unparseable or truncated selected files make the scan incomplete rather than silently clean.

Repository configuration is opt-in:

```yaml
# .jsspector.yml
min_severity: high
fail_on: high
exclude: ["scripts/", "*.min.js"]
include: [tests]
disable: [prototype-pollution]
```

Use `--config FILE` or `--repo-config` to load it. A remote repository's configuration and inline
ignore comments are not trusted by `scan --repo` unless explicitly requested.

## From source

```sh
git clone https://github.com/satoridev01/JSSpector.git
cd JSSpector
cargo build --release --locked -p jsspector
cargo test --workspace --locked
```

The public anonymous corpora live in [`corpus/`](corpus/), framework packs in [`packs/`](packs/),
and evolution tooling in [`scripts/evolution/`](scripts/evolution/). Private findings, exact PoCs and
replay examples must not be committed to the public repository.

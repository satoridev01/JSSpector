//! Tokens that anybody can make, judged over the whole repository: the private key that signs them
//! is in the code or in a file beside it while the app trusts its public half, or the version of
//! the library that checks them takes a token without a signature, or one that is signed with the
//! public key.

use crate::scan::ScanReport;
use crate::taint::models::{TokenVerifier, model};
use crate::taint::{TokenCall, TokenKey};
use jss_core::{Auth, FileClass, Finding, LineIndex, Severity, SinkLoc, SourceLoc, TraceStep};
use jss_core::{VulnClass, classify};
use oxc_span::Span;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Notes of a finding's trace, which the proof reads to know what it can sign with.
pub const KEY_IN_CODE: &str = "the private key that signs the app's tokens is written here";
pub const KEY_IN_FILE: &str = "the private key that signs the app's tokens is in the repository";
pub const UNSIGNED: &str = "this version takes a token without a signature (the `none` algorithm)";
pub const PUBLIC_KEY: &str =
    "this version takes a token signed `HS256` with the text of the public key";

pub const PUBLIC_KEY_TEXT: &str = "the text of the public key is here";
pub const SIGNS: &str = "it signs the tokens of the app";

/// A longer file holds no key.
const MAX_KEY_FILE: u64 = 64 * 1024;
/// A lock file of a large monorepo has some ten megabytes.
const MAX_LOCK_FILE: u64 = 32 << 20;

/// A [`TokenCall`] with its places as lines.
#[derive(Debug, Clone)]
pub(crate) struct Call {
    pub what: TokenCall,
    /// Line and column of the call and of the key that it is given, and the key as it is written.
    at: (u32, u32),
    key_at: (u32, u32),
    key: String,
}

impl Call {
    pub(crate) fn locate(what: TokenCall, text: &str, index: &LineIndex) -> Self {
        let at = |offset: u32| {
            let at = index.line_col(offset);
            (at.line, at.column)
        };
        Self {
            at: at(what.call.start),
            key_at: at(what.key.start),
            key: snippet(text, what.key),
            what,
        }
    }
}

fn snippet(text: &str, span: Span) -> String {
    crate::scan::snippet(text, span)
}

/// Adds the findings about tokens to the reports of the files they are in.
pub(crate) fn judge(reports: &mut [ScanReport], root: Option<&Path>) {
    let Some(root) = root.filter(|_| reports.iter().any(|report| !report.tokens.is_empty())) else {
        return;
    };
    let mut keys = Keys {
        root,
        listed: None,
        texts: BTreeMap::new(),
    };
    let mut found = Vec::new();
    signed_by_everybody(reports, &mut keys, &mut found);
    checked_by_old_versions(reports, root, &mut keys, &mut found);
    for finding in found {
        if let Some(report) = reports.iter_mut().find(|r| r.rel_path == finding.file) {
            report.findings.push(finding);
        }
    }
}

/// The private keys that sign tokens and are in the repository, each with every check that trusts
/// its public half (see [`one_check_for_each_key`]).
fn signed_by_everybody(reports: &[ScanReport], keys: &mut Keys<'_>, found: &mut Vec<Finding>) {
    let calls = |signs: bool| {
        reports.iter().flat_map(move |report| {
            let of = report.tokens.iter().filter(move |c| c.what.signs == signs);
            of.map(move |call| (report.rel_path.as_str(), call))
        })
    };
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    for (file, call) in calls(true) {
        let Some((private, place, note)) = keys.private(reports, file, call) else {
            continue;
        };
        if !seen.insert(private.der.clone()) {
            continue;
        }
        for (checked_in, check) in calls(false) {
            let public = keys.public(check);
            let trusts = match &public {
                Public::Key(public) => !private.is_not_the_half_of(public),
                Public::Named => true,
                Public::No => false,
            };
            if !trusts {
                continue;
            }
            let step = |file: &str, (line, col): (u32, u32), note: &str| TraceStep {
                file: Some(file.to_owned()),
                line,
                col,
                note: note.to_owned(),
            };
            found.push(Finding {
                sink: SinkLoc {
                    file: (checked_in != file).then(|| checked_in.to_owned()),
                    ..sink(check)
                },
                trace: vec![
                    step(&place.0, place.1, note),
                    step(file, call.at, SIGNS),
                    step(
                        checked_in,
                        check.at,
                        "each token that it signed is trusted here",
                    ),
                ],
                severity: if call.what.fallback {
                    Severity::High
                } else {
                    Severity::Critical
                },
                ..finding(file, call, &check.what.function)
            });
        }
    }
}

/// The checks whose library lets the token say how it is signed.
fn checked_by_old_versions(
    reports: &[ScanReport],
    root: &Path,
    keys: &mut Keys<'_>,
    found: &mut Vec<Finding>,
) {
    let mut versions = Versions {
        root,
        manifests: BTreeMap::new(),
        locks: BTreeMap::new(),
    };
    for report in reports {
        for call in &report.tokens {
            let what = &call.what;
            // A check that is a finding already lets everybody in.
            let known = report.findings.iter().any(|finding| {
                finding.class == VulnClass::JwtForgery
                    && (finding.sink.line, finding.sink.col) == call.at
            });
            if what.signs || what.pinned || known {
                continue;
            }
            let Some(verifier) = verifier(what) else {
                continue;
            };
            let folder = report.rel_path.rsplit_once('/').map_or("", |(dir, _)| dir);
            let mut older = |than: &Option<String>| {
                than.as_deref()
                    .is_some_and(|than| versions.older(folder, &verifier.module, than))
            };
            let mut notes = Vec::new();
            if older(&verifier.unsigned_below) {
                notes.push(UNSIGNED);
            }
            if older(&verifier.public_key_below) && !matches!(keys.public(call), Public::No) {
                notes.push(PUBLIC_KEY);
            }
            if notes.is_empty() {
                continue;
            }
            found.push(Finding {
                trace: notes
                    .into_iter()
                    .map(|note| TraceStep {
                        file: None,
                        line: call.at.0,
                        col: call.at.1,
                        note: note.to_owned(),
                    })
                    .collect(),
                ..finding(&report.rel_path, call, &what.function)
            });
            let by_the_key = found
                .last_mut()
                .filter(|last| last.trace.iter().any(|step| step.note == PUBLIC_KEY));
            if let Some(last) = by_the_key
                && let Some((file, (line, col))) =
                    keys.text_of_the_public_key(reports, &report.rel_path, call)
            {
                last.trace.push(TraceStep {
                    file: Some(file),
                    line,
                    col,
                    note: PUBLIC_KEY_TEXT.to_owned(),
                });
            }
        }
    }
}

fn verifier(what: &TokenCall) -> Option<&'static TokenVerifier> {
    let of = |v: &&TokenVerifier| {
        v.module == what.module
            && v.exports.iter().any(|export| {
                what.api == format!("{}.{export}", v.module)
                    || (export.is_empty() && what.api == format!("{}()", v.module))
            })
    };
    // Of two forms of a call, only the old one has versions.
    let mut all = model().token_verifiers.iter().filter(of);
    all.find(|v| v.arguments.is_none_or(|n| Some(n) == what.arguments))
}

fn sink(call: &Call) -> SinkLoc {
    SinkLoc {
        file: None,
        api: call.what.api.clone(),
        arg: call.key.clone(),
        line: call.at.0,
        col: call.at.1,
    }
}

/// A finding at `call`, whose key is the source.
fn finding(file: &str, call: &Call, function: &str) -> Finding {
    Finding {
        file: file.to_owned(),
        sink: sink(call),
        class: VulnClass::JwtForgery,
        severity: Severity::Critical,
        confidence: "heuristic",
        auth: Auth::NoneDetected,
        function: function.to_owned(),
        entry: None,
        entry_at: None,
        source: SourceLoc {
            kind: "http",
            expr: call.key.clone(),
            line: call.key_at.0,
            col: call.key_at.1,
            inputs: Vec::new(),
        },
        stored_by: None,
        trace: Vec::new(),
        key: String::new(),
        fingerprint: String::new(),
    }
}

/// Whether a finding is about a private key in the repository.
fn is_about_a_key(finding: &Finding) -> bool {
    finding.class == VulnClass::JwtForgery
        && finding
            .trace
            .first()
            .is_some_and(|step| step.note == KEY_IN_CODE || step.note == KEY_IN_FILE)
}

/// One key is one flaw, however many places trust it. Of its findings the one stays whose check has
/// a route, a middleware before a helper that some handler calls. Called once routes are known.
pub(crate) fn one_check_for_each_key(reports: &mut [ScanReport]) {
    for report in reports.iter_mut() {
        let rank = |finding: &Finding| {
            let middleware = finding.sink.api.ends_with("()");
            let entry = finding.entry.as_deref();
            (
                entry.is_none(),
                // `app.use(check)` alone refuses nothing that a request could show.
                entry.is_some_and(|entry| entry.ends_with(" /")),
                !middleware,
                finding.sink.file.clone(),
                finding.sink.line,
            )
        };
        let place = |finding: &Finding| (finding.source.line, finding.source.col);
        let mut best: BTreeMap<(u32, u32), usize> = BTreeMap::new();
        for (at, finding) in report.findings.iter().enumerate() {
            if !is_about_a_key(finding) {
                continue;
            }
            let held = best.entry(place(finding)).or_insert(at);
            if report
                .findings
                .get(*held)
                .is_some_and(|h| rank(finding) < rank(h))
            {
                *held = at;
            }
        }
        let mut at = 0;
        report.findings.retain(|finding| {
            at += 1;
            !is_about_a_key(finding) || best.get(&place(finding)) == Some(&(at - 1))
        });
    }
}

/// What the code says about the key of a check.
enum Public {
    /// The public half of a pair, as it is in the repository.
    Key(Pem),
    /// Called one: `publicKey`, `process.env.JWT_PUBLIC_KEY`, `keys/jwt.pub`.
    Named,
    No,
}

/// The keys in the files of the repository.
struct Keys<'a> {
    root: &'a Path,
    /// The files that Git would not ignore, once somebody asks for one.
    listed: Option<BTreeSet<String>>,
    texts: BTreeMap<String, Option<String>>,
}

type Place = (String, (u32, u32));

impl Keys<'_> {
    /// The text of a small file of the repository: nothing that Git ignores (that key is on this
    /// computer only).
    fn text(&mut self, file: &str) -> Option<String> {
        if let Some(known) = self.texts.get(file) {
            return known.clone();
        }
        let path = self.root.join(file);
        let small = std::fs::symlink_metadata(&path)
            .is_ok_and(|meta| meta.is_file() && meta.len() <= MAX_KEY_FILE);
        let root = self.root;
        let text = small
            .then(|| std::fs::read_to_string(&path).ok())
            .flatten()
            .filter(|_| {
                self.listed
                    .get_or_insert_with(|| {
                        let files = jss_core::discover::files_below(root);
                        files.into_iter().collect()
                    })
                    .contains(file)
            });
        self.texts.insert(file.to_owned(), text.clone());
        text
    }

    /// The private key that `call` signs with, where it is, and how to say it. Not one of a test or
    /// an example.
    fn private(
        &mut self,
        reports: &[ScanReport],
        file: &str,
        call: &Call,
    ) -> Option<(Pem, Place, &'static str)> {
        match call.what.from.as_ref()? {
            TokenKey::File(files) => {
                let (at, text) = files.iter().find_map(|f| Some((f, self.text(f)?)))?;
                let key = Pem::read(&text).filter(|key| key.private)?;
                is_the_app_s(at).then(|| (key, (at.clone(), (1, 1)), KEY_IN_FILE))
            }
            TokenKey::Text(text) => {
                let key = Pem::read(text).filter(|key| key.private)?;
                let place = self.written(reports, file, text);
                let place = place.unwrap_or_else(|| (file.to_owned(), call.key_at));
                is_the_app_s(&place.0).then_some((key, place, KEY_IN_CODE))
            }
        }
    }

    /// Where a key of the code of `file` is written: there, or in the file that it is a constant of.
    fn written(&self, reports: &[ScanReport], file: &str, text: &str) -> Option<Place> {
        let held = |report: &&ScanReport| report.constants.values().any(|held| held == text);
        let here = reports.iter().filter(|report| report.rel_path == file);
        let there = here.chain(reports.iter()).find(held);
        let there = there.map_or(file, |report| report.rel_path.as_str());
        let source = std::fs::read_to_string(self.root.join(there)).ok()?;
        // Its beginning tells it from another key of the file, up to the first line end.
        let body = text.split_once("-----BEGIN ")?.1.split_once("-----")?.1;
        // A key of the environment is written with `\\n`, which is no line end yet.
        let body = body.trim_start_matches(|c: char| c.is_whitespace() || c == '\\');
        let body = body.trim_start_matches(['r', 'n', '\\']).get(..40)?;
        let at = source.find(body)?;
        let at = source.get(..at)?.rfind("-----BEGIN ")?;
        let at = LineIndex::new(&source).line_col(u32::try_from(at).ok()?);
        Some((there.to_owned(), (at.line, at.column)))
    }

    /// Where the text of a check's public key is, for who wants to sign with it.
    fn text_of_the_public_key(
        &mut self,
        reports: &[ScanReport],
        file: &str,
        call: &Call,
    ) -> Option<Place> {
        match call.what.from.as_ref()? {
            TokenKey::File(files) => {
                let at = files.iter().find(|file| self.text(file).is_some())?;
                Some((at.clone(), (1, 1)))
            }
            TokenKey::Text(text) => self.written(reports, file, text),
        }
    }

    fn public(&mut self, call: &Call) -> Public {
        let named = || {
            // `publicKey`, `JWT_PUBLIC_KEY`, `pubKey`, `signingCert`
            let mut word = String::new();
            let mut words = Vec::new();
            for c in call.key.chars() {
                let starts =
                    c.is_ascii_uppercase() && !word.ends_with(|c: char| c.is_ascii_uppercase());
                if !c.is_ascii_alphanumeric() || starts {
                    words.push(std::mem::take(&mut word));
                }
                if c.is_ascii_alphanumeric() {
                    word.push(c);
                }
            }
            words.push(word);
            words.iter().any(|word| {
                let word = word.to_ascii_lowercase();
                [
                    "public",
                    "pub",
                    "pubkey",
                    "publickey",
                    "cert",
                    "certificate",
                    "spki",
                ]
                .contains(&word.as_str())
            })
        };
        let named = if named() { Public::Named } else { Public::No };
        match &call.what.from {
            Some(TokenKey::Text(text)) => match Pem::read(text) {
                Some(key) if !key.private => Public::Key(key),
                // A stand-in that is no key: `process.env.PUBLIC_KEY || ''`.
                _ if call.what.fallback => named,
                _ => Public::No,
            },
            Some(TokenKey::File(files)) => {
                let text = files.iter().find_map(|file| self.text(file));
                match text.map(|text| Pem::read(&text)) {
                    Some(Some(key)) if !key.private => Public::Key(key),
                    Some(_) => Public::No,
                    None if files.iter().any(|file| {
                        [".pub", ".crt", ".cer"]
                            .iter()
                            .any(|end| file.ends_with(end))
                    }) =>
                    {
                        Public::Named
                    }
                    None => named,
                }
            }
            None => named,
        }
    }
}

/// Whether a file is a part of the app: no test, no example, no template.
fn is_the_app_s(file: &str) -> bool {
    let name = file.rsplit('/').next().unwrap_or(file).to_ascii_lowercase();
    let example = |text: &str| {
        text.split(['.', '-', '_']).any(|word| {
            ["example", "examples", "sample", "template", "dist", "test"].contains(&word)
        })
    };
    let folders = file.rsplit_once('/').map_or("", |(folders, _)| folders);
    classify::classify_path(file) == FileClass::Source
        && !example(&name)
        && !folders.split('/').any(|folder| {
            let folder = folder.to_ascii_lowercase();
            let made_up = [
                "mock", "mocks", "demo", "demos", "samples", "testdata", "testing",
            ];
            made_up.contains(&folder.as_str()) || example(&folder)
        })
}

/// A key in its text form.
#[derive(Debug, Clone)]
pub(crate) struct Pem {
    pub private: bool,
    pub der: Vec<u8>,
    rsa: bool,
}

impl Pem {
    /// The first key or certificate in `text`, also with `\n` for its line ends. Not a locked one,
    /// and no stand-in (`-----BEGIN PRIVATE KEY-----\n...`).
    pub(crate) fn read(text: &str) -> Option<Self> {
        let text = text.replace("\\r", "\n").replace("\\n", "\n");
        // In front of an EC key its curve can have a block of its own.
        let text = match text.split_once("-----END EC PARAMETERS-----") {
            Some((_, key)) => key,
            None => text.as_str(),
        };
        let (label, rest) = text.split_once("-----BEGIN ")?.1.split_once("-----")?;
        let body = rest.split_once("-----END ")?.0;
        if label.contains("ENCRYPTED") || body.contains("ENCRYPTED") {
            return None;
        }
        let der = base64(body)?;
        // The shortest one, of Ed25519, has 44 bytes.
        if der.len() < 40 || der.iter().collect::<BTreeSet<_>>().len() < 12 {
            return None;
        }
        /// `rsaEncryption`, the kind of a key that its label does not name.
        const RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        Some(Self {
            private: label.ends_with("PRIVATE KEY"),
            rsa: !label.contains("CERTIFICATE")
                && (label.starts_with("RSA ") || contains(&der, &RSA)),
            der,
        })
    }

    /// Whether `public` surely belongs to another private key. An RSA key holds both numbers of
    /// its public half, one behind the other, the way the public key ends.
    fn is_not_the_half_of(&self, public: &Self) -> bool {
        let end = public.der.len().saturating_sub(60);
        let numbers = public.der.get(end..).unwrap_or_default();
        self.rsa && public.rsa && !contains(&self.der, numbers)
    }
}

fn contains(bytes: &[u8], part: &[u8]) -> bool {
    !part.is_empty() && bytes.windows(part.len()).any(|window| window == part)
}

/// The bytes of a base64 text, `None` when it holds anything else.
fn base64(text: &str) -> Option<Vec<u8>> {
    let (mut held, mut bits) = (0u32, 0u32);
    let mut bytes = Vec::new();
    for c in text.bytes().filter(|c| !c.is_ascii_whitespace()) {
        let six = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => continue,
            _ => return None,
        };
        held = (held << 6) | u32::from(six);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((held >> bits) & 0xff).ok()?);
        }
    }
    Some(bytes)
}

type Version = (u64, u64, u64);

/// The versions of packages that a repository installs.
struct Versions<'a> {
    root: &'a Path,
    manifests: BTreeMap<PathBuf, Option<serde_json::Value>>,
    /// Lock files, as text: a few of them, read when a range alone does not say enough.
    locks: BTreeMap<PathBuf, Option<String>>,
}

impl Versions<'_> {
    /// Whether the code in `folder` surely runs with a version of `package` before `than`: its lock
    /// file says so, or every version that its `package.json` allows is an older one.
    fn older(&mut self, folder: &str, package: &str, than: &str) -> bool {
        let Some((than, _)) = range(than) else {
            return false;
        };
        let mut at = Some(self.root.join(folder));
        while let Some(dir) = at {
            if let Some(spec) = self.asked_for(&dir, package) {
                let range = range(&spec);
                return match range {
                    Some((_, newest)) if newest < than => true,
                    Some((oldest, _)) if oldest >= than => false,
                    _ => self
                        .locked(&dir, package, &spec)
                        .is_some_and(|version| version < than),
                };
            }
            at = dir
                .parent()
                .filter(|up| up.starts_with(self.root) && dir != self.root)
                .map(Path::to_path_buf);
        }
        // Another package brings it along.
        self.locked(&self.root.join(folder), package, "")
            .is_some_and(|version| version < than)
    }

    fn asked_for(&mut self, dir: &Path, package: &str) -> Option<String> {
        let manifest = self
            .manifests
            .entry(dir.join("package.json"))
            .or_insert_with_key(|path| {
                let bytes = std::fs::read(path).ok().filter(|b| b.len() < 1 << 20)?;
                serde_json::from_slice(&bytes).ok()
            })
            .as_ref()?;
        ["dependencies", "devDependencies", "peerDependencies"]
            .iter()
            .find_map(|section| manifest.get(section)?.get(package)?.as_str())
            .map(str::to_owned)
    }

    /// The version of `package`, asked for as `spec`, that the nearest lock file holds.
    fn locked(&mut self, dir: &Path, package: &str, spec: &str) -> Option<Version> {
        let mut at = Some(dir.to_path_buf());
        while let Some(dir) = at {
            for name in ["package-lock.json", "yarn.lock", "pnpm-lock.yaml"] {
                let text = self.locks.entry(dir.join(name)).or_insert_with_key(|path| {
                    std::fs::metadata(path)
                        .ok()
                        .filter(|meta| meta.len() <= MAX_LOCK_FILE)
                        .and_then(|_| std::fs::read_to_string(path).ok())
                });
                let Some(text) = text else { continue };
                return match name {
                    "package-lock.json" => in_npm_s_lock(text, package),
                    "yarn.lock" => in_yarn_s_lock(text, package, spec),
                    _ => in_pnpm_s_lock(text, package),
                };
            }
            at = dir
                .parent()
                .filter(|up| up.starts_with(self.root) && dir != self.root)
                .map(Path::to_path_buf);
        }
        None
    }
}

fn in_npm_s_lock(text: &str, package: &str) -> Option<Version> {
    let lock: serde_json::Value = serde_json::from_str(text).ok()?;
    let new = lock
        .get("packages")
        .and_then(|all| all.get(format!("node_modules/{package}")));
    let old = || lock.get("dependencies")?.get(package);
    let version = new.or_else(old)?.get("version")?.as_str()?;
    range(version).map(|(version, _)| version)
}

/// `jsonwebtoken@^4.0.0:` and the `version "4.1.0"` below it.
fn in_yarn_s_lock(text: &str, package: &str, spec: &str) -> Option<Version> {
    let mut lines = text.lines();
    lines.find(|line| {
        line.ends_with(':')
            && line.trim_end_matches(':').split(',').any(|asked| {
                let asked = asked.trim().trim_matches('"');
                let asked = asked
                    .strip_prefix(package)
                    .and_then(|a| a.strip_prefix('@'));
                asked.is_some_and(|asked| {
                    spec.is_empty() || asked.trim_start_matches("npm:") == spec
                })
            })
    })?;
    let version = lines.next()?.trim().strip_prefix("version")?;
    range(version.trim_matches([' ', ':', '"'])).map(|(version, _)| version)
}

/// `/jsonwebtoken@4.1.0:`, `/jsonwebtoken/4.1.0:`; `None` when it holds more than one version.
fn in_pnpm_s_lock(text: &str, package: &str) -> Option<Version> {
    let mut found = text.lines().filter_map(|line| {
        let line = line.trim().trim_matches(['\'', '"', ':', '/']);
        let version = line.strip_prefix(package)?.strip_prefix(['@', '/'])?;
        range(version.split(['(', '_']).next()?).map(|(version, _)| version)
    });
    let first = found.next()?;
    found.all(|other| other == first).then_some(first)
}

/// The oldest and the newest version that a dependency's range allows: `~4.1.0` is `4.1.0` up to
/// any `4.1`. `None` for what says no number (`*`, `latest`, an address).
fn range(spec: &str) -> Option<(Version, Version)> {
    const ANY: u64 = u64::MAX;
    let spec = spec.trim().trim_start_matches(['=', 'v']);
    let (sign, numbers) = match spec.strip_prefix(['^', '~']) {
        Some(numbers) => (spec.chars().next(), numbers),
        None => (None, spec),
    };
    // `4.2.0-beta.1` comes before `4.2.0`; it is taken for that one.
    let numbers = numbers.split(['-', '+']).next()?;
    let mut parts = [None; 3];
    for (slot, part) in parts.iter_mut().zip(numbers.split('.')) {
        *slot = match part {
            "x" | "X" | "*" => None,
            part => Some(part.parse::<u64>().ok()?),
        };
    }
    if numbers.split('.').count() > 3 {
        return None;
    }
    let [major, minor, patch] = parts;
    let major = major?;
    let oldest = (major, minor.unwrap_or(0), patch.unwrap_or(0));
    let newest = match (sign, minor, patch) {
        (_, None, _) => (major, ANY, ANY),
        (Some('^'), ..) if major > 0 => (major, ANY, ANY),
        (Some('^'), Some(0), Some(patch)) => (0, 0, patch),
        (Some(_), Some(minor), _) | (None, Some(minor), None) => (major, minor, ANY),
        (None, Some(minor), Some(patch)) => (major, minor, patch),
    };
    Some((oldest, newest))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key made for these tests (PKCS #1), and its public half (SPKI).
    const PRIVATE: &str = "\
        MIICXgIBAAKBgQDQPo4viNnvEr6sfkPxGTgWhCPz99fIxlVr7wGyZbj3QweOl+t+FEfRl+jiIx/Qcb0scrjRef2I\
        6GsByTVEwTw0hntODL1sQkGpkzm0iWCFHHDYD3tRvq1VbZyWX1xwbW6Oe+PtTP3Nd/TeGYtnyTlnlKkwu/hQTrwL\
        Y3lJICTnpQIDAQABAoGBAJuMbnaxOWCr1sNP2X4pAU1ITPa6RXOSOlJSCClydDQ13Fo1vlDB41d6qhjodaYkn1Kp\
        KsZF4gy21t9RpTmDQWz8wURbhZVyALOvJeDep8a+g6wUlN/0CxCFbO/4soq3Lk06E2JJ20GrGOo1RRWpZcRA+iBX\
        d1AMo+xsJpSb+a+tAkEA+Fhr06qzx/wbN8+zw8dI8jZmpmBwUilbd4Qo/5nq8jUH19cbXCdb5/s3D4DYL4IgR+9l\
        4a+OijOdUsaoYiDBrwJBANaptydhy9AyavA81e8ncbFR55nu4cZSXco+XX/LCcIG4vHiAmrCwHPv0G9d21uXpvw9\
        3fv9fGYH2gyE9bqxpOsCQQC0gQAOXtpBFvppfGu6dtSMSAIgF6RL84dpvQNXlHXyCZ1jwhM+zdS9Lhh9CjcXgMsZ\
        veUdPk6qII3OplmoyQo9AkBfedrhpEi/kD0qHxTUKwoRYSmOuMYorGfU1UpG1arAZsm35dtHWtm4dziQ4AD5ywjV\
        djruon8a7nEYUmbtI6gDAkEA0GWRZCr95HZp68gDZREajsxKDpTXrk/9s8F+72BlVQOK4CONNiPLMsWfnPUCnzL+\
        JX8S4XUysYhHrLnpwRpTDg==";
    /// See [`PRIVATE`].
    const PUBLIC: &str = "\
        MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDQPo4viNnvEr6sfkPxGTgWhCPz99fIxlVr7wGyZbj3QweOl+t+\
        FEfRl+jiIx/Qcb0scrjRef2I6GsByTVEwTw0hntODL1sQkGpkzm0iWCFHHDYD3tRvq1VbZyWX1xwbW6Oe+PtTP3N\
        d/TeGYtnyTlnlKkwu/hQTrwLY3lJICTnpQIDAQAB";
    /// The public half of another key.
    const OTHER_PUBLIC: &str = "\
        MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDAm8qOub7UDg7sLGUde3BHY4aqxXRZI+8vvoa2VylWXPvkI84M\
        N8SHdMP0Vilr1sjiGPywiU315heAOq8UBmkIkJmxyR5edz7by6xS6Xjbtlc9eaUICXyl0NXuXeV4Ks25uZc09E/g\
        5BDli3J10ozydoH1sQyPtciFC6LXp9i4WQIDAQAB";
    /// An `ES256` key.
    const EC: &str = "\
        MHcCAQEEIAH0iUMoIk5wdZ118AJiw8Fltrb0VhsXH8njwXaOAqvQoAoGCCqGSM49AwEHoUQDQgAETuVzgi4paMof\
        NlPwTqgBERzWO91NeL9DKNfjtq5mpEBN87fZf8pLOptQoiOAE98zEaUJ2dk8gWBTGwu+lT8zxw==";

    fn pem(label: &str, body: &str) -> String {
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    /// The key as a literal of the code.
    fn literal(label: &str, body: &str) -> String {
        format!("'{}'", pem(label, body).replace('\n', "\\r\\n"))
    }

    fn private() -> String {
        literal("RSA PRIVATE KEY", PRIVATE)
    }

    /// The forgeable tokens that a scan of `files` finds.
    fn found(files: &[(&str, String)]) -> Vec<Finding> {
        let dir = tempfile::tempdir().unwrap();
        for (file, text) in files {
            let path = dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let found = jss_core::discover(dir.path(), &jss_core::DiscoverOptions::default()).unwrap();
        let pool = crate::ParsePool::new(None).unwrap();
        let mut reports = pool.scan(&found.files, jss_core::ClassSet::default());
        crate::attach_entries(&found.root, &mut reports);
        let findings = reports.into_iter().flat_map(|report| report.findings);
        findings
            .filter(|finding| finding.class == VulnClass::JwtForgery)
            .collect()
    }

    fn manifest(packages: &[(&str, &str)]) -> (&'static str, String) {
        let packages: BTreeMap<_, _> = packages.iter().copied().collect();
        let manifest = serde_json::json!({ "name": "app", "dependencies": packages });
        ("package.json", manifest.to_string())
    }

    /// An app of today that signs with the key `signs` (a piece of code) and trusts `publicKey`.
    fn signing(head: &str, signs: &str) -> String {
        format!(
            "const express = require('express'); const fs = require('fs'); const path = require('path');
             const jwt = require('jsonwebtoken'); const app = express();
             const publicKey = process.env.JWT_PUBLIC_KEY;
             {head}
             function auth(req, res, next) {{
               jwt.verify(req.headers.authorization.slice(7), publicKey, {{ algorithms: ['RS256'] }}, (e, user) => {{
                 if (e) return res.sendStatus(401);
                 req.user = user; next();
               }});
             }}
             app.post('/login', (req, res) => res.json(jwt.sign({{ id: 1 }}, {signs}, {{ algorithm: 'RS256' }})));
             app.get('/me', auth, (req, res) => res.json(req.user));"
        )
    }

    fn today() -> (&'static str, String) {
        manifest(&[("express", "4"), ("jsonwebtoken", "^9.0.0")])
    }

    #[test]
    fn a_private_key_in_the_code_signs_tokens_for_everybody() {
        let constant = format!("const KEY = {};", private());
        let other = format!(
            "module.exports = {{ jwt: {{}}, privateKey: {} }};",
            private()
        );
        let fallback = format!("process.env.JWT_KEY || {}", private());
        let cases = [
            (
                vec![("server.js", signing("", &private()))],
                Severity::Critical,
            ),
            (
                vec![("server.js", signing(&constant, "KEY"))],
                Severity::Critical,
            ),
            (
                vec![
                    (
                        "server.js",
                        signing("const keys = require('./keys');", "keys.privateKey"),
                    ),
                    ("keys.js", other),
                ],
                Severity::Critical,
            ),
            (vec![("server.js", signing("", &fallback))], Severity::High),
            (
                vec![
                    (
                        "server.js",
                        signing(
                            "const KEY = fs.readFileSync(path.join(__dirname, 'keys/jwt.pem'));",
                            "KEY",
                        ),
                    ),
                    ("keys/jwt.pem", pem("RSA PRIVATE KEY", PRIVATE)),
                ],
                Severity::Critical,
            ),
        ];
        for (mut files, severity) in cases {
            files.push(today());
            let found = found(&files);
            let [finding] = found.as_slice() else {
                panic!("one finding, not {found:#?} in {files:#?}");
            };
            assert_eq!(finding.severity, severity);
            assert_eq!(finding.sink.api, "jsonwebtoken.verify");
            assert_eq!(finding.entry.as_deref(), Some("GET /me"));
            assert!(is_about_a_key(finding), "{finding:#?}");
        }
        // Where the key is comes first in the trace.
        let files = [
            (
                "src/server.js",
                signing("const keys = require('./keys');", "keys.privateKey"),
            ),
            (
                "src/keys.js",
                format!("\nexports.privateKey = {};\n", private()),
            ),
            today(),
        ];
        let found = found(&files);
        let place = found.first().and_then(|finding| finding.trace.first());
        let place = place.map(|step| (step.file.as_deref(), step.line));
        assert_eq!(place, Some((Some("src/keys.js"), 2)));
    }

    #[test]
    fn a_key_that_nobody_can_sign_with_is_no_finding() {
        let read = signing("const KEY = fs.readFileSync('keys/jwt.pem');", "KEY");
        let key = || pem("RSA PRIVATE KEY", PRIVATE);
        let quiet = |files: Vec<(&str, String)>| {
            let mut files = files;
            files.push(today());
            let found = found(&files);
            assert!(found.is_empty(), "{found:#?} in {files:#?}");
        };
        // From the environment, from a file that is not there, or that Git leaves out.
        quiet(vec![("server.js", signing("", "process.env.JWT_KEY"))]);
        quiet(vec![("server.js", read.clone())]);
        quiet(vec![
            ("server.js", read.clone()),
            ("keys/jwt.pem", key()),
            (".gitignore", "*.pem\n".to_owned()),
        ]);
        // Of a test, of an example, a locked one, and a stand-in.
        let of_a_test = read.replace("keys/jwt.pem", "test/fixtures/jwt.pem");
        quiet(vec![
            ("server.js", of_a_test),
            ("test/fixtures/jwt.pem", key()),
        ]);
        let example = read.replace("keys/jwt.pem", "keys/jwt.pem.example");
        quiet(vec![
            ("server.js", example),
            ("keys/jwt.pem.example", key()),
        ]);
        let locked = format!("{{ key: {}, passphrase: process.env.WORD }}", private());
        quiet(vec![("server.js", signing("", &locked))]);
        let stand_in = literal("RSA PRIVATE KEY", "MIIEpAIBAAKCAQEA...");
        quiet(vec![("server.js", signing("", &stand_in))]);
        // The app checks its tokens with something else: this key is for another service.
        let elsewhere =
            signing("", &private()).replace("process.env.JWT_PUBLIC_KEY", "process.env.JWT_SECRET");
        quiet(vec![(
            "server.js",
            elsewhere.replace("publicKey", "secret"),
        )]);
        let another = signing("", &private()).replace(
            "process.env.JWT_PUBLIC_KEY",
            &literal("PUBLIC KEY", OTHER_PUBLIC),
        );
        quiet(vec![("server.js", another)]);
    }

    #[test]
    fn a_public_key_in_the_code_is_no_secret() {
        let checked = signing("", "process.env.JWT_KEY")
            .replace("process.env.JWT_PUBLIC_KEY", &literal("PUBLIC KEY", PUBLIC));
        assert!(found(&[("server.js", checked.clone()), today()]).is_empty());
        // With the private one beside it, it is.
        let both = checked.replace("process.env.JWT_KEY", &private());
        assert_eq!(found(&[("server.js", both), today()]).len(), 1);
    }

    #[test]
    fn keys_of_jose_and_jws_sign_as_well() {
        let jose = format!(
            "import {{ SignJWT, importPKCS8, importSPKI, jwtVerify }} from 'jose';
             import express from 'express'; const app = express();
             const publicKey = await importSPKI(process.env.JWT_PUBLIC_KEY, 'ES256');
             const auth = async (req, res, next) => {{
               try {{ req.user = (await jwtVerify(req.headers.authorization.slice(7), publicKey)).payload; next(); }}
               catch {{ res.sendStatus(401); }}
             }};
             app.post('/login', async (req, res) => {{
               const key = await importPKCS8({}, 'ES256');
               res.json(await new SignJWT({{ id: 1 }}).setProtectedHeader({{ alg: 'ES256' }}).sign(key));
             }});
             app.get('/me', auth, (req, res) => res.json(req.user));",
            literal("EC PRIVATE KEY", EC)
        );
        let jws = format!(
            "const jws = require('jws'); const app = require('express')();
             const auth = (req, res, next) => jws.verify(req.headers.authorization, 'RS256', process.env.PUBLIC_KEY) ? next() : res.sendStatus(401);
             app.post('/login', (req, res) => res.json(jws.sign({{ header: {{ alg: 'RS256' }}, payload: {{ id: 1 }}, privateKey: {} }})));
             app.get('/me', auth, (req, res) => res.json(1));",
            private()
        );
        for (file, text, package) in [("server.mjs", jose, "jose"), ("server.js", jws, "jws")] {
            let found = found(&[(file, text), manifest(&[(package, "4.0.0")])]);
            let entries: Vec<_> = found.iter().map(|f| f.entry.as_deref()).collect();
            assert_eq!(entries, [Some("GET /me")], "{package}: {found:#?}");
        }
    }

    const MIDDLEWARE: &str =
        "const expressJwt = require('express-jwt'); const app = require('express')();
        const publicKey = require('fs').readFileSync('jwt.pub', 'utf8');
        app.get('/me', expressJwt({ secret: publicKey }), (req, res) => res.json(req.user));";
    const CALL: &str = "const jwt = require('jsonwebtoken'); const app = require('express')();
        app.get('/me', (req, res) => jwt.verify(req.headers.authorization, KEY, (e, user) => res.json(user)));";
    const JWS: &str = "import jws from 'jws'; import express from 'express'; const app = express();
        app.get('/me', (req, res) => res.json((jws.verify as any)(req.headers.authorization, process.env.KEY)));";

    fn notes(files: &[(&str, String)]) -> Vec<String> {
        let found = found(files);
        for finding in &found {
            assert_eq!(finding.entry.as_deref(), Some("GET /me"), "{finding:#?}");
        }
        let steps = found.into_iter().flat_map(|finding| finding.trace);
        let steps = steps.map(|step| step.note);
        steps.filter(|note| note != PUBLIC_KEY_TEXT).collect()
    }

    #[test]
    fn an_old_library_lets_the_token_choose_its_algorithm() {
        let public = CALL.replace("KEY", "process.env.JWT_PUBLIC_KEY");
        let secret = CALL.replace("KEY", "process.env.JWT_SECRET");
        let both = vec![UNSIGNED, PUBLIC_KEY];
        type Case<'a> = (&'a str, String, (&'a str, &'a str), Vec<&'a str>);
        let cases: [Case; 14] = [
            (
                "a.js",
                MIDDLEWARE.to_owned(),
                ("express-jwt", "0.1.3"),
                both.clone(),
            ),
            (
                "a.js",
                MIDDLEWARE.to_owned(),
                ("express-jwt", "^1.0.0"),
                vec![PUBLIC_KEY],
            ),
            (
                "a.js",
                MIDDLEWARE.to_owned(),
                ("express-jwt", "^5.0.0"),
                vec![],
            ),
            ("a.js", MIDDLEWARE.to_owned(), ("express-jwt", "*"), vec![]),
            ("a.js", public.clone(), ("jsonwebtoken", "0.4.0"), both),
            (
                "a.js",
                public.clone(),
                ("jsonwebtoken", "~4.1.0"),
                vec![PUBLIC_KEY],
            ),
            // The newest that this range allows is no old one.
            ("a.js", public.clone(), ("jsonwebtoken", "^4.0.0"), vec![]),
            ("a.js", public, ("jsonwebtoken", "9.0.0"), vec![]),
            // Without a key that everybody has, only a token without a signature is worth something.
            (
                "a.js",
                secret.clone(),
                ("jsonwebtoken", "0.4.0"),
                vec![UNSIGNED],
            ),
            ("a.js", secret, ("jsonwebtoken", "4.0.0"), vec![]),
            ("a.ts", JWS.to_owned(), ("jws", "0.2.6"), vec![UNSIGNED]),
            ("a.ts", JWS.to_owned(), ("jws", "^2.0.0"), vec![UNSIGNED]),
            ("a.ts", JWS.to_owned(), ("jws", "3.2.2"), vec![]),
            // With an algorithm it is the form of the new versions.
            (
                "a.ts",
                JWS.replace("process.env", "'RS256', process.env"),
                ("jws", "0.2.6"),
                vec![],
            ),
        ];
        for (file, text, package, expected) in cases {
            let found = notes(&[(file, text), manifest(&[package])]);
            assert_eq!(found, expected, "{package:?}");
        }
    }

    #[test]
    fn a_check_of_the_header_s_algorithm_is_a_pinned_one() {
        let checked = CALL.replace("KEY", "process.env.JWT_PUBLIC_KEY").replace(
            "(req, res) => ",
            "(req, res) => jwt.decode(req.headers.authorization, { complete: true }).header.alg === 'RS256' && ",
        );
        let old = || manifest(&[("jsonwebtoken", "0.4.0")]);
        assert_eq!(notes(&[("a.js", checked), old()]), Vec::<String>::new());
    }

    #[test]
    fn the_text_of_a_public_key_in_the_repository_is_named() {
        let files = [
            ("server/a.js", MIDDLEWARE.to_owned()),
            ("jwt.pub", pem("PUBLIC KEY", PUBLIC)),
            manifest(&[("express-jwt", "^1.0.0")]),
        ];
        let found = found(&files);
        let step = found.first().and_then(|finding| finding.trace.last());
        let place = step.map(|step| (step.file.as_deref(), step.note.as_str()));
        assert_eq!(place, Some((Some("jwt.pub"), PUBLIC_KEY_TEXT)));
    }

    #[test]
    fn a_lock_file_says_which_version_of_a_range_runs() {
        let app = CALL.replace("KEY", "process.env.JWT_PUBLIC_KEY");
        let npm = |version: &str| {
            let lock = serde_json::json!({ "lockfileVersion": 3, "packages": {
                "node_modules/jsonwebtoken": { "version": version } } });
            ("package-lock.json", lock.to_string())
        };
        let yarn = |version: &str| {
            (
                "yarn.lock",
                format!("jsonwebtoken@^4.0.0:\n  version \"{version}\"\n"),
            )
        };
        let pnpm = |version: &str| {
            (
                "pnpm-lock.yaml",
                format!("packages:\n\n  /jsonwebtoken@{version}:\n    x: 1\n"),
            )
        };
        // It need not be asked for: another package can bring it.
        let brought = [("a.js", app.clone()), manifest(&[]), npm("4.1.0")];
        assert_eq!(notes(&brought), [PUBLIC_KEY]);
        for lock in [npm, yarn, pnpm] {
            let asked = || manifest(&[("jsonwebtoken", "^4.0.0")]);
            let old = notes(&[("a.js", app.clone()), asked(), lock("4.1.0")]);
            assert_eq!(old, [PUBLIC_KEY]);
            let new = notes(&[("a.js", app.clone()), asked(), lock("4.2.2")]);
            assert_eq!(new, Vec::<String>::new());
        }
    }

    #[test]
    fn a_middleware_made_in_another_file_leads_to_the_route_it_guards() {
        for (made, used) in [
            (
                "exports.guard = () => expressJwt({ secret: publicKey });",
                "auth.guard()",
            ),
            (
                "const guard = expressJwt({ secret: publicKey }).unless({ path: ['/'] }); module.exports = { guard };",
                "auth.guard",
            ),
        ] {
            let auth = format!(
                "const expressJwt = require('express-jwt'); const publicKey = process.env.KEY; {made}"
            );
            let app = format!(
                "const app = require('express')(); const auth = require('./lib/auth');
                 app.get('/me', {used}, (req, res) => res.json(req.user));"
            );
            let files = [
                ("lib/auth.js", auth),
                ("app.js", app),
                manifest(&[("express-jwt", "0.1.3")]),
            ];
            assert_eq!(notes(&files), [UNSIGNED, PUBLIC_KEY], "{made}");
        }
        // For every path below one.
        let app = "const expressJwt = require('express-jwt'); const app = require('express')();
                   app.use('/api', expressJwt({ secret: process.env.KEY }));";
        let found = found(&[
            ("app.js", app.to_owned()),
            manifest(&[("express-jwt", "0.1.3")]),
        ]);
        let entries: Vec<_> = found.iter().map(|f| f.entry.as_deref()).collect();
        assert_eq!(entries, [Some("USE /api")]);
    }

    #[test]
    fn a_check_for_every_path_is_shown_by_a_route_behind_it() {
        let app = |uses: &str| {
            let text = format!(
                "const expressJwt = require('express-jwt'); const app = require('express')();
                 const guard = expressJwt({{ secret: process.env.KEY }});
                 const other = expressJwt({{ secret: process.env.OTHER }});
                 app.get('/early', (req, res) => res.json(1));
                 {uses}
                 app.get('/news', (req, res) => res.json(1));
                 app.get('/mine', needsUser, (req, res) => res.json(1));"
            );
            let files = [("app.js", text), manifest(&[("express-jwt", "0.1.3")])];
            let found = found(&files);
            let entries = found.into_iter().map(|finding| finding.entry);
            entries.collect::<Vec<_>>()
        };
        let mine = Some("GET /mine".to_owned());
        assert_eq!(app("app.use(guard);"), [mine, None]);
        // Which of two took the token, no answer tells.
        let all = Some("USE /".to_owned());
        assert_eq!(app("app.use(guard); app.use(other);"), [all.clone(), all]);
    }

    #[test]
    fn a_range_has_an_oldest_and_a_newest_version() {
        const ANY: u64 = u64::MAX;
        for (spec, expected) in [
            ("4.1.2", Some(((4, 1, 2), (4, 1, 2)))),
            ("^4.1.2", Some(((4, 1, 2), (4, ANY, ANY)))),
            ("^0.4.0", Some(((0, 4, 0), (0, 4, ANY)))),
            ("^0.0.3", Some(((0, 0, 3), (0, 0, 3)))),
            ("~4.1", Some(((4, 1, 0), (4, 1, ANY)))),
            ("4.x", Some(((4, 0, 0), (4, ANY, ANY)))),
            ("4", Some(((4, 0, 0), (4, ANY, ANY)))),
            (">=4.0.0", None),
            ("latest", None),
            ("*", None),
            ("git+https://example.com/a.git", None),
        ] {
            assert_eq!(range(spec), expected, "{spec}");
        }
    }
}

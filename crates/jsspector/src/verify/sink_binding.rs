//! Runtime binding between a static finding and the exact sink expression it names.
//!
//! Dynamic effects alone are not enough: a route can contain two file reads, outbound requests or
//! database calls, and a payload can accidentally exercise the other one.  The verifier therefore
//! wraps the source expression at the finding's file/line/column with a controller-owned marker and
//! requires that marker during the same driven request as the exploit signal.

use super::arrives::Mark;
use jss_core::Finding;
use jss_frontend::Reading;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// Shared by the preload and the controller.  The file lives only in the disposable verifier
/// runtime (`/tmp` is a container tmpfs, and local verification owns it under its fixture lock).
pub const HIT_FILE: &str = "/tmp/jsspector-sink-hits";

/// Holds an app back that has its markers from [`RECORDER_JS`], until it is started once more.
pub const HOLD: &str = "/jss-hold";

/// A deliberately tiny preload.  Unlike the launch compatibility shim, this changes no module
/// resolution and patches no application API; it only exposes a non-enumerable synchronous marker
/// used by the expression inserted below.
pub const PRELOAD_JS: &str = r#"
'use strict';
const fs = require('fs');
try {
  Object.defineProperty(globalThis, '__jsspectorRecordSink', {
    configurable: true,
    enumerable: false,
    value: function (token) {
      if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{8,160}$/.test(token)) return;
      try { fs.appendFileSync('/tmp/jsspector-sink-hits', token + '\n'); } catch (e) {}
    },
  });
} catch (e) {}
"#;

/// The same marker, which also writes down what a call was given (see [`super::arrives`]). It comes to
/// the app with the marks, behind the install of its packages: the image of an app keeps the layers
/// before, and nothing has to be downloaded again.
///
/// It only reads: members that hold plain data, never a getter, a proxy or a method of the project.
/// It writes the arguments that hold a word of the look, a few calls long and cut on both sides.
///
/// An app can have the markers of many findings. Only the beginning of the file is read, so each of
/// them writes a few times during a request, and says with each line which one it is.
pub const RECORDER_JS: &str = r#"
'use strict';
const fs = require('fs');
// Nothing can be built in the container of an app that ends as it starts: with this file it waits.
if (!process.env.JSS_BUILD && fs.existsSync('/jss-hold')) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1800000);
}
const FILE = '/tmp/jsspector-sink-hits';
const HITS = 20, CALLS = 5, NODES = 2000, BEFORE = 4000, AFTER = 400;
const types = require('util').types;         // from Node 10 on
const isProxy = types ? types.isProxy : () => false;
const markers = new Map();
let known = { ino: 0, size: 0 };
function look(args, unread, letters, number, index) {
  const first = 'jq' + letters, second = 'jz' + letters, found = [];
  let left = NODES, program, shell;
  const text = (value, path, last) => {
    // Some letters are longer in lower case (İ), and every place behind one would be off.
    const lower = value.replace(/[A-Z]+/g, (it) => it.toLowerCase());
    let from = lower.indexOf(first), to = -1;
    if (from >= 0) {
      const again = lower.indexOf(first, from + 1), end = lower.indexOf(second, from);
      to = end >= 0 && (again < 0 || end < again) ? end + second.length : from + first.length;
    } else if ((from = lower.indexOf(second)) >= 0) {
      to = from + second.length;
    } else if ((from = value.indexOf(number)) >= 0) {
      to = from + number.length;
    } else return;
    found.push({
      p: path, b: value.slice(Math.max(0, from - BEFORE), from), v: value.slice(from, to),
      a: value.slice(to, to + AFTER), o: typeof last === 'string' ? last.slice(0, 20) : undefined,
    });
  };
  const walk = (value, path, depth, last) => {
    if (left-- <= 0 || depth > 5) return;
    if (typeof value === 'string') return text(value, path, last);
    if (typeof value === 'number' || typeof value === 'bigint') return text(String(value), path);
    if (typeof value !== 'object' || value === null) return;
    if (isProxy(value)) { unread++; return; }
    if (value instanceof Uint8Array) {
      return text(Buffer.from(value.buffer, value.byteOffset, Math.min(value.byteLength, 65536)).toString(), path);
    }
    if (value instanceof URL) return text(value.href, path);
    let before;
    for (const key of Object.keys(value).slice(0, 200)) {
      const member = Object.getOwnPropertyDescriptor(value, key);
      if (!member || !('value' in member)) continue;
      walk(member.value, path + '.' + key, depth + 1, before);
      before = member.value;
      if (depth === 0 && key === 'shell' && before) shell = true;
    }
  };
  args.forEach((value, at) => {
    walk(value, String(index[at]), 0);
    if (index[at] === 0 && typeof value === 'string') program = value.slice(0, 200);
  });
  return { u: unread, f: found.slice(0, 8), w: program, s: shell };
}
try {
  Object.defineProperty(globalThis, '__jsspectorRecordSink', {
    configurable: true,
    enumerable: false,
    value: function (token, args, unread, letters, number, index) {
      if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{8,160}$/.test(token)) return;
      try {
        const passed = !Array.isArray(args);
        // The file is removed before each request. Another process of the app may have made the new one.
        if (passed) {
          let now;
          try { now = fs.statSync(FILE); } catch (e) {}
          if (!now || now.ino !== known.ino || now.size < known.size) markers.clear();
        }
        const own = markers.get(token) || { hits: 0, shown: 0, blank: 0 };
        markers.set(token, own);
        if (passed) {
          if (own.hits++ < HITS) fs.appendFileSync(FILE, token + '\n');
          known = fs.statSync(FILE);
          return;
        }
        if (own.shown >= CALLS) return;
        const seen = look(args, unread, letters, number, index);
        if (seen.f.length) own.shown++;
        else if (own.blank++ >= CALLS) return;
        fs.appendFileSync(FILE, 'LOOK ' + JSON.stringify(Object.assign({ t: token }, seen)) + '\n');
      } catch (e) {}
    },
  });
} catch (e) {}
"#;

#[derive(Debug, Clone)]
pub struct Binding {
    pub file: String,
    pub api: String,
    pub arg: String,
    pub line: u32,
    pub col: u32,
    pub token: String,
    pub callback_url: String,
    /// What the code calls the sink: its API, or the name that the file gave it.
    name: String,
    /// The words that the marker looks for in the arguments, for a class with a look.
    pub look: Option<Mark>,
}

impl Binding {
    pub fn for_finding(finding: &Finding, token: String, callback_url: String) -> Self {
        Self {
            file: finding
                .sink
                .file
                .clone()
                .unwrap_or_else(|| finding.file.clone()),
            api: finding.sink.api.clone(),
            name: finding.sink.api.clone(),
            arg: finding.sink.arg.clone(),
            line: finding.sink.line,
            col: finding.sink.col,
            token,
            callback_url,
            look: None,
        }
    }

    /// This binding for `original`, the file as it was scanned, with the name that the sink has there.
    /// A package that is a function has no name of its own (`axios(config)` is `http-client`), and an
    /// import can rename any. Only the call at the recorded place that is given the recorded argument
    /// tells.
    fn named_in(mut self, original: &str) -> Self {
        if self.locate(original).is_err()
            && let Some(name) = self.written_name(original)
        {
            self.name = name;
        }
        self
    }

    fn written_name(&self, original: &str) -> Option<String> {
        let start = line_col_offset(original, self.line, self.col)?;
        let open = find_call_open(original, start).filter(|_| is_code_offset(original, start))?;
        let callee = original.get(start..open)?.split('<').next()?.trim_end();
        let arguments = original.get(open..matching_delimiter(original, open, b'(', b')')?)?;
        let argument = normalized_argument(&self.arg);
        let is_name = callee.chars().all(|ch| is_identifier(ch) || ch == '.');
        let given = !argument.is_empty() && normalize(arguments).contains(&argument);
        (is_name && given && !callee.is_empty()).then(|| callee.to_owned())
    }

    /// Instruments this binding's exact expression in `source`.  A fix candidate is passed through
    /// this same function before it is relaunched; inability to bind the changed source is an
    /// inconclusive fix proof, never evidence that the exploit disappeared.
    pub fn instrument_original(&mut self, source: &str) -> Result<String, String> {
        let place = self.settle(source)?;
        self.wrapped(source, place)
    }

    /// Finds the expression in `source`, the file as it was scanned, and keeps the name and the place that
    /// it has there.
    pub fn settle(&mut self, source: &str) -> Result<(usize, usize), String> {
        *self = self.clone().named_in(source);
        let (start, end) = self.locate(source)?;
        if let Some((line, col)) = offset_line_col(source, start) {
            self.line = line;
            self.col = col;
        }
        Ok((start, end))
    }

    pub fn instrument(&self, source: &str) -> Result<String, String> {
        if source.contains("__jsspectorRecordSink") && source.contains(&self.token) {
            return Ok(source.to_owned());
        }
        self.wrapped(source, self.locate(source)?)
    }

    fn wrapped(&self, source: &str, (start, end): (usize, usize)) -> Result<String, String> {
        let mut marker = marker_expression(&self.token, &self.callback_url);
        if makes_a_token_check(&self.api) {
            let made = source.get(start..end).unwrap_or_default();
            let marked = marked_middleware(made, &marker, is_typescript(&self.file));
            let guard = if needs_asi_guard(source, start) {
                ";"
            } else {
                ""
            };
            let mut source = source.to_owned();
            source.replace_range(start..end, &format!("{guard}{marked}"));
            return Ok(source);
        }
        let mut source = std::borrow::Cow::Borrowed(source);
        let mut end = end;
        if let Some(mark) = &self.look
            && let Some((front, call)) = look_expression(
                &self.token,
                mark,
                source.get(start..end).unwrap_or_default(),
                is_typescript(&self.file),
            )
        {
            marker.push(',');
            marker.push_str(&front);
            source.to_mut().replace_range(start..end, &call);
            end = start + call.len();
        }
        instrument_range(&source, start, end, &marker)
            .ok_or_else(|| self.failure("the selected sink could not be instrumented"))
    }

    /// The call in `changed` with the name that the sink has in `original`, when it is the only one
    /// on the lines that stand in its place. The API and the recorded argument tell less: `app.get`
    /// has the ones of an `axios.get` in its handler.
    fn in_its_place(&self, original: &str, changed: &str) -> Option<(usize, usize)> {
        let (start, end) = self.locate(original).ok()?;
        let name = original.get(start..end)?.split('(').next()?;
        let (first, last) = mapped_lines(original, changed, self.line)?;
        let (from, _) = line_window(changed, first, 0);
        let (_, to) = line_window(changed, last, 0);
        let calls = expression_candidates(changed, &self.name, &api_leaf(&self.name), from, to);
        let mut calls = calls.into_iter().filter(|(start, _)| {
            let call = changed.get(*start..).and_then(|it| it.strip_prefix(name));
            call.is_some_and(|arguments| arguments.starts_with('('))
        });
        calls.next().filter(|_| calls.next().is_none())
    }

    /// Instruments a fix candidate `changed` derived from `original`. The sink is searched for where
    /// it is now, not where it was: a candidate that adds a helper above the sink shifts it by more
    /// than the local search radius, and in a file with several calls to the same API the
    /// whole-file fallback is then ambiguous. The candidate's own line diff tells exactly where the
    /// original sink line went, so the same fail-closed search runs around that line instead.
    /// When the line moved, the stale coordinate is not even a fallback worth trusting first: its
    /// nearest compatible call can be a sibling call to the same API.
    pub fn instrument_changed(&self, original: &str, changed: &str) -> Result<String, String> {
        if !changed.contains(&self.token)
            && let Some(call) = self.in_its_place(original, changed)
        {
            return self.wrapped(changed, call);
        }
        match self.shifted(original, changed) {
            Some(moved) => moved
                .instrument(changed)
                .or_else(|_| self.instrument(changed)),
            None => self.instrument(changed),
        }
    }

    /// Whether the sink can still be located in a candidate, searching around where the candidate's
    /// diff moved the original sink line (see [`Self::instrument_changed`]).
    pub fn is_present_changed(&self, original: &str, changed: &str) -> bool {
        self.in_its_place(original, changed).is_some()
            || self
                .shifted(original, changed)
                .is_some_and(|moved| moved.is_present(changed))
            || self.is_present(changed)
    }

    /// The source text of the sink expression in the candidate `changed`, when a call to the
    /// sink API still starts on the line the candidate's diff moved the original sink line to.
    /// `None` when the sink there was replaced or removed: a call to the same API elsewhere in
    /// the file is a different call, never the sink.
    pub fn changed_expression(&self, original: &str, changed: &str) -> Option<String> {
        let named = self.clone().named_in(original);
        if let Some((start, end)) = named.in_its_place(original, changed) {
            return changed.get(start..end).map(str::to_owned);
        }
        let (first, last) = mapped_lines(original, changed, self.line)?;
        let moved = Self {
            line: first,
            ..named
        };
        let (start, end) = moved.locate(changed).ok()?;
        let at = offset_line_col(changed, start)?.0;
        if !(first..=last).contains(&at) {
            return None;
        }
        changed.get(start..end).map(str::to_owned)
    }

    /// This binding with its line moved to where the candidate's line diff puts the original sink
    /// line; `None` when the line did not move.
    fn shifted(&self, original: &str, changed: &str) -> Option<Self> {
        let line = mapped_line(original, changed, self.line)?;
        (line != self.line).then(|| Self {
            line,
            ..self.clone()
        })
    }

    /// Whether the exact statically selected sink can still be located after a source change.
    /// Fix proof uses this only after a strong functional control authorizes replacing the sink;
    /// an ambiguous or merely shifted sink therefore remains instrumented or fails closed.
    pub fn is_present(&self, source: &str) -> bool {
        self.locate(source).is_ok()
    }

    fn locate(&self, source: &str) -> Result<(usize, usize), String> {
        if let Some(exact) = line_col_offset(source, self.line, self.col)
            && is_code_offset(source, exact)
            && let Some(range) =
                expression_range(source, member_expression_start(source, exact), &self.name)
        {
            return Ok(range);
        }

        // A candidate can insert a few lines before the sink. Search the local neighborhood first,
        // but never choose the first textual API match: two calls to the same API are common. The
        // scanner's recorded argument disambiguates them. If it cannot, binding fails closed.
        let leaf = api_leaf(&self.name);
        let (from, to) = line_window(source, self.line, 16);
        if !leaf.is_empty() {
            let local = expression_candidates(source, &self.name, &leaf, from, to);
            if let Some(range) = select_candidate(source, &local, &self.arg) {
                return Ok(range);
            }
            // A fix often introduces a validated variable and feeds that to the same call. The
            // scanner's recorded argument then no longer textually matches, even though the sink
            // stayed in place. When an argument was recorded, bind the uniquely nearest compatible
            // call in the tight line window; ties still fail closed, and an argument-less/stale
            // finding never gains this fallback.
            if !normalized_argument(&self.arg).is_empty()
                && let Some(range) = uniquely_nearest(source, &local, self.line)
            {
                return Ok(range);
            }

            // Generated/cross-file summaries can retain a stale line after a build rewrites the
            // module. A whole-file fallback is safe only when the argument identifies one call or
            // there is exactly one compatible expression in the file.
            let all = expression_candidates(source, &self.name, &leaf, 0, source.len());
            if let Some(range) = select_candidate(source, &all, &self.arg) {
                return Ok(range);
            }
        }
        Err(self.failure("the exact sink expression could not be located after the source changed"))
    }

    pub fn evidence(&self) -> String {
        format!(
            "the same request executed the planned sink `{}:{}:{}` (`{}`), observed by a controller-injected runtime marker",
            self.file, self.line, self.col, self.api
        )
    }

    fn failure(&self, why: &str) -> String {
        format!(
            "exact runtime binding for `{}:{}:{}` (`{}`) failed: {why}",
            self.file, self.line, self.col, self.api
        )
    }
}

/// `source`, the file as it was scanned, with the markers of all `bindings`, each at its place there. `None`
/// when that would be no program any more, or when none of them could be put in.
pub fn instrument_all(
    source: &str,
    bindings: &BTreeMap<(usize, usize), Binding>,
) -> Option<String> {
    // From the end to the start, and of two that begin together the shorter one first: a marker then moves
    // nothing that is still to be marked but the end of an expression around it.
    let mut places: Vec<(usize, usize, &Binding)> = bindings
        .iter()
        .map(|((start, end), binding)| (*start, *end, binding))
        .collect();
    places.sort_by_key(|(start, end, _)| (std::cmp::Reverse(*start), *end));
    let mut text = source.to_owned();
    while !places.is_empty() {
        let (start, end, binding) = places.remove(0);
        let Ok(marked) = binding.wrapped(&text, (start, end)) else {
            continue;
        };
        let grown = marked.len() - text.len();
        let guard = usize::from(needs_asi_guard(&text, start));
        for (from, to, _) in &mut places {
            if *to >= end {
                *to += grown;
                *from += if *from == start { guard } else { 0 };
            }
        }
        text = marked;
    }
    if text == source {
        return None;
    }
    let file = &bindings.values().next()?.file;
    let (before, after) = (
        jss_frontend::syntax_errors(file, source)?,
        jss_frontend::syntax_errors(file, &text)?,
    );
    if after > before {
        return None;
    }
    Some(quieted(&text))
}

/// `source`, which has a marker in it, for a build that stops at what a linter says of a file: `next build`
/// does, and the marker is in nobody's style. The line numbers stay what they are.
pub fn quieted(source: &str) -> String {
    const QUIET: &str = "/* eslint-disable */ ";
    if !source.contains("__jsspectorRecordSink") || source.contains(QUIET) {
        return source.to_owned();
    }
    let first_line = source.strip_prefix("#!").and_then(|_| source.find('\n'));
    let mark = source
        .starts_with('\u{feff}')
        .then_some('\u{feff}'.len_utf8());
    let at = first_line.map_or(mark.unwrap_or_default(), |end| end + 1);
    let mut quiet = source.to_owned();
    quiet.insert_str(at, QUIET);
    quiet
}

/// The 1-based line of `changed` that original `line` became: the same line when the candidate kept
/// it, or the first line written in its place when the candidate rewrote it.
fn mapped_line(original: &str, changed: &str, line: u32) -> Option<u32> {
    use super::fix::Op;
    let wanted = usize::try_from(line).ok()?;
    let (mut old, mut new) = (0usize, 0usize);
    for (op, _) in super::fix::line_ops(original, changed) {
        match op {
            Op::Same => {
                old += 1;
                new += 1;
                if old == wanted {
                    return u32::try_from(new).ok();
                }
            }
            Op::Removed => {
                old += 1;
                if old == wanted {
                    return u32::try_from(new + 1).ok();
                }
            }
            Op::Added => new += 1,
        }
    }
    None
}

/// The 1-based lines of `changed` that original `line` became: itself when the candidate kept it,
/// or the lines the candidate wrote in its place when it rewrote it. `None` when the line was
/// deleted with nothing in its place, or is past the end.
fn mapped_lines(original: &str, changed: &str, line: u32) -> Option<(u32, u32)> {
    use super::fix::Op;
    let wanted = usize::try_from(line).ok()?;
    let (mut old, mut new) = (0usize, 0usize);
    let mut replaced: Option<(usize, usize)> = None;
    for (op, _) in super::fix::line_ops(original, changed) {
        match op {
            Op::Same => {
                if replaced.is_some() {
                    break;
                }
                old += 1;
                new += 1;
                if old == wanted {
                    let new = u32::try_from(new).ok()?;
                    return Some((new, new));
                }
            }
            Op::Removed => {
                old += 1;
                if old == wanted {
                    replaced = Some((new + 1, new));
                }
            }
            Op::Added => {
                new += 1;
                if let Some((_, last)) = replaced.as_mut() {
                    *last = new;
                }
            }
        }
    }
    let (first, last) = replaced?;
    (last >= first).then_some((u32::try_from(first).ok()?, u32::try_from(last).ok()?))
}

fn uniquely_nearest(
    source: &str,
    candidates: &[(usize, usize)],
    expected_line: u32,
) -> Option<(usize, usize)> {
    let mut ranked: Vec<_> = candidates
        .iter()
        .copied()
        .filter_map(|range| {
            let line = offset_line_col(source, range.0)?.0;
            Some((line.abs_diff(expected_line), range))
        })
        .collect();
    ranked.sort_by_key(|(distance, range)| (*distance, range.0));
    let (distance, best) = *ranked.first()?;
    (ranked.get(1).is_none_or(|(next, _)| *next != distance)).then_some(best)
}

fn marker_expression(token: &str, callback_url: &str) -> String {
    let token = js(token);
    let callback = js(callback_url);
    // `Function('return this')()` is valid in both old CommonJS and strict TypeScript source and
    // avoids introducing DOM globals into a server project's type-check.  A browser CSP can reject
    // it; that is caught and makes binding absent (hence inconclusive), not falsely verified.
    format!(
        "(function(){{try{{var g=Function('return this')();var f=g['__jsspectorRecordSink'];if(typeof f==='function'){{f({token})}}else{{var I=g['Image'];if(typeof I==='function'){{var i=new I();i.src={callback}}}else{{var q=g['fetch'];if(typeof q==='function'){{var p=q({callback});if(p&&typeof p.catch==='function')p.catch(function(){{}})}}}}}}}}catch(e){{}}}})()"
    )
}

/// Whether the call only makes the middleware that checks the tokens of later requests
/// (`expressjwt({ secret })`).
fn makes_a_token_check(api: &str) -> bool {
    api.starts_with("express-jwt")
}

/// `made`, which gives a middleware, with the marker in each call of that one: the call here runs
/// once, when the app starts, and says nothing about a request. What the middleware has besides
/// (`.unless`) stays.
fn marked_middleware(made: &str, marker: &str, typescript: bool) -> String {
    let (head, any) = match typescript {
        true => ("<T>(m:T):T", ":any"),
        false => ("(m)", ""),
    };
    format!(
        "(function{head}{{try{{var P{any}=Function('return this')()['Proxy'],h{any}=m;return P&&typeof h==='function'?new P(h,{{apply:function(t{any},s{any},a{any}){{{marker};return t.apply(s,a)}}}}):m}}catch(e){{return m}}}})({made})"
    )
}

/// Shows the marker the arguments of `call`: what stands in front of the call for this, and the call
/// itself. An argument that can be read twice is named once more, in front. They are arguments of
/// the function there too, so that `this` and the types that TypeScript narrowed stay what they are
/// in the call. Any other one goes through a function that hands it on: it runs once, in its turn.
/// In TypeScript that function names its type, or `'pipe'` would come out as any `string` and a
/// project that stops at a type error would keep running without the marker.
fn look_expression(
    token: &str,
    mark: &Mark,
    call: &str,
    typescript: bool,
) -> Option<(String, String)> {
    let takes = if typescript { "<T>(a:T):T" } else { "(a)" };
    let show = |unread: isize, places: &str| {
        format!(
            "var f=Function('return this')()['__jsspectorRecordSink'];if(typeof f==='function')f({},{},{unread},{},{},[{places}])",
            js(token),
            if unread < 0 { "[a]" } else { "a" },
            js(&mark.letters),
            js(&mark.number),
        )
    };
    let arguments = jss_frontend::call_arguments(call)?;
    let (mut read, mut places) = (Vec::new(), Vec::new());
    let mut unread = 0;
    let mut handed_on = call.to_owned();
    for (index, (place, reading)) in arguments.iter().enumerate().rev() {
        let text = call.get(place.clone())?;
        match reading {
            Reading::Function => {}
            Reading::Again => {
                read.push(text);
                places.push(index.to_string());
            }
            Reading::Never => {
                unread += 1;
                if !text.starts_with("...") {
                    handed_on.replace_range(
                        place.clone(),
                        &format!(
                            "(function{takes}{{try{{{}}}catch(e){{}}return a}})({text})",
                            show(-1, &index.to_string())
                        ),
                    );
                }
            }
        }
    }
    if read.is_empty() && unread == 0 {
        return None;
    }
    read.reverse();
    places.reverse();
    let front = format!(
        "(function(a){{try{{{}}}catch(e){{}}}})([{}])",
        show(unread, &places.join(",")),
        read.join(",")
    );
    Some((front, handed_on))
}

fn is_typescript(file: &str) -> bool {
    [".ts", ".tsx", ".mts", ".cts"]
        .iter()
        .any(|ending| file.ends_with(ending))
}

fn js(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned())
}

/// Converts the scanner's 1-based line and UTF-16 column back to a UTF-8 byte offset.
pub(super) fn line_col_offset(source: &str, line: u32, col: u32) -> Option<usize> {
    let line = usize::try_from(line.checked_sub(1)?).ok()?;
    let column = col.checked_sub(1)?;
    let start = source
        .split_inclusive('\n')
        .take(line)
        .map(str::len)
        .sum::<usize>();
    let text = source
        .get(start..)?
        .split_once('\n')
        .map_or_else(|| source.get(start..).unwrap_or_default(), |(head, _)| head);
    let mut units = 0u32;
    for (byte, ch) in text.char_indices() {
        if units == column {
            return Some(start + byte);
        }
        units = units.saturating_add(ch.len_utf16() as u32);
        if units > column {
            return None;
        }
    }
    (units == column).then_some(start + text.len())
}

fn offset_line_col(source: &str, offset: usize) -> Option<(u32, u32)> {
    let before = source.get(..offset)?;
    let line_start = before.rfind('\n').map_or(0, |at| at + 1);
    let line = u32::try_from(before.bytes().filter(|byte| *byte == b'\n').count() + 1).ok()?;
    let col = u32::try_from(source.get(line_start..offset)?.encode_utf16().count() + 1).ok()?;
    Some((line, col))
}

fn line_window(source: &str, line: u32, radius: usize) -> (usize, usize) {
    let starts: Vec<usize> = std::iter::once(0)
        .chain(source.match_indices('\n').map(|(at, _)| at + 1))
        .collect();
    let center = usize::try_from(line.saturating_sub(1)).unwrap_or(0);
    let from_line = center
        .saturating_sub(radius)
        .min(starts.len().saturating_sub(1));
    let to_line = center.saturating_add(radius + 1).min(starts.len());
    (
        starts.get(from_line).copied().unwrap_or(0),
        starts.get(to_line).copied().unwrap_or(source.len()),
    )
}

fn api_leaf(api: &str) -> String {
    let trimmed = api.trim().trim_end_matches('=').trim();
    // A call whose method the request names (`handlers[key]()`): the receiver is the name
    // written in the source.
    let trimmed = trimmed.split('[').next().unwrap_or(trimmed);
    trimmed
        .rsplit('.')
        .next()
        .unwrap_or(trimmed)
        .trim_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_' && ch != '$')
        .to_owned()
}

pub(super) fn expression_range(source: &str, start: usize, api: &str) -> Option<(usize, usize)> {
    if api.trim_end().ends_with('=') {
        let equals = find_assignment(source, start)?;
        if !api_matches_at(source, start, equals, api) {
            return None;
        }
        let end = expression_end(source, equals + 1)?;
        return Some((start, end));
    }
    if let Some(range) = call_of_a_name_in_brackets(source, start, api) {
        return Some(range);
    }
    let mut open = find_call_open(source, start)?;
    // `collection().deleteOne(filter)`: the first call of the chain only yields the object that the
    // sink is called on. Go on along the chain to the call of the sink itself.
    let mut named_from = start;
    while !api_matches_at(source, named_from, open, api) {
        let after = matching_delimiter(source, open, b'(', b')')? + 1;
        let member = after + leading_space(source.get(after..)?);
        if !source.get(member..)?.starts_with(['.', '?', '!', '[']) {
            return None;
        }
        open = find_call_open(source, member)?;
        named_from = member;
    }
    let close = matching_delimiter(source, open, b'(', b')')?;
    Some((start, close + 1))
}

/// `(jws.verify as Check)(token, key)`, `(0, lib.run)(command)`: the call of a name that stands in
/// brackets, often for a type of its own. The first bracket opens no arguments there.
fn call_of_a_name_in_brackets(source: &str, start: usize, api: &str) -> Option<(usize, usize)> {
    if !source.get(start..)?.starts_with('(') {
        return None;
    }
    let close = matching_delimiter(source, start, b'(', b')')?;
    let inside = source.get(start + 1..close)?.trim_start();
    let name = inside.strip_prefix("0,").unwrap_or(inside).trim_start();
    let end = name
        .find(|ch: char| !is_identifier(ch) && ch != '.')
        .unwrap_or(name.len());
    let (name, rest) = name.split_at(end);
    let is_whole = rest.trim().is_empty() || rest.trim_start().starts_with("as ");
    if !is_whole || name.rsplit('.').next() != Some(api_leaf(api).as_str()) {
        return None;
    }
    let open = close + 1 + leading_space(source.get(close + 1..)?);
    if !source.get(open..)?.starts_with('(') {
        return None;
    }
    let end = matching_delimiter(source, open, b'(', b')')?;
    Some((start, end + 1))
}

fn leading_space(text: &str) -> usize {
    text.len() - text.trim_start().len()
}

fn instrument_range(source: &str, start: usize, end: usize, marker: &str) -> Option<String> {
    wrap(source, start, end, marker)
}

fn expression_candidates(
    source: &str,
    api: &str,
    leaf: &str,
    from: usize,
    to: usize,
) -> Vec<(usize, usize)> {
    let mut candidates = Vec::new();
    let mut cursor = from.min(source.len());
    let to = to.min(source.len());
    while cursor < to {
        let Some(found) = source[cursor..to].find(leaf) else {
            break;
        };
        let leaf_at = cursor + found;
        if is_code_offset(source, leaf_at) {
            let at = member_expression_start(source, leaf_at);
            // `/sid=(.+)/.exec(cookie)`: a call without what it is made on cannot be wrapped.
            let cut = source
                .get(at..)
                .is_some_and(|it| it.starts_with(['.', '?']));
            // Nor is the element of a list the module that the sink belongs to.
            let element = api.starts_with("child_process.")
                && source.get(at..leaf_at).is_some_and(|it| it.contains('['));
            if let Some(range) = expression_range(source, at, api)
                && !cut
                && !element
                && !candidates.contains(&range)
            {
                candidates.push(range);
            }
        }
        cursor = leaf_at.saturating_add(leaf.len().max(1));
    }
    candidates
}

/// The first call between two places of `source` that has one of `names`, the way a finding records
/// its sink and the marker finds it again: where the expression begins, the bracket that opens its
/// arguments, and its end.
pub fn call_named(
    source: &str,
    names: &BTreeSet<String>,
    from: usize,
    to: usize,
) -> Option<(usize, usize, usize)> {
    names
        .iter()
        .flat_map(|name| expression_candidates(source, name, name, from, to))
        .filter_map(|(start, end)| {
            let open = source
                .get(start..end)?
                .match_indices('(')
                .map(|(at, _)| start + at)
                .find(|open| matching_delimiter(source, *open, b'(', b')') == Some(end - 1))?;
            // `new RegExp(value)`: the marker goes before the `new`.
            let before = source.get(..start)?.trim_end();
            let made = before.strip_suffix("new").filter(|rest| {
                before.len() < start && !rest.ends_with(|ch: char| ch.is_ascii_alphanumeric())
            });
            (open < to).then(|| (made.map_or(start, str::len), open, end))
        })
        .min_by_key(|(start, _, end)| (*start, *end))
}

/// The bracket that closes the one at `open`; strings and comments aside.
pub fn matching_bracket(source: &str, open: usize, bracket: char) -> Option<usize> {
    let (left, right) = match bracket {
        '(' => (b'(', b')'),
        '[' => (b'[', b']'),
        _ => (b'{', b'}'),
    };
    matching_delimiter(source, open, left, right)
}

/// Line and column of an offset, as a finding has them.
pub fn place_at(source: &str, offset: usize) -> Option<(u32, u32)> {
    offset_line_col(source, offset)
}

/// Whether `offset` is JavaScript/TypeScript code rather than text inside a string, template body
/// or comment. Candidate relocation runs after a fix has inserted helpers and shifted every line;
/// a textual API name in an error message must never become the new runtime binding. Template
/// interpolations are code, including nested templates, so a small context stack is used instead
/// of treating the whole backtick literal as opaque.
pub(super) fn is_code_offset(source: &str, offset: usize) -> bool {
    #[derive(Clone, Copy)]
    enum Context {
        Code {
            template_expression: bool,
            braces: usize,
        },
        SingleQuoted,
        DoubleQuoted,
        TemplateText,
        RegexLiteral {
            character_class: bool,
        },
        LineComment,
        BlockComment,
    }

    if offset > source.len() || !source.is_char_boundary(offset) {
        return false;
    }
    let bytes = source.as_bytes();
    let mut contexts = vec![Context::Code {
        template_expression: false,
        braces: 0,
    }];
    let mut index = 0usize;
    while index < offset {
        let Some(context) = contexts.last().copied() else {
            return false;
        };
        let Some(&byte) = bytes.get(index) else {
            return false;
        };
        match context {
            Context::Code {
                template_expression,
                braces,
            } => match byte {
                b'\'' => {
                    contexts.push(Context::SingleQuoted);
                    index += 1;
                }
                b'"' => {
                    contexts.push(Context::DoubleQuoted);
                    index += 1;
                }
                b'`' => {
                    contexts.push(Context::TemplateText);
                    index += 1;
                }
                b'/' if bytes.get(index + 1) == Some(&b'/') => {
                    contexts.push(Context::LineComment);
                    index += 2;
                }
                b'/' if bytes.get(index + 1) == Some(&b'*') => {
                    contexts.push(Context::BlockComment);
                    index += 2;
                }
                b'/' if starts_regex_literal(source, index) => {
                    contexts.push(Context::RegexLiteral {
                        character_class: false,
                    });
                    index += 1;
                }
                b'{' if template_expression => {
                    if let Some(Context::Code { braces, .. }) = contexts.last_mut() {
                        *braces += 1;
                    }
                    index += 1;
                }
                b'}' if template_expression && braces == 0 => {
                    contexts.pop();
                    index += 1;
                }
                b'}' if template_expression => {
                    if let Some(Context::Code { braces, .. }) = contexts.last_mut() {
                        *braces = braces.saturating_sub(1);
                    }
                    index += 1;
                }
                _ => index += 1,
            },
            Context::SingleQuoted | Context::DoubleQuoted => {
                let quote = if matches!(context, Context::SingleQuoted) {
                    b'\''
                } else {
                    b'"'
                };
                match byte {
                    b'\\' => index = index.saturating_add(2),
                    value if value == quote => {
                        contexts.pop();
                        index += 1;
                    }
                    _ => index += 1,
                }
            }
            Context::TemplateText => match byte {
                b'\\' => index = index.saturating_add(2),
                b'`' => {
                    contexts.pop();
                    index += 1;
                }
                b'$' if bytes.get(index + 1) == Some(&b'{') => {
                    contexts.push(Context::Code {
                        template_expression: true,
                        braces: 0,
                    });
                    index += 2;
                }
                _ => index += 1,
            },
            Context::RegexLiteral {
                mut character_class,
            } => match byte {
                b'\\' => index = index.saturating_add(2),
                b'[' if !character_class => {
                    character_class = true;
                    contexts.pop();
                    contexts.push(Context::RegexLiteral { character_class });
                    index += 1;
                }
                b']' if character_class => {
                    character_class = false;
                    contexts.pop();
                    contexts.push(Context::RegexLiteral { character_class });
                    index += 1;
                }
                b'/' if !character_class => {
                    contexts.pop();
                    index += 1;
                }
                b'\n' | b'\r' => {
                    contexts.pop();
                    index += 1;
                }
                _ => index += 1,
            },
            Context::LineComment => {
                index += 1;
                if byte == b'\n' {
                    contexts.pop();
                }
            }
            Context::BlockComment => {
                if byte == b'*' && bytes.get(index + 1) == Some(&b'/') {
                    contexts.pop();
                    index += 2;
                } else {
                    index += 1;
                }
            }
        }
    }
    matches!(contexts.last(), Some(Context::Code { .. }))
}

fn starts_regex_literal(source: &str, slash: usize) -> bool {
    let prefix = source.get(..slash).unwrap_or_default().trim_end();
    let Some(previous) = prefix.chars().next_back() else {
        return true;
    };
    if matches!(
        previous,
        '(' | '['
            | '{'
            | '='
            | ':'
            | ','
            | ';'
            | '!'
            | '?'
            | '&'
            | '|'
            | '+'
            | '-'
            | '*'
            | '%'
            | '^'
            | '~'
            | '<'
            | '>'
    ) {
        return true;
    }
    let word = prefix
        .rsplit(|character: char| {
            !(character.is_ascii_alphanumeric() || matches!(character, '_' | '$'))
        })
        .next()
        .unwrap_or_default();
    matches!(
        word,
        "return"
            | "case"
            | "throw"
            | "else"
            | "do"
            | "typeof"
            | "void"
            | "delete"
            | "in"
            | "of"
            | "yield"
            | "await"
    )
}

/// Where the expression that `leaf_at` is a member of begins: back over names, and over the calls and
/// indexes of a chain (`db().collection('x')\n  .find`). A marker put inside a chain would be a syntax
/// error, and the app would not start at all.
fn member_expression_start(source: &str, leaf_at: usize) -> usize {
    let bytes = source.as_bytes();
    let mut at = leaf_at.min(bytes.len());
    while at > 0 {
        let Some(&byte) = bytes.get(at - 1) else {
            break;
        };
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'.' | b'?') {
            at -= 1;
            continue;
        }
        // Only what a member access or a call follows belongs to the chain: `f() x` does not.
        let member = bytes.get(at) == Some(&b'.') || source[at..].starts_with("?.");
        let called = at < leaf_at && matches!(bytes.get(at), Some(b'(' | b'['));
        let before = source[..at].trim_end().len();
        if !member && !(called && before == at) {
            break;
        }
        let (left, right) = match before.checked_sub(1).and_then(|last| bytes.get(last)) {
            Some(b')') => (b'(', b')'),
            Some(b']') => (b'[', b']'),
            Some(last) if last.is_ascii_alphanumeric() || matches!(last, b'_' | b'$') => {
                at = before;
                continue;
            }
            _ => break,
        };
        let opening = source[..before - 1]
            .rmatch_indices(char::from(left))
            .map(|(open, _)| open)
            .take_while(|open| before - open < 4096)
            .find(|open| matching_delimiter(source, *open, left, right) == Some(before - 1));
        let Some(opening) = opening else {
            break;
        };
        at = opening;
    }
    // `[...list.map(f)]`: the dots spread the whole chain.
    if source[at..].starts_with("...") {
        at += 3;
    }
    at
}

fn select_candidate(
    source: &str,
    candidates: &[(usize, usize)],
    recorded_arg: &str,
) -> Option<(usize, usize)> {
    let needle = normalized_argument(recorded_arg);
    if !needle.is_empty() {
        let matching: Vec<(usize, usize)> = candidates
            .iter()
            .copied()
            .filter(|(start, end)| {
                source
                    .get(*start..*end)
                    .is_some_and(|expression| normalize(expression).contains(&needle))
            })
            .collect();
        if matching.len() == 1 {
            return matching.first().copied();
        }
        if matching.len() > 1 {
            return None;
        }
    }
    match candidates {
        [candidate] => Some(*candidate),
        _ => None,
    }
}

fn normalized_argument(argument: &str) -> String {
    let argument = argument
        .split_once('…')
        .map_or(argument, |(prefix, _)| prefix)
        .split_once("...")
        .map_or(argument, |(prefix, _)| prefix);
    normalize(argument)
}

fn normalize(value: &str) -> String {
    value.chars().filter(|ch| !ch.is_whitespace()).collect()
}

fn api_matches_at(source: &str, start: usize, end: usize, api: &str) -> bool {
    let leaf = api_leaf(api);
    leaf.is_empty()
        || source
            .get(start..end)
            .is_some_and(|written| contains_identifier(written, &leaf))
}

/// Whether `needle` occurs as a JavaScript identifier/member token rather than as part of a
/// different name. A stale source coordinate for the `get` sink must not bind to `safeTarget =`
/// merely because "Target" ends in the same three bytes.
fn contains_identifier(source: &str, needle: &str) -> bool {
    source.match_indices(needle).any(|(at, _)| {
        let before = source[..at].chars().next_back();
        let after = source[at + needle.len()..].chars().next();
        let identifier = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$');
        before.is_none_or(|ch| !identifier(ch)) && after.is_none_or(|ch| !identifier(ch))
    })
}

fn wrap(source: &str, start: usize, end: usize, marker: &str) -> Option<String> {
    if start >= end
        || end > source.len()
        || !source.is_char_boundary(start)
        || !source.is_char_boundary(end)
    {
        return None;
    }
    let mut out = String::with_capacity(source.len() + marker.len() + 4);
    out.push_str(source.get(..start)?);
    // Wrapping a statement-leading call makes its first byte `(`. In semicolon-free source that can
    // be parsed as a continuation of the previous line (`value\n((marker(), sink()))`), changing the
    // program before the marker ever runs. Terminate only that ASI-sensitive shape; a call used as a
    // multiline array element/argument follows `[`, `(`, `,`, etc. and must remain an expression, and
    // under `if (known)` a semicolon would be the whole body: the call would run every time.
    if needs_asi_guard(source, start) {
        out.push(';');
    }
    out.push('(');
    out.push_str(marker);
    out.push(',');
    out.push_str(source.get(start..end)?);
    out.push(')');
    out.push_str(source.get(end..)?);
    Some(out)
}

fn needs_asi_guard(source: &str, start: usize) -> bool {
    /// Words that go on in the next line, or that no bracket can call.
    const OPEN: [&str; 14] = [
        "else",
        "do",
        "return",
        "await",
        "typeof",
        "void",
        "delete",
        "new",
        "in",
        "instanceof",
        "case",
        "throw",
        "default",
        "extends",
    ];
    let line_start = source[..start].rfind('\n').map_or(0, |at| at + 1);
    if !source[line_start..start].trim().is_empty() {
        return false;
    }
    let before = without_last_comments(&source[..line_start]);
    match before.chars().next_back() {
        Some(')') => !closes_a_head(source, before.len() - 1),
        Some(last) if is_identifier(last) => !OPEN.contains(
            &before
                .rsplit(|c| !is_identifier(c))
                .next()
                .unwrap_or_default(),
        ),
        Some(last) => matches!(last, ']' | '}' | '\'' | '"' | '`'),
        None => false,
    }
}

fn is_identifier(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '$')
}

/// `source` up to its last piece of code.
fn without_last_comments(source: &str) -> &str {
    let mut code = source.trim_end();
    loop {
        let line_start = code.rfind('\n').map_or(0, |at| at + 1);
        let line = &code[line_start..];
        let comment = if code.ends_with("*/") {
            code.rfind("/*")
        } else {
            line.match_indices("//")
                .map(|(at, _)| at)
                .find(|at| {
                    line[..*at]
                        .chars()
                        .next_back()
                        .is_none_or(char::is_whitespace)
                })
                .map(|at| line_start + at)
        };
        match comment {
            Some(at) => code = code[..at].trim_end(),
            None => return code,
        }
    }
}

/// Whether the bracket at `close` ends the head of an `if` or a loop, so that its body comes next.
fn closes_a_head(source: &str, close: usize) -> bool {
    source[..close]
        .rmatch_indices('(')
        .take(200)
        .any(|(open, _)| {
            let before = source[..open].trim_end();
            let word = before
                .rsplit(|c| !is_identifier(c))
                .next()
                .unwrap_or_default();
            (matches!(word, "if" | "while" | "for" | "with")
                || word == "await"
                    && before[..before.len() - word.len()]
                        .trim_end()
                        .ends_with("for"))
                && matching_delimiter(source, open, b'(', b')') == Some(close)
        })
}

fn find_call_open(source: &str, start: usize) -> Option<usize> {
    let limit = start.saturating_add(768).min(source.len());
    let bytes = source.as_bytes();
    let mut i = start;
    while i < limit {
        match *bytes.get(i)? {
            b'(' => return Some(i),
            // `handlers[pick(req)](args)`: a computed member's key is no call of its own.
            b'[' => i = matching_delimiter(source, i, b'[', b']')? + 1,
            b'\n' => {
                // `orders\n  .updateOne(...)`: the chain goes on.
                let next = i + leading_space(source.get(i..)?);
                let member = source.get(next..)?;
                let goes_on = member.starts_with('.') && !member.starts_with("...");
                if !goes_on && !member.starts_with("?.") {
                    return None;
                }
                i = next;
            }
            b';' | b'{' | b'}' => return None,
            b'\'' | b'"' | b'`' => i = skip_quoted(bytes, i)?,
            b'/' if bytes.get(i + 1) == Some(&b'/') => return None,
            b'/' if bytes.get(i + 1) == Some(&b'*') => i = skip_block_comment(bytes, i)?,
            _ => i += 1,
        }
    }
    None
}

fn find_assignment(source: &str, start: usize) -> Option<usize> {
    let limit = start.saturating_add(1024).min(source.len());
    let bytes = source.as_bytes();
    let mut i = start;
    while i < limit {
        match *bytes.get(i)? {
            b'=' if bytes.get(i + 1) != Some(&b'=') && bytes.get(i + 1) != Some(&b'>') => {
                return Some(i);
            }
            b';' | b'\n' => return None,
            b'\'' | b'"' | b'`' => i = skip_quoted(bytes, i)?,
            b'/' if bytes.get(i + 1) == Some(&b'/') => return None,
            b'/' if bytes.get(i + 1) == Some(&b'*') => i = skip_block_comment(bytes, i)?,
            _ => i += 1,
        }
    }
    None
}

pub(super) fn matching_delimiter(source: &str, open: usize, left: u8, right: u8) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        match *bytes.get(i)? {
            b if b == left => {
                depth += 1;
                i += 1;
            }
            b if b == right => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
                i += 1;
            }
            b'\'' | b'"' | b'`' => i = skip_quoted(bytes, i)?,
            b'/' if bytes.get(i + 1) == Some(&b'/') => i = skip_line_comment(bytes, i),
            b'/' if bytes.get(i + 1) == Some(&b'*') => i = skip_block_comment(bytes, i)?,
            _ => i += 1,
        }
    }
    None
}

/// The brackets that are open at the end of `code`, the innermost first.
pub(super) fn open_brackets(code: &str) -> impl Iterator<Item = (usize, char)> {
    let mut closed = 0usize;
    code.char_indices().rev().filter(move |(_, ch)| {
        match ch {
            ')' | ']' | '}' => closed += 1,
            '(' | '[' | '{' if closed == 0 => return true,
            '(' | '[' | '{' => closed -= 1,
            _ => {}
        }
        false
    })
}

/// The function that has the `name` at this place among its parameters, from these on:
/// `(name = 'a', done) => {`, `name => use(name)`, `async show({ name }) {`.
pub(super) fn function_with(source: &str, name: Range<usize>) -> Option<Range<usize>> {
    let mut start = name.start;
    let mut behind = source.get(name.end..)?.trim_start();
    if !behind.starts_with("=>") {
        let before = source.get(..start)?.rsplit(';').next()?;
        let (open, _) = open_brackets(before).find(|(_, ch)| *ch == '(')?;
        start = start - before.len() + open;
        let word = |ch: char| ch.is_alphanumeric() || "_$".contains(ch);
        let called = source.get(..start)?.trim_end();
        let called = called.rsplit(|ch| !word(ch)).next()?;
        if ["if", "for", "await", "while", "switch", "catch", "with"].contains(&called) {
            return None;
        }
        let close = matching_delimiter(source, start, b'(', b')')?;
        behind = source.get(close + 1..)?.trim_start();
        // `): Promise<void> => {`
        if let Some(kind) = behind.strip_prefix(':') {
            behind = kind.trim_start_matches(|ch| word(ch) || " .<>[]|".contains(ch));
        }
    }
    let value = behind.strip_prefix("=>").map(str::trim_start);
    let body = value.unwrap_or(behind);
    let at = source.len() - body.len();
    let end = if body.starts_with('{') {
        matching_delimiter(source, at, b'{', b'}')? + 1
    } else {
        value.and_then(|_| expression_end(source, at))?
    };
    is_code_offset(source, name.start).then_some(start..end)
}

/// Whether the braces at `open` take the value at `word` from elsewhere, or only name it:
/// `const { baseURL } = config`, `({ baseURL }) => …`, `import { baseURL } from './config'`.
pub(super) fn takes(code: &str, open: usize, word: Range<usize>) -> bool {
    let close = matching_delimiter(code, open, b'{', b'}');
    let behind = close.and_then(|close| code.get(close + 1..));
    let behind = behind.unwrap_or_default().trim_start();
    let before = code.get(..open).unwrap_or_default().trim_end();
    behind.starts_with('=') && !behind.starts_with("==")
        || behind.starts_with("from")
        || before.ends_with("export")
        // `(options = { baseURL: API }) => …` gives it.
        || !before.ends_with('=') && function_with(code, word).is_some()
}

pub(super) fn expression_end(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut i = start;
    let mut round = 0usize;
    let mut square = 0usize;
    let mut curly = 0usize;
    while i < bytes.len() {
        match *bytes.get(i)? {
            b'(' => {
                round += 1;
                i += 1;
            }
            b'[' => {
                square += 1;
                i += 1;
            }
            b'{' => {
                curly += 1;
                i += 1;
            }
            b')' if round == 0 && square == 0 && curly == 0 => {
                return Some(trim_end(source, start, i));
            }
            b']' if round == 0 && square == 0 && curly == 0 => {
                return Some(trim_end(source, start, i));
            }
            b'}' if round == 0 && square == 0 && curly == 0 => {
                return Some(trim_end(source, start, i));
            }
            b')' => {
                round = round.checked_sub(1)?;
                i += 1;
            }
            b']' => {
                square = square.checked_sub(1)?;
                i += 1;
            }
            b'}' => {
                curly = curly.checked_sub(1)?;
                i += 1;
            }
            b';' | b',' if round == 0 && square == 0 && curly == 0 => {
                return Some(trim_end(source, start, i));
            }
            b'\n' if round == 0 && square == 0 && curly == 0 => {
                return Some(trim_end(source, start, i));
            }
            b'\'' | b'"' | b'`' => i = skip_quoted(bytes, i)?,
            b'/' if bytes.get(i + 1) == Some(&b'/') && round + square + curly == 0 => {
                return Some(trim_end(source, start, i));
            }
            b'/' if bytes.get(i + 1) == Some(&b'/') => i = skip_line_comment(bytes, i),
            b'/' if bytes.get(i + 1) == Some(&b'*') => i = skip_block_comment(bytes, i)?,
            _ => i += 1,
        }
    }
    Some(trim_end(source, start, i))
}

fn trim_end(source: &str, start: usize, mut end: usize) -> usize {
    while end > start
        && source
            .as_bytes()
            .get(end - 1)
            .is_some_and(u8::is_ascii_whitespace)
    {
        end -= 1;
    }
    end
}

fn skip_quoted(bytes: &[u8], at: usize) -> Option<usize> {
    let quote = *bytes.get(at)?;
    let mut i = at + 1;
    while i < bytes.len() {
        match *bytes.get(i)? {
            b'\\' => i = i.saturating_add(2),
            b if b == quote => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

fn skip_line_comment(bytes: &[u8], at: usize) -> usize {
    bytes
        .get(at..)
        .unwrap_or_default()
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(bytes.len(), |offset| at + offset + 1)
}

fn skip_block_comment(bytes: &[u8], at: usize) -> Option<usize> {
    bytes
        .get(at + 2..)?
        .windows(2)
        .position(|pair| pair == b"*/")
        .map(|offset| at + 2 + offset + 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(api: &str, line: u32, col: u32) -> Binding {
        Binding {
            file: "src/app.js".to_owned(),
            api: api.to_owned(),
            name: api.to_owned(),
            arg: String::new(),
            line,
            col,
            token: "jss12345678-sink-a".to_owned(),
            callback_url: "http://jss-marker/jss12345678-sink-a".to_owned(),
            look: None,
        }
    }

    fn has_node() -> bool {
        let version = std::process::Command::new("node").arg("--version").output();
        version.is_ok()
    }

    /// What a program prints, and what the marker wrote while it ran with a source of its own.
    fn run_marked(source: &str) -> (String, String) {
        let dir = tempfile::tempdir().unwrap();
        let hits = dir.path().join("hits");
        let recorder = RECORDER_JS.replace(HIT_FILE, hits.to_str().unwrap());
        std::fs::write(dir.path().join("recorder.js"), recorder).unwrap();
        std::fs::write(dir.path().join("app.js"), source).unwrap();
        let output = std::process::Command::new("node")
            .args(["--require", "./recorder.js", "app.js"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        (
            String::from_utf8(output.stdout).unwrap(),
            std::fs::read_to_string(&hits).unwrap_or_default(),
        )
    }

    #[test]
    fn a_call_is_found_by_the_name_that_its_file_gives_it() {
        let named = |api: &str, arg: &str, line, col| Binding {
            arg: arg.to_owned(),
            ..binding(api, line, col)
        };
        let marked = "__jsspectorRecordSink";
        // `axios`, `got`, `request`, `node-fetch`: the package itself is the function.
        for (call, arg) in [
            ("await fetch(clip.audio_url, { signal })", "clip.audio_url"),
            (
                "request(options, (error, response) => done(error))",
                "options",
            ),
            ("await this.client(address)", "address"),
            ("await axios({ ...config, url })", "{ ...config, url }"),
            ("await got<Answer>(address)", "address"),
        ] {
            let source = format!("const other = load(address, options);\n  {call};\nfetch(own);\n");
            let at = if call.starts_with("await") { 9 } else { 3 };
            let mut binding = named("http-client", arg, 2, at);
            let changed = binding.instrument_original(&source).unwrap();
            let bare = call.trim_start_matches("await ");
            let end = format!("),{bare})");
            assert_eq!(changed.lines().count(), 3, "{changed}");
            assert!(
                changed.contains(&end) && changed.matches(marked).count() == 1,
                "{changed}"
            );
            // A fix puts lines before it and gives it another value.
            let fixed = source.replace(
                &format!("  {call}"),
                &format!("  check(options);\n  {}", call.replacen(arg, "safe", 1)),
            );
            assert!(binding.is_present_changed(&source, &fixed), "{fixed}");
            let changed = binding.instrument_changed(&source, &fixed).unwrap();
            let end = format!("),{})", bare.replacen(arg, "safe", 1));
            assert!(changed.contains(&end), "{changed}");
            let fresh = named("http-client", arg, 2, at);
            assert_eq!(
                fresh.changed_expression(&source, &fixed),
                Some(bare.replacen(arg, "safe", 1))
            );
            // Without the call nothing stands for it.
            let removed = source.replace(&format!("  {call};\n"), "  return;\n");
            assert_eq!(fresh.changed_expression(&source, &removed), None);
        }
        // Another call at that place, and one without the argument, are not the sink.
        for source in [
            "log(address);\n",
            "const address = load();\n",
            "// fetch(options)\n",
        ] {
            let mut stale = named("http-client", "options", 1, 1);
            assert!(stale.instrument_original(source).is_err(), "{source}");
        }
    }

    #[test]
    fn a_chain_that_starts_with_a_plain_name_goes_on_in_the_next_line() {
        let source = "async (req, res) => {\n  orders\n    .updateOne({ id }, { $set: body })\n    .then(done);\n  const all = this.db\n    ?.prepare(sql);\n}\n";
        let mut update = binding("orders.updateOne", 2, 3);
        let changed = update.instrument_original(source).unwrap();
        assert!(
            changed.contains("),orders\n    .updateOne({ id }, { $set: body }))\n    .then(done)"),
            "{changed}"
        );
        let mut query = binding("Driver.prepare", 5, 15);
        let changed = query.instrument_original(source).unwrap();
        assert!(
            changed.contains("),this.db\n    ?.prepare(sql));"),
            "{changed}"
        );
        // A name alone in its line is no call of what follows.
        for source in ["orders\nupdateOne(x)\n", "orders\n...updateOne(x)\n"] {
            assert_eq!(expression_range(source, 0, "orders.updateOne"), None);
        }
    }

    #[test]
    fn the_marker_shows_the_arguments_and_the_program_notices_nothing() {
        if !has_node() {
            return;
        }
        let mark = Mark::of("run");
        let value = mark.value("'\"");
        let source = format!(
            "const seen = [];\n\
             class Watched {{ get id() {{ seen.push('getter'); return 1; }}\n\
               toString() {{ seen.push('text'); return 'x'; }} toJSON() {{ seen.push('json'); }} }}\n\
             const watched = new Watched();\n\
             const proxy = new Proxy({{}}, {{ ownKeys() {{ seen.push('keys'); return []; }} }});\n\
             const db = {{ get(sql, given, done) {{ seen.push(sql.length, given.length); done(); }} }};\n\
             const q = {};\n\
             const made = (text) => {{ seen.push('made'); return text; }};\n\
             db.get(made(`SELECT * FROM İ WHERE a = '${{q}}' OR b`), [7, q, watched, proxy], () => seen.push('done'));\n\
             console.log(JSON.stringify(seen));\n",
            js(&value)
        );
        let mut bound = binding("db.get", 9, 1);
        let marked = bound.clone().instrument_original(&source).unwrap();
        bound.look = Some(mark.clone());
        let shown = bound.instrument_original(&source).unwrap();
        let (plain, written) = run_marked(&marked);
        assert_eq!(written, "jss12345678-sink-a\n");
        let (same, written) = run_marked(&shown);
        assert_eq!(same, plain);
        assert!(written.starts_with("jss12345678-sink-a\nLOOK "));
        let calls = crate::verify::arrives::calls(&written, "", "jss12345678-sink-a");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].unread, 1, "the proxy");
        assert!(plain.contains("made"));
        let found: Vec<_> = calls[0]
            .found
            .iter()
            .map(|seen| {
                (
                    seen.path.as_str(),
                    seen.before.as_str(),
                    seen.value.as_str(),
                    seen.after.as_str(),
                )
            })
            .collect();
        // What stands in front of the call is written first, what goes through the hands next.
        assert_eq!(
            found,
            [
                ("1.1", "", value.as_str(), ""),
                ("0", "SELECT * FROM İ WHERE a = '", value.as_str(), "' OR b"),
            ]
        );
    }

    #[test]
    fn a_call_of_a_name_with_a_type_of_its_own_is_not_taken_for_another_one() {
        let source = "export const check = (token: string) => token ? (jws.verify as ((a: string, b: string) => boolean))(token, key) : false\n\
                      export const other = (token: string) => jwt.verify(token, key, done)\n";
        let mut binding = binding("jws.verify", 1, 49);
        binding.arg = "key".to_owned();
        let changed = binding.instrument_original(source).unwrap();
        assert_eq!(binding.line, 1);
        let end = "),(jws.verify as ((a: string, b: string) => boolean))(token, key)) : false";
        assert!(changed.lines().next().unwrap().ends_with(end), "{changed}");
        assert_eq!(jss_frontend::syntax_errors("a.ts", &changed), Some(0));
        // A function in brackets that has the name somewhere in it is no such call.
        let own = "(function () { return jws.verify; })(token, key)";
        assert_eq!(call_of_a_name_in_brackets(own, 0, "jws.verify"), None);
    }

    #[test]
    fn a_middleware_that_checks_tokens_is_marked_where_it_runs() {
        if !has_node() {
            return;
        }
        let source = "const expressJwt = () => { const check = () => 'checked'; check.unless = function () { return (r) => r.open ? 'open' : this(r); }; return check; };\n\
                      const guard = expressJwt({ secret: key }).unless({});\n";
        let mut binding = binding("express-jwt()", 2, 15);
        binding.arg = "key".to_owned();
        let marked = binding.instrument_original(source).unwrap();
        assert_eq!(jss_frontend::syntax_errors("a.js", &marked), Some(0));
        let head = "const key = 'k'; ";
        let run = |calls: &str| run_marked(&format!("{head}{marked}{calls}"));
        // Not when it is made, nor when a path is left out: when it checks.
        assert_eq!(
            run("console.log(guard({ open: true }));"),
            ("open\n".to_owned(), String::new())
        );
        let (said, hits) = run("console.log(guard({}));");
        assert_eq!(said, "checked\n");
        assert!(hits.contains(&binding.token), "{hits}");
        binding.file = "auth.ts".to_owned();
        let typed = binding.instrument_original(source).unwrap();
        assert_eq!(jss_frontend::syntax_errors("auth.ts", &typed), Some(0));
    }

    #[test]
    fn all_sinks_of_a_file_are_marked_at_once() {
        // One in the other, two that begin together, one behind a line without its end, one that is nested
        // in a function and one that is given twice.
        let source = "#!/usr/bin/env node\n\
             const seen = []\n\
             const db = { get(q) { seen.push(q); return db }, all(q) { seen.push('all ' + q); return db } }\n\
             const out = (it) => seen.push('out ' + (it === db))\n\
             out(db.get('a'))\n\
             const b = 'b'\n\
             db.get(b).all('c')\n\
             ;[1].forEach((n) => { db.get(n) })\n\
             console.log(JSON.stringify(seen))\n";
        let at = |call: &str| source.find(call).unwrap();
        let place = |call: &str| (at(call), at(call) + call.len());
        let calls = [
            ("out", "out(db.get('a'))"),
            ("db.get", "db.get('a')"),
            ("db.get", "db.get(b)"),
            ("db.get.all", "db.get(b).all('c')"),
            ("db.get", "db.get(n)"),
        ];
        let mut bindings = BTreeMap::new();
        for (number, (api, call)) in calls.iter().enumerate() {
            let mut bound = binding(api, 1, 1);
            bound.token = format!("jssmark-{number}");
            bound.look = Some(Mark::of(&bound.token));
            bindings.insert(place(call), bound);
        }
        let marked = instrument_all(source, &bindings).unwrap();
        assert!(marked.starts_with("#!/usr/bin/env node\n/* eslint-disable */ const seen"));
        assert_eq!(marked.lines().count(), source.lines().count());
        assert_eq!(quieted(&marked), marked);
        for number in 0..calls.len() {
            assert!(
                marked.contains(&format!("jssmark-{number}")),
                "{number}: {marked}"
            );
        }
        if !has_node() {
            return;
        }
        let ((plain, _), (same, written)) = (run_marked(source), run_marked(&marked));
        assert_eq!(same, plain);
        assert!(plain.contains("out true"), "{plain}");
        for number in 0..calls.len() {
            let token = format!("jssmark-{number}");
            assert_eq!(written.lines().filter(|line| **line == token).count(), 1);
            // Each has its own words, and a line of another one is none of its calls.
            assert_eq!(crate::verify::arrives::calls(&written, "", &token).len(), 1);
        }
        // What would be no program with its marker keeps none at all.
        let broken = BTreeMap::from([((at("const b"), at("db.get(b)")), binding("db.get", 1, 1))]);
        assert_eq!(instrument_all(source, &broken), None);
    }

    #[test]
    fn a_marker_writes_a_few_times_in_one_request() {
        if !has_node() {
            return;
        }
        let many =
            "for (let n = 0; n < 500; n++) f(n);\nrequire('fs').writeFileSync('x', '');\ng(1);\n";
        let source = format!("const f = () => {{}}, g = f;\n{many}");
        let place = |call: &str| {
            let at = source.find(call).unwrap();
            (at, at + call.len())
        };
        let mut bindings = BTreeMap::new();
        for (api, call) in [("f", "f(n)"), ("g", "g(1)")] {
            let mut bound = binding(api, 1, 1);
            bound.token = format!("jssmark-of-{api}");
            bindings.insert(place(call), bound);
        }
        let (_, written) = run_marked(&instrument_all(&source, &bindings).unwrap());
        let count = |token: &str| written.lines().filter(|line| *line == token).count();
        // Only the beginning of the file is read: a busy call leaves room for the others.
        assert_eq!((count("jssmark-of-f"), count("jssmark-of-g")), (20, 1));
    }

    #[test]
    fn each_process_of_an_app_writes_in_every_request() {
        if !has_node() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let hits = dir.path().join("hits");
        let recorder = RECORDER_JS.replace(HIT_FILE, hits.to_str().unwrap());
        std::fs::write(dir.path().join("recorder.js"), recorder).unwrap();
        // Two processes are two of everything that the recorder keeps.
        let program = "const fs = require('fs'), text = fs.readFileSync('recorder.js', 'utf8');\n\
             const process = () => { const own = {}; new Function('require', 'globalThis', text)(require, own); return own.__jsspectorRecordSink; };\n\
             const front = process(), back = process(), seen = [];\n\
             for (let request = 0; request < 40; request++) {\n\
               fs.rmSync('hits', { force: true });\n\
               for (let n = 0; n < 3; n++) front('jssmark-front');\n\
               back('jssmark-back');\n\
               seen.push(fs.readFileSync('hits', 'utf8').split('\\n').length - 1);\n\
             }\n\
             console.log(new Set(seen).size, seen[39]);\n";
        std::fs::write(dir.path().join("two.js"), program).unwrap();
        let output = std::process::Command::new("node")
            .arg("two.js")
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout), "1 4\n");
    }

    #[test]
    fn only_a_class_with_a_look_gets_the_arguments() {
        let source = "db.get(sql(q), q, done);\n";
        let mut bound = binding("db.get", 1, 1);
        let marker = marker_expression(&bound.token, &bound.callback_url);
        assert_eq!(
            bound.instrument(source).unwrap(),
            format!("({marker},db.get(sql(q), q, done));\n")
        );
        bound.look = Some(Mark::of("run"));
        let shown = bound.instrument(source).unwrap();
        // The call of the project is made once: what it gives is handed on.
        assert_eq!(shown.matches("sql(q)").count(), 1);
        assert!(shown.contains("}catch(e){}})([q,done]),db.get((function(a){try{"));
        assert!(
            shown.ends_with("return a})(sql(q)), q, done));\n"),
            "{shown}"
        );
        // The types of the project stay what they are; plain JavaScript has none to name.
        for (file, takes) in [
            ("a.ts", "<T>(a:T):T{"),
            ("a.tsx", "<T>(a:T):T{"),
            ("a.mjs", "(a){"),
        ] {
            bound.file = file.to_owned();
            let shown = bound.instrument(source).unwrap();
            assert!(
                shown.contains(&format!("db.get((function{takes}try{{")),
                "{shown}"
            );
        }
        bound.file = "a.js".to_owned();
        // Nothing to show: as without a look.
        assert_eq!(
            bound.instrument("db.get(() => q);\n").unwrap(),
            format!("({marker},db.get(() => q));\n")
        );
    }

    #[test]
    fn a_sink_at_the_end_of_a_call_chain_is_wrapped_from_the_start_of_the_chain() {
        for (source, api, col, expected) in [
            (
                "await tokens().deleteOne({ token });",
                "tokens().deleteOne",
                7,
                "await (M,tokens().deleteOne({ token }));",
            ),
            // The scanner's column can also name the member.
            (
                "await tokens().deleteOne({ token });",
                "tokens().deleteOne",
                16,
                "await (M,tokens().deleteOne({ token }));",
            ),
            (
                "const r = await db.get('a)').col(n)\n  .find({ a: id })\n  .toArray();",
                "col.find",
                37,
                "const r = await (M,db.get('a)').col(n)\n  .find({ a: id }))\n  .toArray();",
            ),
            (
                "list[0](a).query(sql);",
                "query",
                12,
                "(M,list[0](a).query(sql));",
            ),
            (
                "const t = ok ? run().query(sql) : 0;",
                "query",
                22,
                "const t = ok ? (M,run().query(sql)) : 0;",
            ),
            (
                "f(...db.query(sql));",
                "query",
                9,
                "f(...(M,db.query(sql)));",
            ),
        ] {
            let binding = binding(api, 1, col);
            let marker = marker_expression(&binding.token, &binding.callback_url);
            let changed = binding.instrument(source).unwrap();
            assert_eq!(changed.replace(&marker, "M"), expected);
        }
    }

    #[test]
    fn wraps_the_exact_multiline_call_without_touching_its_arguments() {
        let source = "app.get('/x', (req, res) => {\n  return fs.readFileSync(\n    req.query.file\n  );\n});\n";
        let out = binding("fs.readFileSync", 2, 10)
            .instrument(source)
            .unwrap();
        assert!(out.contains(",fs.readFileSync(\n    req.query.file\n  ))"));
        assert_eq!(out.matches("__jsspectorRecordSink").count(), 1);
    }

    #[test]
    fn an_expression_goes_on_behind_a_comment_in_its_brackets() {
        let call = "create({ // it's the base, as the docs say\n  baseURL })";
        let source = format!("{call}; // of all\n");
        assert_eq!(expression_end(&source, 0), Some(call.len()));
        assert_eq!(expression_end("a // of all\n", 0), Some(1));
    }

    #[test]
    fn wraps_an_assignment_expression_not_the_surrounding_statement() {
        let source = "if (ready) el.innerHTML = `<b>${location.hash}</b>`;\n";
        let out = binding(".innerHTML =", 1, 12).instrument(source).unwrap();
        assert!(out.contains(",el.innerHTML = `<b>${location.hash}</b>`);"));
        assert!(out.starts_with("if (ready) ("));
    }

    #[test]
    fn statement_leading_sink_is_guarded_from_semicolon_free_previous_line() {
        let source = "let criteria = req.query.q ?? ''\nmodels.sequelize.query(`SELECT ${criteria}`)\n  .then(send)\n";
        let out = binding(".query", 2, 1).instrument(source).unwrap();
        assert!(out.contains("?? ''\n;((function()"), "{out}");
        assert!(out.contains(",models.sequelize.query(`SELECT ${criteria}`))"));
    }

    #[test]
    fn a_sink_that_is_the_whole_body_of_a_condition_stays_in_it() {
        let guarded = |before: &str| {
            let source = format!("{before}\n  exec(cmd);\n");
            let line = before.lines().count() as u32 + 1;
            let out = binding("exec", line, 3).instrument(&source).unwrap();
            let rest = out.strip_prefix(before).unwrap().trim_start();
            assert!(rest.starts_with(['(', ';']), "{out}");
            rest.starts_with(';')
        };
        for head in [
            "if (known)",
            "if (names.includes(')') && (a || b(c)))",
            "if (\n  known\n)",
            "if (known) // as listed",
            "if (known) /* as (listed) */",
            "if (known) stop()\nelse",
            "for (const cmd of all)",
            "for await (const cmd of all())",
            "while (next())",
            "const out = await",
        ] {
            assert!(!guarded(head), "{head}");
        }
        for line in [
            "known()",
            "notif (known)",
            "const a = b",
            "const a = b // if (known)",
            "let elsewhere",
            "if (known) { stop() }",
            "if (known) stop()",
            "await (known)",
        ] {
            assert!(guarded(line), "{line}");
        }
    }

    #[test]
    fn multiline_expression_sink_does_not_get_a_statement_semicolon() {
        let source = "const calls = [\n  fetch(req.query.url),\n]\n";
        let out = binding("fetch", 2, 3).instrument(source).unwrap();
        assert!(out.contains("[\n  ((function()"), "{out}");
        assert!(!out.contains("[\n  ;("), "{out}");
    }

    #[test]
    fn utf16_columns_map_back_to_utf8() {
        let source = "const face = '😀'; fetch(req.url);\n";
        // JavaScript columns count the emoji as two UTF-16 code units.
        let byte = source.find("fetch").unwrap();
        let units = source[..byte].encode_utf16().count() as u32 + 1;
        let out = binding("fetch", 1, units).instrument(source).unwrap();
        assert!(out.contains(",fetch(req.url))"));
    }

    #[test]
    fn fails_closed_when_the_recorded_expression_is_gone() {
        let error = binding("fs.readFileSync", 1, 1)
            .instrument("safeRead(req.query.file);\n")
            .unwrap_err();
        assert!(error.contains("exact sink expression could not be located"));
    }

    #[test]
    fn a_stale_line_uses_the_recorded_argument_instead_of_the_first_matching_api() {
        let source = "const safe = fs.readFileSync(path.join(ROOT, path.basename(req.query.file)));\nconst vulnerable = fs.readFileSync(path.join(ROOT, req.query.file));\nconst later = true;\n";
        let mut binding = binding("fs.readFileSync", 3, 1);
        binding.arg = "path.join(ROOT, req.query.file)".to_owned();
        let out = binding.instrument(source).unwrap();
        let marker = out.find("__jsspectorRecordSink").unwrap();
        let vulnerable = out.find("const vulnerable").unwrap();
        let vulnerable_arg = out[vulnerable..].find("req.query.file").unwrap() + vulnerable;
        assert!(marker > vulnerable);
        assert!(marker < vulnerable_arg);
        assert!(!out[..vulnerable].contains("__jsspectorRecordSink"));
    }

    #[test]
    fn ambiguous_fallbacks_fail_closed() {
        let source =
            "fs.readFileSync(req.query.a);\nfs.readFileSync(req.query.b);\nconst later = true;\n";
        let error = binding("fs.readFileSync", 3, 1)
            .instrument(source)
            .unwrap_err();
        assert!(error.contains("exact sink expression could not be located"));
    }

    #[test]
    fn a_fix_can_feed_the_same_nearby_sink_through_a_validated_variable() {
        let source = "const safeRevision = validateRevision(revision);\nconst output = execSync(`git ls-tree ${safeRevision}`);\nconst later = true;\n";
        let mut binding = binding("child_process.execSync", 2, 16);
        binding.arg = "`git ls-tree ${revision}`".to_owned();
        let out = binding.instrument(source).unwrap();
        assert!(
            out.contains(",execSync(`git ls-tree ${safeRevision}`))"),
            "{out}"
        );
    }

    #[test]
    fn a_stale_get_coordinate_does_not_bind_inside_safe_target() {
        let source = "const safeTarget = assertSafeUrl(req.body.url);\nconst response = await axios.get(safeTarget, { timeout: 1000 });\n";
        let mut binding = binding("http-client.get", 1, 7);
        binding.arg = "req.body.url".to_owned();
        let out = binding.instrument(source).unwrap();
        assert!(
            out.contains(",axios.get(safeTarget, { timeout: 1000 }))"),
            "{out}"
        );
        assert!(!out.starts_with("const ((function()"), "{out}");
    }

    #[test]
    fn relocation_ignores_api_words_inside_strings_and_comments() {
        let source = "const errors = ['fetch failed', \"fetch(timeout)\", /fetch\\(regex\\)/]; // fetch(fake)\n/* fetch(other) */\nconst response = await fetch(safeTarget);\n";
        let mut binding = binding("fetch", 1, 18);
        binding.arg = "oldTarget".to_owned();
        let out = binding.instrument(source).unwrap();
        assert!(out.contains("await ((function()"), "{out}");
        assert!(out.contains(",fetch(safeTarget))"), "{out}");
        assert_eq!(out.matches("__jsspectorRecordSink").count(), 1);
    }

    #[test]
    fn the_only_call_of_its_name_in_the_place_of_the_sink_is_the_sink() {
        let call = "  res.send(await axios.get(req.query.path));\n";
        let original = format!("app.get('/page', async (req, res) => {{\n{call}}});\n");
        let changed = |lines: &str| original.replace(call, lines);
        let mut binding = binding("http-client.get", 2, 18);
        binding.arg = "req.query.path".to_owned();
        // The handler holds the recorded argument, and `app.get` has the API of `axios.get` too.
        let fixed = changed(
            "  const page = new URL(req.query.path, API);\n  const old = pages.get(page.href);\n  \
             res.send(old || await axios.get(page.href));\n",
        );
        let out = binding.instrument_changed(&original, &fixed).unwrap();
        assert!(out.contains(",axios.get(page.href))"), "{out}");
        assert_eq!(binding.instrument_changed(&original, &out), Ok(out));
        assert!(binding.is_present_changed(&original, &fixed));
        assert_eq!(
            binding.changed_expression(&original, &fixed).as_deref(),
            Some("axios.get(page.href)")
        );
        // The place alone does not tell which of two it is.
        let two = changed("  await axios.get(API);\n  res.send(await axios.get(page(req)));\n");
        assert_eq!(binding.in_its_place(&original, &two), None);
    }

    #[test]
    fn relocation_binds_no_method_of_a_value_that_is_no_name() {
        let binding = binding("child_process.exec", 1, 1);
        let above = "const id = /sid=(\\w+)/.exec(cookie);\nqueries[0]?.exec(done);\n";
        assert!(!binding.is_present(above));
        let out = binding.instrument(&format!("{above}exec(command);\n"));
        assert!(out.unwrap().ends_with(",exec(command));\n"));
    }

    #[test]
    fn a_candidate_that_moves_the_sink_far_is_bound_where_its_diff_put_it() {
        // Four `fetch(targetUrl…)` calls: the whole-file fallback is ambiguous, and the fix adds a
        // helper above the sink that pushes it far past the local search radius.
        let call = |name: &str| {
            format!("async function {name}(targetUrl) {{\n  return fetch(targetUrl, {{}});\n}}\n")
        };
        let original = [call("a"), call("b"), call("c"), call("d")].concat();
        let helper = (0..40)
            .map(|line| format!("  // public-address guard line {line}\n"))
            .collect::<String>();
        let changed = original.replacen(
            "async function c(targetUrl) {\n  return fetch(targetUrl, {});",
            &format!(
                "function guard(url) {{\n{helper}  return url;\n}}\nasync function c(targetUrl) {{\n  return fetch(guard(targetUrl), {{}});"
            ),
            1,
        );
        let mut sink = binding("fetch", 8, 10);
        sink.arg = "targetUrl".to_owned();
        // The stale coordinate alone lands inside the new helper, and its nearest compatible call
        // is the untouched sibling in `b`: the wrong sink.
        let stale = sink.instrument(&changed).unwrap();
        assert!(stale.contains(",fetch(targetUrl, {}))"), "{stale}");
        let out = sink.instrument_changed(&original, &changed).unwrap();
        assert_eq!(out.matches("__jsspectorRecordSink").count(), 1);
        assert!(out.contains(",fetch(guard(targetUrl), {}))"), "{out}");
        assert!(sink.is_present_changed(&original, &changed));
        // An unchanged sibling call is left alone.
        assert!(out.starts_with("async function a(targetUrl) {\n  return fetch(targetUrl, {});"));
        assert!(out.contains("async function b(targetUrl) {\n  return fetch(targetUrl, {});"));
        // A candidate that does not move the sink binds exactly as before.
        let unmoved = original.replacen("async function d(", "async function dd(", 1);
        assert_eq!(
            sink.instrument_changed(&original, &unmoved).unwrap(),
            sink.instrument(&unmoved).unwrap()
        );
    }

    #[test]
    fn a_rewritten_line_maps_to_every_line_written_in_its_place() {
        let original = "a\nb\nsink\nc\n";
        assert_eq!(mapped_lines(original, "a\nb\nsink\nc\n", 3), Some((3, 3)));
        assert_eq!(
            mapped_lines(original, "x\na\nb\nsink\nc\n", 3),
            Some((4, 4))
        );
        assert_eq!(
            mapped_lines(original, "a\nb\ncheck\nguarded sink\nc\n", 3),
            Some((3, 4))
        );
        assert_eq!(mapped_lines(original, "a\nb\nc\n", 3), None);
    }

    #[test]
    fn mapped_lines_follow_insertions_and_rewrites() {
        let original = "a\nb\nsink\nc\n";
        assert_eq!(mapped_line(original, "x\ny\na\nb\nsink\nc\n", 3), Some(5));
        assert_eq!(mapped_line(original, "a\nb\nguarded sink\nc\n", 3), Some(3));
        assert_eq!(mapped_line(original, original, 3), Some(3));
        assert_eq!(mapped_line(original, original, 9), None);
    }

    #[test]
    fn relocation_can_bind_code_inside_a_template_interpolation() {
        let source = "const message = `result: ${fetch(safeTarget)}`;\n";
        let out = binding("fetch", 1, 27).instrument(source).unwrap();
        assert!(out.contains("${((function()"), "{out}");
        assert!(out.contains(",fetch(safeTarget))}"), "{out}");
    }
}

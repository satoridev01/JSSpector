//! Runtime binding between a static finding and the exact sink expression it names.
//!
//! Dynamic effects alone are not enough: a route can contain two file reads, outbound requests or
//! database calls, and a payload can accidentally exercise the other one.  The verifier therefore
//! wraps the source expression at the finding's file/line/column with a controller-owned marker and
//! requires that marker during the same driven request as the exploit signal.

use jss_core::Finding;

/// Shared by the preload and the controller.  The file lives only in the disposable verifier
/// runtime (`/tmp` is a container tmpfs, and local verification owns it under its fixture lock).
pub const HIT_FILE: &str = "/tmp/jsspector-sink-hits";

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

#[derive(Debug, Clone)]
pub struct Binding {
    pub file: String,
    pub api: String,
    pub arg: String,
    pub line: u32,
    pub col: u32,
    pub token: String,
    callback_url: String,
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
            arg: finding.sink.arg.clone(),
            line: finding.sink.line,
            col: finding.sink.col,
            token,
            callback_url,
        }
    }

    /// Instruments this binding's exact expression in `source`.  A fix candidate is passed through
    /// this same function before it is relaunched; inability to bind the changed source is an
    /// inconclusive fix proof, never evidence that the exploit disappeared.
    pub fn instrument_original(&mut self, source: &str) -> Result<String, String> {
        let (start, end) = self.locate(source)?;
        if let Some((line, col)) = offset_line_col(source, start) {
            self.line = line;
            self.col = col;
        }
        instrument_range(
            source,
            start,
            end,
            &marker_expression(&self.token, &self.callback_url),
        )
        .ok_or_else(|| self.failure("the selected sink could not be instrumented"))
    }

    pub fn instrument(&self, source: &str) -> Result<String, String> {
        if source.contains("__jsspectorRecordSink") && source.contains(&self.token) {
            return Ok(source.to_owned());
        }
        let marker = marker_expression(&self.token, &self.callback_url);
        let (start, end) = self.locate(source)?;
        instrument_range(source, start, end, &marker)
            .ok_or_else(|| self.failure("the selected sink could not be instrumented"))
    }

    /// Instruments a fix candidate `changed` derived from `original`. The sink is searched for where
    /// it is now, not where it was: a candidate that adds a helper above the sink shifts it by more
    /// than the local search radius, and in a file with several calls to the same API the
    /// whole-file fallback is then ambiguous. The candidate's own line diff tells exactly where the
    /// original sink line went, so the same fail-closed search runs around that line instead.
    /// When the line moved, the stale coordinate is not even a fallback worth trusting first: its
    /// nearest compatible call can be a sibling call to the same API.
    pub fn instrument_changed(&self, original: &str, changed: &str) -> Result<String, String> {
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
        self.shifted(original, changed)
            .is_some_and(|moved| moved.is_present(changed))
            || self.is_present(changed)
    }

    /// The source text of the sink expression in the candidate `changed`, when a call to the
    /// sink API still starts on the line the candidate's diff moved the original sink line to.
    /// `None` when the sink there was replaced or removed: a call to the same API elsewhere in
    /// the file is a different call, never the sink.
    pub fn changed_expression(&self, original: &str, changed: &str) -> Option<String> {
        let (first, last) = mapped_lines(original, changed, self.line)?;
        let moved = Self {
            line: first,
            ..self.clone()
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
            && let Some(range) = expression_range(source, exact, &self.api)
        {
            return Ok(range);
        }

        // A candidate can insert a few lines before the sink. Search the local neighborhood first,
        // but never choose the first textual API match: two calls to the same API are common. The
        // scanner's recorded argument disambiguates them. If it cannot, binding fails closed.
        let leaf = api_leaf(&self.api);
        let (from, to) = line_window(source, self.line, 16);
        if !leaf.is_empty() {
            let local = expression_candidates(source, &self.api, &leaf, from, to);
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
            let all = expression_candidates(source, &self.api, &leaf, 0, source.len());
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

fn js(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned())
}

/// Converts the scanner's 1-based line and UTF-16 column back to a UTF-8 byte offset.
fn line_col_offset(source: &str, line: u32, col: u32) -> Option<usize> {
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

fn expression_range(source: &str, start: usize, api: &str) -> Option<(usize, usize)> {
    if api.trim_end().ends_with('=') {
        let equals = find_assignment(source, start)?;
        if !api_matches_at(source, start, equals, api) {
            return None;
        }
        let end = expression_end(source, equals + 1)?;
        return Some((start, end));
    }
    let open = find_call_open(source, start)?;
    if !api_matches_at(source, start, open, api) {
        return None;
    }
    let close = matching_delimiter(source, open, b'(', b')')?;
    Some((start, close + 1))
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
            if let Some(range) = expression_range(source, at, api)
                && !candidates.contains(&range)
            {
                candidates.push(range);
            }
        }
        cursor = leaf_at.saturating_add(leaf.len().max(1));
    }
    candidates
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

fn member_expression_start(source: &str, leaf_at: usize) -> usize {
    let bytes = source.as_bytes();
    let mut at = leaf_at.min(bytes.len());
    while at > 0 {
        let Some(&byte) = bytes.get(at - 1) else {
            break;
        };
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'.' | b'?') {
            at -= 1;
        } else {
            break;
        }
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
    // multiline array element/argument follows `[`, `(`, `,`, etc. and must remain an expression.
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
    let line_start = source[..start].rfind('\n').map_or(0, |at| at + 1);
    if !source[line_start..start].trim().is_empty() {
        return false;
    }
    source[..line_start]
        .chars()
        .rev()
        .find(|ch| !ch.is_whitespace())
        .is_some_and(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(ch, '_' | '$' | ')' | ']' | '}' | '\'' | '"' | '`')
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
            b';' | b'{' | b'}' | b'\n' => return None,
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

fn matching_delimiter(source: &str, open: usize, left: u8, right: u8) -> Option<usize> {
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

fn expression_end(source: &str, start: usize) -> Option<usize> {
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
            b'/' if bytes.get(i + 1) == Some(&b'/') => return Some(trim_end(source, start, i)),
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
            arg: String::new(),
            line,
            col,
            token: "jss12345678-sink-a".to_owned(),
            callback_url: "http://jss-marker/jss12345678-sink-a".to_owned(),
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

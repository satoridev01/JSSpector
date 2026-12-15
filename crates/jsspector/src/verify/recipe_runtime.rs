//! Runtime for public deterministic recipes.
//!
//! Recipes select operators compiled into JSSpector. They never provide source to execute. Each
//! operator is deliberately conservative: an ambiguous structural match produces no candidate,
//! and every candidate is still untrusted until the ordinary dynamic fix proof accepts it.

use std::ops::Range;
use std::path::Path;

use jss_core::{Finding, VulnClass};

use super::recipes::{FixOperator, Recipe, sink_callee};

pub(super) fn materialize_fix(
    finding: &Finding,
    original: &str,
    recipe: &Recipe,
) -> Option<String> {
    if recipe.class != finding.class.name()
        || (!recipe.sink.is_empty() && recipe.sink != sink_callee(finding))
    {
        return None;
    }
    materialize_operator(finding, original, recipe.executable_operator()?)
}

/// Choose one real, ordinary file below the serving root captured by the canonical path-read
/// operator. Fix proof uses this value instead of a made-up filename: an error response is not
/// evidence that a path fix preserved the route's useful behavior.
pub(super) fn canonical_path_benign_value(
    finding: &Finding,
    original: &str,
    checkout: &Path,
) -> Option<String> {
    if finding.class != VulnClass::PathTraversal
        || !matches!(
            sink_callee(finding).as_str(),
            "readFile" | "readFileSync" | "createReadStream" | "readdir" | "readdirSync"
        )
    {
        return None;
    }
    let expression = finding.source.expr.trim();
    if !direct_request_path_expression(expression) || !path_flow_is_structurally_linked(finding) {
        return None;
    }
    let at = line_range(original, finding.source.line as usize)?;
    let line = original.get(at)?;
    let (_, root) = path_call_with_request(original, line, expression)
        .or_else(|| literal_path_template_with_request(line, expression))?;
    let root = static_path_root(original, &root, checkout, &finding.file)?;
    let mut candidates = Vec::new();
    collect_regular_files(&root, &root, 0, &mut candidates);
    candidates.sort_by_key(|value| (value.matches('/').count(), value.len(), value.clone()));
    candidates.into_iter().next()
}

fn static_path_root(
    source: &str,
    root: &str,
    checkout: &Path,
    file: &str,
) -> Option<std::path::PathBuf> {
    let value = if root == "process.cwd()" {
        return Some(checkout.to_path_buf());
    } else if root == "__dirname" {
        return Some(checkout.join(Path::new(file).parent()?));
    } else if let Some(value) = parse_js_string(root) {
        value
    } else {
        let prefix = format!("const {root} =");
        let assignments = source
            .lines()
            .filter_map(|line| line.trim().strip_prefix(&prefix).map(str::trim))
            .map(|value| value.trim_end_matches(';').trim())
            .collect::<Vec<_>>();
        let [value] = assignments.as_slice() else {
            return None;
        };
        parse_js_string(value)?
    };
    let path = Path::new(&value);
    Some(if path.is_absolute() {
        path.to_path_buf()
    } else {
        checkout.join(path)
    })
}

fn parse_js_string(value: &str) -> Option<String> {
    serde_json::from_str::<String>(value).ok().or_else(|| {
        value
            .strip_prefix('\'')?
            .strip_suffix('\'')
            .filter(|value| !value.contains(['\'', '\\', '\n', '\r']))
            .map(str::to_owned)
    })
}

/// Request values that might name an existing file inside a path-read route's root, for when the
/// root cannot be read statically (a computed constant, a framework option, a multi-segment join):
/// the files directly inside every checkout directory the source names in a string literal, then
/// inside the source file's own directory and the checkout root. Each is relative to the directory
/// it was found in. The verifier tries them in order and keeps the first one that is served through
/// the planned read sink, so a wrong guess costs one harmless request and proves nothing.
pub(super) fn in_root_path_candidates(
    finding: &Finding,
    original: &str,
    checkout: &Path,
) -> Vec<String> {
    const MAX_CANDIDATES: usize = 24;
    if finding.class != VulnClass::PathTraversal {
        return Vec::new();
    }
    let source_dir = Path::new(&finding.file)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let mut roots: Vec<std::path::PathBuf> = Vec::new();
    let mut push_root = |path: std::path::PathBuf| {
        let inside = path
            .canonicalize()
            .ok()
            .zip(checkout.canonicalize().ok())
            .is_some_and(|(path, checkout)| path.starts_with(checkout));
        if inside && path.is_dir() && !roots.contains(&path) {
            roots.push(path);
        }
    };
    for literal in path_like_literals(original) {
        let relative = literal.trim_start_matches("./").trim_start_matches('/');
        if relative.is_empty() || relative.split('/').any(|part| part == "..") {
            continue;
        }
        push_root(checkout.join(&source_dir).join(relative));
        push_root(checkout.join(relative));
    }
    push_root(checkout.join(&source_dir));
    push_root(checkout.to_path_buf());
    let mut candidates = Vec::new();
    for root in &roots {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        let mut files: Vec<String> = entries
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
            .filter_map(|entry| entry.file_name().to_str().map(str::to_owned))
            .filter(|name| !name.starts_with('.') && !name.starts_with("jsspector"))
            .collect();
        files.sort_by_key(|name| (name.len(), name.clone()));
        for name in files.into_iter().take(6) {
            if !candidates.contains(&name) {
                candidates.push(name);
            }
        }
        if candidates.len() >= MAX_CANDIDATES {
            break;
        }
    }
    candidates.truncate(MAX_CANDIDATES);
    candidates
}

/// Quoted string literals in `source` that look like a relative directory path.
fn path_like_literals(source: &str) -> Vec<String> {
    let mut literals = Vec::new();
    for quote in ['\'', '"', '`'] {
        for (index, piece) in source.split(quote).enumerate() {
            if index % 2 == 1
                && (1..=80).contains(&piece.len())
                && piece
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/'))
                && piece.chars().any(|ch| ch.is_ascii_alphabetic())
                && !literals.iter().any(|known: &String| known == piece)
            {
                literals.push(piece.to_owned());
            }
        }
    }
    literals
}

fn collect_regular_files(root: &Path, at: &Path, depth: usize, out: &mut Vec<String>) {
    if depth > 5 || out.len() >= 128 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(at) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            collect_regular_files(root, &path, depth + 1, out);
        } else if kind.is_file()
            && let Ok(relative) = path.strip_prefix(root)
        {
            let value = relative.to_string_lossy().replace('\\', "/");
            if !value.is_empty() {
                out.push(value);
            }
        }
    }
}

fn materialize_operator(
    finding: &Finding,
    original: &str,
    operator: FixOperator,
) -> Option<String> {
    match operator {
        FixOperator::ReplaceEvalWithExistingFallback => {
            replace_eval_with_existing_fallback(finding, original)
        }
        FixOperator::ParameterizeSequelizeQueryTemplate => {
            parameterize_sequelize_query_template(finding, original)
        }
        FixOperator::CoerceNosqlFilterLeafToString => {
            coerce_nosql_filter_leaf_to_string(finding, original)
        }
        FixOperator::RejectQueryObjectForScalarContract => {
            reject_query_object_for_scalar_contract(finding, original)
        }
        FixOperator::UsePathBasenameForLeafOnlyContract => {
            use_path_basename_for_leaf_contract(finding, original)
        }
        FixOperator::UseTracedPathBasenameForLeafOnlyContract => {
            use_traced_path_basename_for_leaf_contract(finding, original)
        }
        FixOperator::ConstrainPathToCanonicalRoot => {
            constrain_path_to_canonical_root(finding, original)
        }
        FixOperator::ConstrainArchiveEntryToCanonicalRoot => {
            constrain_archive_entry_to_canonical_root(finding, original)
        }
        FixOperator::NormalizeUrlPathBelowRoot => normalize_url_path_below_root(finding, original),
        FixOperator::ReplaceShellTemplateWithExecFile => {
            replace_shell_template_with_exec_file(finding, original)
        }
        FixOperator::EscapeHtmlTextExpression => escape_html_text_expression(finding, original),
        FixOperator::PinSsrfSocketLookup => pin_ssrf_socket_lookup(finding, original),
        FixOperator::PinNodeRequestSocketLookup => {
            pin_node_request_socket_lookup(finding, original)
        }
        FixOperator::PinAxiosSocketLookup => pin_axios_socket_lookup(finding, original),
        FixOperator::AnchorSsrfToTrustedUrlBase => {
            anchor_ssrf_to_trusted_url_base(finding, original)
        }
        FixOperator::BindSsrfToExistingHttpsGateway => {
            bind_ssrf_to_existing_https_gateway(finding, original)
        }
        FixOperator::EnforceExactHostAllowlist => enforce_exact_host_allowlist(finding, original),
        // This operator changes the nearest Wrangler configuration rather than the source file.
        // `fix::Search` materializes and validates it through the platform-specific path.
        FixOperator::EnableCloudflareStrictPublicFetch => None,
    }
}

/// Recognize only a compiled transform that reproduces the proven bytes exactly. This turns an
/// independently proven model fix into an abstract operator candidate without guessing from prose
/// or from tokens merely present in the diff.
pub(super) fn recognize_fix_operator(
    finding: &Finding,
    original: &str,
    proven: &str,
) -> Option<FixOperator> {
    [
        FixOperator::ReplaceEvalWithExistingFallback,
        FixOperator::ParameterizeSequelizeQueryTemplate,
        FixOperator::CoerceNosqlFilterLeafToString,
        FixOperator::RejectQueryObjectForScalarContract,
        FixOperator::UsePathBasenameForLeafOnlyContract,
        FixOperator::UseTracedPathBasenameForLeafOnlyContract,
        FixOperator::ConstrainPathToCanonicalRoot,
        FixOperator::ConstrainArchiveEntryToCanonicalRoot,
        FixOperator::NormalizeUrlPathBelowRoot,
        FixOperator::ReplaceShellTemplateWithExecFile,
        FixOperator::EscapeHtmlTextExpression,
        FixOperator::PinSsrfSocketLookup,
        FixOperator::PinNodeRequestSocketLookup,
        FixOperator::PinAxiosSocketLookup,
        FixOperator::AnchorSsrfToTrustedUrlBase,
        FixOperator::BindSsrfToExistingHttpsGateway,
        FixOperator::EnforceExactHostAllowlist,
    ]
    .into_iter()
    .find(|operator| materialize_operator(finding, original, *operator).as_deref() == Some(proven))
}

/// Convert a Sequelize raw-query template whose dynamic slots are exclusively quoted SQL values
/// into driver bind parameters. The operator captures both SQL and JavaScript expressions from
/// the checkout. It deliberately declines identifier interpolation, unquoted SQL fragments,
/// existing bind/replacement modes, multiline calls, and non-object Sequelize options.
fn parameterize_sequelize_query_template(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::SqlInjection || sink_callee(finding) != "query" {
        return None;
    }
    let at = line_range(source, finding.sink.line as usize)?;
    let line = source.get(at.clone())?;
    let query_at = find_word(line, "query")?;
    let after_query = line.get(query_at + "query".len()..)?;
    let open = query_at + "query".len() + after_query.find('(')?;
    let close = matching_paren(line, open)?;
    let arguments = split_top_level(line.get(open + 1..close)?, ',')?;
    if arguments.is_empty() || arguments.len() > 2 {
        return None;
    }
    let (query, binds) = parameterized_sql_template(arguments.first()?.trim())?;
    if binds.is_empty() {
        return None;
    }
    let bind = format!("[{}]", binds.join(", "));
    let options = match arguments.get(1) {
        None => format!("{{ bind: {bind} }}"),
        Some(options) => {
            let options = options.trim();
            if !options.starts_with('{')
                || !options.ends_with('}')
                || find_word(options, "bind").is_some()
                || find_word(options, "replacements").is_some()
            {
                return None;
            }
            let body = options.get(1..options.len().checked_sub(1)?)?.trim();
            if body.is_empty() {
                format!("{{ bind: {bind} }}")
            } else {
                format!("{{ bind: {bind}, {body} }}")
            }
        }
    };
    let replacement = format!("{query}, {options}");
    let mut changed_line = line.to_owned();
    changed_line.replace_range(open + 1..close, &replacement);
    let mut changed = source.to_owned();
    changed.replace_range(at, &changed_line);
    (changed != source).then_some(changed)
}

fn parameterized_sql_template(template: &str) -> Option<(String, Vec<String>)> {
    if !template.starts_with('`') || !template.ends_with('`') || template.len() < 2 {
        return None;
    }
    let body = template.get(1..template.len() - 1)?;
    let mut literals = Vec::new();
    let mut expressions = Vec::new();
    let mut start = 0usize;
    let mut cursor = 0usize;
    while let Some(relative) = body.get(cursor..)?.find("${") {
        let marker = cursor + relative;
        literals.push(body.get(start..marker)?.to_owned());
        let expression_start = marker + 2;
        let expression_end = matching_template_expression(body, expression_start)?;
        let expression = body.get(expression_start..expression_end)?.trim();
        if expression.is_empty()
            || expression.contains([';', '\n', '\r'])
            || expression.contains("${")
        {
            return None;
        }
        expressions.push(expression.to_owned());
        cursor = expression_end + 1;
        start = cursor;
    }
    literals.push(body.get(start..)?.to_owned());
    if expressions.is_empty() || literals.len() != expressions.len() + 1 {
        return None;
    }

    let mut query = String::from("`");
    let mut binds = Vec::with_capacity(expressions.len());
    for (index, expression) in expressions.iter().enumerate() {
        let (left, right) = literals.split_at_mut(index + 1);
        let before = left.get_mut(index)?;
        let after = right.first_mut()?;
        let bind = if before.ends_with("'%") && after.starts_with("%'") {
            before.truncate(before.len() - 2);
            after.drain(..2);
            format!("`%${{String({expression})}}%`")
        } else if before.ends_with('\'') && after.starts_with('\'') {
            before.truncate(before.len() - 1);
            after.drain(..1);
            format!("String({expression})")
        } else {
            return None;
        };
        query.push_str(before);
        query.push('$');
        query.push_str(&(index + 1).to_string());
        binds.push(bind);
    }
    query.push_str(literals.last()?);
    query.push('`');
    Some((query, binds))
}

fn matching_template_expression(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 1usize;
    let mut quote = None;
    let mut index = start;
    while let Some(&byte) = bytes.get(index) {
        if let Some(active) = quote {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// Preserve a leaf-only route contract by reducing the one directly tainted request member to a
/// platform-neutral basename. This is deliberately inapplicable to local variables or ambiguous
/// occurrences: those require data-flow rewriting rather than a source-level codemod.
fn use_path_basename_for_leaf_contract(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::PathTraversal {
        return None;
    }
    let expression = finding.source.expr.trim();
    if !direct_request_leaf_expression(expression) || source.contains("path.basename(String(") {
        return None;
    }
    let at = line_range(source, finding.source.line as usize)?;
    let line = source.get(at.clone())?;
    let occurrences = expression_matches(line, expression);
    if occurrences.len() != 1 {
        return None;
    }
    let target = occurrences.into_iter().next()?;
    let (path_namespace, binding) = path_namespace_for_operator(&finding.file, source)?;
    let replacement =
        format!("{path_namespace}.basename(String({expression}).replace(/\\\\/g, '/'))");
    let mut changed_line = line.to_owned();
    changed_line.replace_range(target, &replacement);
    let mut changed = source.to_owned();
    changed.replace_range(at, &changed_line);
    Some(match binding {
        Some(binding) => insert_after_shebang(&changed, binding),
        None => changed,
    })
}

/// Whether code an operator inserts into `source` (the file `file`) must use ES module syntax.
/// The extension decides first (`.mjs`/`.mts` are modules, `.cjs`/`.cts` CommonJS); otherwise
/// the file is a module when it uses module syntax itself: an `import` or `export` statement, or
/// `import.meta`. A handler module that only exports (`export default async function handler`,
/// `export function helper`) is a module too, where `require` is not defined.
fn es_module(file: &str, source: &str) -> bool {
    match Path::new(file)
        .extension()
        .and_then(|extension| extension.to_str())
    {
        Some("mjs" | "mts") => return true,
        Some("cjs" | "cts") => return false,
        _ => {}
    }
    source.contains("import.meta")
        || source.lines().any(|line| {
            let line = line.trim_start();
            let statement = |keyword: &str| {
                line.strip_prefix(keyword).is_some_and(|rest| {
                    let next = rest.trim_start();
                    (rest.starts_with(char::is_whitespace) || rest.starts_with(['{', '*']))
                        && !next.is_empty()
                        && !next.starts_with(['(', '.', '='])
                })
            };
            statement("import") || statement("export")
        })
}

/// Reuse an existing `path` namespace or introduce an operator-owned one without colliding with
/// application identifiers. The source syntax selects ESM versus CommonJS; the subsequent parse,
/// build and dynamic proof reject a wrong inference before the candidate can be accepted.
fn path_namespace_for_operator(
    file: &str,
    source: &str,
) -> Option<(&'static str, Option<&'static str>)> {
    if has_path_namespace(source) {
        return Some(("path", None));
    }
    if find_word(source, "__jssPath").is_some() {
        return None;
    }
    let esm = es_module(file, source);
    Some((
        "__jssPath",
        Some(if esm {
            "import * as __jssPath from 'node:path';\n"
        } else {
            "const __jssPath = require('node:path');\n"
        }),
    ))
}

fn fs_namespace_for_operator(
    file: &str,
    source: &str,
) -> Option<(&'static str, Option<&'static str>)> {
    if has_fs_namespace(source) {
        return Some(("fs", None));
    }
    if find_word(source, "__jssFs").is_some() {
        return None;
    }
    let esm = es_module(file, source);
    Some((
        "__jssFs",
        Some(if esm {
            "import * as __jssFs from 'node:fs';\n"
        } else {
            "const __jssFs = require('node:fs');\n"
        }),
    ))
}

/// Preserve a leaf-only route contract when the scanner proved one request collection was first
/// assigned to a single local and that local was interpolated exactly once inside `path.join`.
/// The trace supplies roles, never replacement bytes. Ambiguous assignments, multiple template
/// uses, computed property access and cross-file interpolation are declined.
fn use_traced_path_basename_for_leaf_contract(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::PathTraversal || !has_path_namespace(source) {
        return None;
    }
    let expression = finding.source.expr.trim();
    if !simple_member_expression(expression) {
        return None;
    }
    let assignment = finding
        .trace
        .iter()
        .filter(|step| {
            step.line == finding.source.line
                && step.file.as_deref().is_none_or(|file| file == finding.file)
        })
        .filter_map(|step| assigned_identifier(&step.note))
        .collect::<Vec<_>>();
    let [identifier] = assignment.as_slice() else {
        return None;
    };
    if !simple_identifier(identifier) {
        return None;
    }
    let source_at = line_range(source, finding.source.line as usize)?;
    let source_line = source.get(source_at)?;
    if expression_matches(source_line, expression).len() != 1
        || find_word(source_line, identifier).is_none()
    {
        return None;
    }
    let templates = finding
        .trace
        .iter()
        .filter(|step| {
            step.note == "interpolated into a template"
                && step.file.as_deref().is_none_or(|file| file == finding.file)
        })
        .collect::<Vec<_>>();
    let [template] = templates.as_slice() else {
        return None;
    };
    let template_at = line_range(source, template.line as usize)?;
    let template_line = source.get(template_at.clone())?;
    if !template_line.contains("path.join") {
        return None;
    }
    let marker = format!("${{{identifier}}}");
    if template_line.matches(&marker).count() != 1 {
        return None;
    }
    let replacement = format!("${{path.basename(String({identifier}).replace(/\\\\/g, '/'))}}");
    let mut changed_line = template_line.to_owned();
    let marker_at = changed_line.find(&marker)?;
    changed_line.replace_range(marker_at..marker_at + marker.len(), &replacement);
    let mut changed = source.to_owned();
    changed.replace_range(template_at, &changed_line);
    Some(changed)
}

fn assigned_identifier(note: &str) -> Option<&str> {
    note.strip_prefix("assigned to `")?.strip_suffix('`')
}

/// Canonicalize a read target below the root already present in a `path.join(root, request)` call.
/// The root and request expression are captured locally. The operator uses real paths so a symlink
/// inside the serving root cannot redirect the sink outside it, and declines write/delete sinks
/// whose target may legitimately not exist yet.
fn constrain_path_to_canonical_root(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::PathTraversal
        || !matches!(
            sink_callee(finding).as_str(),
            "readFile" | "readFileSync" | "createReadStream" | "readdir" | "readdirSync"
        )
    {
        return None;
    }
    let expression = finding.source.expr.trim();
    if !direct_request_path_expression(expression) || !path_flow_is_structurally_linked(finding) {
        return None;
    }
    let at = line_range(source, finding.source.line as usize)?;
    let line = source.get(at.clone())?;
    let (call, root) = path_call_with_request(source, line, expression)
        .or_else(|| literal_path_template_with_request(line, expression))?;
    let (path_namespace, path_binding) = path_namespace_for_operator(&finding.file, source)?;
    let (fs_namespace, fs_binding) = fs_namespace_for_operator(&finding.file, source)?;
    let replacement = format!(
        "(() => {{ const __jssRoot = {fs_namespace}.realpathSync({path_namespace}.resolve({root})); const __jssDenied = {path_namespace}.join(__jssRoot, '.__jsspector_denied_path__'); const __jssCandidate = {path_namespace}.resolve(__jssRoot, String({expression}).replace(/^[\\\\/]+/, '')); const __jssCandidateRelative = {path_namespace}.relative(__jssRoot, __jssCandidate); if (__jssCandidateRelative === '..' || __jssCandidateRelative.startsWith('..' + {path_namespace}.sep) || {path_namespace}.isAbsolute(__jssCandidateRelative)) return __jssDenied; let __jssTarget; try {{ __jssTarget = {fs_namespace}.realpathSync(__jssCandidate); }} catch (__jssError) {{ return __jssCandidate; }} const __jssRelative = {path_namespace}.relative(__jssRoot, __jssTarget); if (__jssRelative === '..' || __jssRelative.startsWith('..' + {path_namespace}.sep) || {path_namespace}.isAbsolute(__jssRelative)) return __jssDenied; return __jssTarget; }})()"
    );
    let mut changed_line = line.to_owned();
    changed_line.replace_range(call, &replacement);
    let mut changed = source.to_owned();
    changed.replace_range(at, &changed_line);
    for binding in [path_binding, fs_binding].into_iter().flatten() {
        changed = insert_after_shebang(&changed, binding);
    }
    Some(changed)
}

/// Confine an uploaded archive entry to the literal extraction root already used by the write
/// sink. The recipe never supplies either path: both the root and the entry expression are captured
/// from the current checkout. Ambiguous targets and computed roots are deliberately declined.
fn constrain_archive_entry_to_canonical_root(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::PathTraversal
        || finding.source.kind != "archive"
        || !has_path_namespace(source)
        || !matches!(
            sink_callee(finding).as_str(),
            "createWriteStream" | "writeFile" | "writeFileSync"
        )
    {
        return None;
    }
    let at = line_range(source, finding.sink.line as usize)?;
    let line = source.get(at.clone())?;
    let callee = sink_callee(finding);
    let callee_at = find_word(line, &callee)?;
    let open = callee_at + callee.len() + line.get(callee_at + callee.len()..)?.find('(')?;
    let close = matching_paren(line, open)?;
    let arguments = split_top_level(line.get(open + 1..close)?, ',')?;
    let target = arguments.first()?.trim();
    let (root, entry) = literal_root_plus_archive_entry(target)?;
    let target_at = line.get(open + 1..close)?.find(target)? + open + 1;
    let replacement = format!(
        "(() => {{ const __jssArchiveRoot = path.resolve({root}); const __jssArchiveName = String({entry}).replace(/\\\\/g, '/'); const __jssArchiveTarget = path.resolve(__jssArchiveRoot, __jssArchiveName); const __jssArchiveRelative = path.relative(__jssArchiveRoot, __jssArchiveTarget); if (__jssArchiveName.includes('\\0') || __jssArchiveRelative === '..' || __jssArchiveRelative.startsWith('..' + path.sep) || path.isAbsolute(__jssArchiveRelative)) throw new Error('invalid archive entry'); return __jssArchiveTarget; }})()"
    );
    let mut changed_line = line.to_owned();
    changed_line.replace_range(target_at..target_at + target.len(), &replacement);
    let mut changed = source.to_owned();
    changed.replace_range(at, &changed_line);
    Some(changed)
}

fn literal_root_plus_archive_entry(value: &str) -> Option<(String, String)> {
    let parts = split_top_level(value, '+')?;
    let [root, entry] = parts.as_slice() else {
        return None;
    };
    let root = root.trim();
    let entry = entry.trim();
    let bytes = root.as_bytes();
    let quote = *bytes.first()?;
    if bytes.len() < 3
        || !matches!(quote, b'\'' | b'"')
        || bytes.last() != Some(&quote)
        || !bytes.get(1..bytes.len() - 1)?.iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-' | b' ')
        })
        || !simple_target(entry)
    {
        return None;
    }
    Some((root.to_owned(), entry.to_owned()))
}

/// Preserve a URL-path contract while making the value unambiguously relative before its traced
/// `path.join(root, value)` use. Both locals and the route-prefix expression are captured from the
/// current checkout. The operator declines untraced, repeated, write-capable and already-normalized
/// shapes, leaving the dynamic proof to establish both exploit closure and nested-file behavior.
fn normalize_url_path_below_root(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::PathTraversal
        || sink_callee(finding) != "sendFile"
        || !has_path_namespace(source)
        || source.contains("path.posix.normalize('/' + String(")
    {
        return None;
    }
    let assigned = finding
        .trace
        .iter()
        .filter(|step| step.file.as_deref().is_none_or(|file| file == finding.file))
        .filter_map(|step| assigned_identifier(&step.note))
        .collect::<Vec<_>>();
    let mut candidates = Vec::new();
    for line_number in 1..=source.lines().count() {
        let at = line_range(source, line_number)?;
        let line = source.get(at.clone())?;
        let Some((target, _local, base, prefix)) = url_prefix_strip_assignment(line) else {
            continue;
        };
        let base_is_tainted = base == finding.source.expr.trim()
            || assigned.iter().any(|identifier| *identifier == base);
        if !base_is_tainted {
            continue;
        }
        candidates.push((at, target, base, prefix));
    }
    let [(line_at, target, base, prefix)] = candidates.as_slice() else {
        return None;
    };
    let line = source.get(line_at.clone())?;
    let (_, local, _, _) = url_prefix_strip_assignment(line)?;
    if !traced_path_join_uses(finding, source, &local) {
        return None;
    }
    let replacement = format!(
        "path.posix.normalize('/' + String({base}).replace({prefix}, '').replace(/\\\\/g, '/')).replace(/^\\/+/, '')"
    );
    let mut changed_line = line.to_owned();
    changed_line.replace_range(target.clone(), &replacement);
    let mut changed = source.to_owned();
    changed.replace_range(line_at.clone(), &changed_line);
    Some(changed)
}

fn url_prefix_strip_assignment(line: &str) -> Option<(Range<usize>, String, String, String)> {
    let statement_end = line.trim_end_matches(['\n', '\r']).trim_end().len();
    let statement = line.get(..statement_end)?;
    let indent = statement.len() - statement.trim_start_matches([' ', '\t']).len();
    let declaration = statement.get(indent..)?.trim_end_matches(';').trim_end();
    let body = declaration
        .strip_prefix("const ")
        .or_else(|| declaration.strip_prefix("let "))?;
    let equal = body.find('=')?;
    if body.as_bytes().get(equal + 1) == Some(&b'>') {
        return None;
    }
    let local = body.get(..equal)?.trim();
    if !simple_identifier(local) {
        return None;
    }
    let rhs = body.get(equal + 1..)?.trim();
    let replace_at = rhs.find(".replace(")?;
    let base = rhs.get(..replace_at)?.trim();
    if !simple_target(base) {
        return None;
    }
    let open = replace_at + ".replace".len();
    let close = matching_paren(rhs, open)?;
    if !rhs.get(close + 1..)?.trim().is_empty() {
        return None;
    }
    let arguments = split_top_level(rhs.get(open + 1..close)?, ',')?;
    let [prefix, replacement] = arguments.as_slice() else {
        return None;
    };
    let prefix = prefix.trim();
    if !simple_target(prefix) || !matches!(replacement.trim(), "''" | "\"\"") {
        return None;
    }
    let rhs_in_body = body.get(equal + 1..)?.find(rhs)? + equal + 1;
    let body_in_line = statement.find(body)?;
    let start = body_in_line + rhs_in_body;
    Some((
        start..start + rhs.len(),
        local.to_owned(),
        base.to_owned(),
        prefix.to_owned(),
    ))
}

fn traced_path_join_uses(finding: &Finding, source: &str, local: &str) -> bool {
    finding.trace.iter().any(|step| {
        step.file.as_deref().is_none_or(|file| file == finding.file)
            && step.note.contains("path.join")
            && line_range(source, step.line as usize)
                .and_then(|at| source.get(at))
                .is_some_and(|line| {
                    line.contains("path.join") && expression_matches(line, local).len() == 1
                })
    })
}

/// Convert a narrow one-line shell template into an argument-vector call. Every executable and
/// fixed argument is captured from the current checkout. Complex shell syntax, multiple tainted
/// substitutions, options objects, pipes and redirections are rejected rather than approximated.
fn replace_shell_template_with_exec_file(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::CommandInjection {
        return None;
    }
    let expression = finding.source.expr.trim();
    if !simple_member_expression(expression) {
        return None;
    }
    let at = line_range(source, finding.sink.line as usize)?;
    let line = source.get(at.clone())?;
    let (callee, replacement_callee) = if find_word(line, "execSync").is_some() {
        ("execSync", "execFileSync")
    } else {
        ("exec", "execFile")
    };
    let name_at = find_word(line, callee)?;
    let open = name_at + callee.len() + line.get(name_at + callee.len()..)?.find('(')?;
    let close = matching_paren(line, open)?;
    let arguments = split_top_level(line.get(open + 1..close)?, ',')?;
    if arguments.is_empty() || arguments.len() > 2 {
        return None;
    }
    let template = arguments.first()?.trim();
    let body = template.strip_prefix('`')?.strip_suffix('`')?;
    let marker = format!("${{{expression}}}");
    if body.matches(&marker).count() != 1 || body.contains(['|', ';', '&', '>', '<', '\n', '\r']) {
        return None;
    }
    let (prefix, suffix) = body.split_once(&marker)?;
    let mut fixed_before = shell_words(prefix)?;
    let fixed_after = shell_words(suffix)?;
    let executable = fixed_before.first()?.clone();
    fixed_before.remove(0);
    let mut rendered = fixed_before
        .into_iter()
        .map(|word| serde_json::to_string(&word).ok())
        .collect::<Option<Vec<_>>>()?;
    rendered.push(format!("String({expression})"));
    rendered.extend(
        fixed_after
            .into_iter()
            .map(|word| serde_json::to_string(&word).ok())
            .collect::<Option<Vec<_>>>()?,
    );
    let executable = serde_json::to_string(&executable).ok()?;
    let callback = arguments
        .get(1)
        .map(|value| value.trim())
        .filter(|v| !v.is_empty());
    if callback.is_some_and(|value| value.starts_with('{')) {
        return None;
    }
    let call = match callback {
        Some(callback) if callee == "exec" => format!(
            "{replacement_callee}({executable}, [{}], {{ shell: false }}, {callback})",
            rendered.join(", ")
        ),
        None => format!(
            "{replacement_callee}({executable}, [{}], {{ shell: false }})",
            rendered.join(", ")
        ),
        _ => return None,
    };
    let mut changed_line = line.to_owned();
    changed_line.replace_range(name_at..close + 1, &call);
    let mut changed = source.to_owned();
    changed.replace_range(at, &changed_line);
    add_child_process_binding(&changed, callee, replacement_callee)
}

/// Encode one tainted expression only when it is structurally in an HTML text position. This is
/// intentionally narrower than a general XSS sanitizer: HTML escaping is not a valid repair for
/// JavaScript, CSS, URL or attribute contexts. Ambiguous and already encoded expressions are
/// declined, and the ordinary browser proof still has to show exploit closure and preserved text.
fn escape_html_text_expression(finding: &Finding, source: &str) -> Option<String> {
    let sink = sink_callee(finding);
    let explicit_html_sink = matches!(
        sink.as_str(),
        "innerHTML" | "outerHTML" | "insertAdjacentHTML" | "html"
    );
    let generic_response_sink = matches!(sink.as_str(), "send" | "end" | "write");
    if finding.class != VulnClass::Xss || (!explicit_html_sink && !generic_response_sink) {
        return None;
    }
    if sink == "html" && !request_context_html_response_sink(finding) {
        return None;
    }
    let source_expression = finding.source.expr.trim();
    let direct = (simple_target(source_expression) || simple_member_expression(source_expression))
        .then(|| {
            let at = line_range(source, finding.sink.line as usize)?;
            let line = source.get(at.clone())?;
            let occurrences = expression_matches(line, source_expression);
            let [target] = occurrences.as_slice() else {
                return None;
            };
            Some((at, target.clone()))
        })
        .flatten();
    let (at, target) = direct.or_else(|| traced_html_template_expression(finding, source))?;
    let line = source.get(at.clone())?;
    let absolute_target = at.start + target.start..at.start + target.end;
    // This operator is deliberately limited to a complete, sink-anchored template.  Bare values,
    // string concatenations, and helper-wrapped expressions do not expose their final HTML context,
    // even when the API itself consumes HTML.
    let context = template_context_at_sink(source, finding, absolute_target)?;
    if !unambiguous_html_text_context(&context.before, &context.after, generic_response_sink) {
        return None;
    }
    let expression = line.get(target.clone())?.trim();
    if expression.is_empty()
        || expression.contains([';', '\n', '\r'])
        || expression.contains("escapeHtml(")
        || expression.contains("replace(/&/g")
    {
        return None;
    }
    let before = line.get(..target.start)?;
    if before.ends_with("String(") || before.ends_with("escapeHtml(") {
        return None;
    }
    let replacement = format!(
        "String(({expression})).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#39;')"
    );
    let mut changed_line = line.to_owned();
    changed_line.replace_range(target.clone(), &replacement);
    let mut changed = source.to_owned();
    changed.replace_range(at, &changed_line);
    (changed != source).then_some(changed)
}

/// Distinguish response-level context methods such as Hono's `c.html(...)` from DOM, jQuery, and
/// Cheerio `.html(...)` calls.  The receiver must be the same simple context whose request member
/// produced the tainted HTTP value; names are recovered from the current finding, never a recipe.
fn request_context_html_response_sink(finding: &Finding) -> bool {
    if finding.source.kind != "http" {
        return false;
    }
    let api = finding.sink.api.trim().trim_end_matches(" =");
    let Some(receiver) = api.strip_suffix(".html") else {
        return false;
    };
    simple_identifier(receiver)
        && [format!("{receiver}.req."), format!("{receiver}.request.")]
            .iter()
            .any(|prefix| finding.source.expr.trim().starts_with(prefix))
}

/// Resolve a source that was assigned to one local and then interpolated into one template. The
/// trace identifies the roles, while the actual replacement range is recovered from source. The
/// complete `${...}` expression is encoded so fallback semantics such as `value || default` stay
/// intact (`String(value)` alone would turn `undefined` into a truthy string and break them).
fn traced_html_template_expression(
    finding: &Finding,
    source: &str,
) -> Option<(Range<usize>, Range<usize>)> {
    let assigned = finding
        .trace
        .iter()
        .filter(|step| {
            step.line == finding.source.line
                && step.file.as_deref().is_none_or(|file| file == finding.file)
        })
        .filter_map(|step| assigned_identifier(&step.note))
        .collect::<Vec<_>>();
    let [identifier] = assigned.as_slice() else {
        return None;
    };
    if !simple_identifier(identifier) {
        return None;
    }
    let interpolations = finding
        .trace
        .iter()
        .filter(|step| {
            step.note == "interpolated into a template"
                && step.file.as_deref().is_none_or(|file| file == finding.file)
        })
        .collect::<Vec<_>>();
    let [interpolation] = interpolations.as_slice() else {
        return None;
    };
    let at = line_range(source, interpolation.line as usize)?;
    let line = source.get(at.clone())?;
    let occurrences = expression_matches(line, identifier);
    let [occurrence] = occurrences.as_slice() else {
        return None;
    };
    let expression = enclosing_template_expression(line, occurrence.clone())?;
    let value = line.get(expression.clone())?;
    (expression_matches(value, identifier).len() == 1
        && safe_traced_html_text_fallback(value, identifier, finding, source))
    .then_some((at, expression))
}

/// A traced interpolation may preserve a scalar fallback chain, but it may not wrap the tainted
/// value in a helper or combine it with trusted markup. Encoding the whole result of such an
/// expression would double-encode an existing sanitizer or turn intentionally rendered HTML into
/// visible text. Additional fallback identifiers are accepted only when the current file proves
/// that they are values read from the same HTTP request context.
fn safe_traced_html_text_fallback(
    expression: &str,
    tainted: &str,
    finding: &Finding,
    source: &str,
) -> bool {
    let Some(operands) = split_scalar_fallback_chain(expression) else {
        return false;
    };
    operands.first().is_some_and(|value| *value == tainted)
        && operands.iter().all(|operand| {
            *operand == tainted
                || safe_html_text_literal(operand)
                || (simple_identifier(operand)
                    && request_context_assignment(source, operand, finding))
        })
}

fn split_scalar_fallback_chain(expression: &str) -> Option<Vec<&str>> {
    let bytes = expression.as_bytes();
    let mut quote = None;
    let mut escaped = false;
    let mut operator = None;
    let mut start = 0usize;
    let mut operands = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = *bytes.get(index)?;
        if let Some(active) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        let found = match bytes.get(index..index + 2) {
            Some(b"||") => Some("||"),
            Some(b"??") => Some("??"),
            _ => None,
        };
        if let Some(found) = found {
            if operator.is_some_and(|operator| operator != found) {
                return None;
            }
            operator = Some(found);
            let operand = expression.get(start..index)?.trim();
            if operand.is_empty() {
                return None;
            }
            operands.push(operand);
            index += 2;
            start = index;
            continue;
        }
        // Anything beyond identifiers, quoted scalars and a fallback operator is ambiguous here.
        if !byte.is_ascii_alphanumeric() && !matches!(byte, b'_' | b'$' | b'.' | b' ' | b'\t') {
            return None;
        }
        index += 1;
    }
    if quote.is_some() || escaped {
        return None;
    }
    let operand = expression.get(start..)?.trim();
    if operand.is_empty() {
        return None;
    }
    operands.push(operand);
    Some(operands)
}

fn safe_html_text_literal(value: &str) -> bool {
    parse_js_string(value).is_some_and(|value| !value.contains(['<', '>', '&', '"', '\'']))
}

fn request_context_assignment(source: &str, identifier: &str, finding: &Finding) -> bool {
    let expression = finding.source.expr.trim();
    let prefix = if let Some(at) = expression.find(".req.") {
        expression.get(..at + ".req.".len())
    } else if let Some(at) = expression.find(".request.") {
        expression.get(..at + ".request.".len())
    } else if expression.starts_with("req.") {
        Some("req.")
    } else if expression.starts_with("request.") {
        Some("request.")
    } else {
        None
    };
    let Some(prefix) = prefix else {
        return false;
    };
    let mut matches = 0usize;
    for line in source.lines() {
        let line = line.trim();
        let declaration = ["const ", "let ", "var "]
            .into_iter()
            .find_map(|keyword| line.strip_prefix(keyword));
        let Some(declaration) = declaration else {
            continue;
        };
        let Some(rest) = declaration.strip_prefix(identifier) else {
            continue;
        };
        if rest.starts_with(|character: char| character.is_ascii_alphanumeric() || character == '_')
        {
            continue;
        }
        let Some(value) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        if value.trim_start().starts_with(prefix) {
            matches += 1;
        }
    }
    matches == 1
}

fn enclosing_template_expression(line: &str, target: Range<usize>) -> Option<Range<usize>> {
    let mut result = None;
    for (open, _) in line.match_indices("${") {
        let start = open + 2;
        let end = matching_template_expression(line, start)?;
        if start <= target.start && target.end <= end {
            if result.is_some() {
                return None;
            }
            result = Some(start..end);
        }
    }
    result
}

struct HtmlTemplateContext {
    before: String,
    after: String,
}

/// Parse the template passed to the planned sink, discarding JavaScript interpolation bodies before
/// classifying the HTML context. Nested templates are declined: treating their backticks as the
/// outer boundary can turn script or attribute data into a false HTML-text match.
fn template_context_at_sink(
    source: &str,
    finding: &Finding,
    target: Range<usize>,
) -> Option<HtmlTemplateContext> {
    let sink_line = line_range(source, finding.sink.line as usize)?;
    let line = source.get(sink_line.clone())?;
    let sink_api = finding.sink.api.trim().trim_end_matches(" =");
    let occurrences = expression_matches(line, sink_api);
    let [sink_occurrence] = occurrences.as_slice() else {
        return None;
    };
    let sink_end = sink_line.start + sink_occurrence.end;
    let call_open = sink_end + source.get(sink_end..target.start)?.find('(')?;
    if !source.get(sink_end..call_open)?.trim().is_empty() {
        return None;
    }
    let open = call_open + 1 + source.get(call_open + 1..target.start)?.find('`')?;
    if !source.get(call_open + 1..open)?.trim().is_empty() {
        // The template must be the complete first argument.  A concatenated prefix, helper call,
        // tagged template, or a template in a later argument can choose a different output context.
        return None;
    }
    let bytes = source.as_bytes();
    let mut before = String::new();
    let mut after = String::new();
    let mut found = false;
    let mut static_start = open + 1;
    let mut index = static_start;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'\\' {
            index += 2;
            continue;
        }
        if byte == b'`' {
            if !found || target.end > index {
                return None;
            }
            if !matches!(
                source.get(index + 1..)?.trim_start().as_bytes().first(),
                Some(b',' | b')')
            ) {
                // A suffix operator or wrapper means the template is not the complete argument.
                return None;
            }
            after.push_str(source.get(static_start..index)?);
            return Some(HtmlTemplateContext { before, after });
        }
        if bytes.get(index..index + 2) == Some(b"${") {
            let static_text = source.get(static_start..index)?;
            if found {
                after.push_str(static_text);
            } else {
                before.push_str(static_text);
            }
            let expression_start = index + 2;
            let expression_end = matching_simple_template_expression(source, expression_start)?;
            let expression = source.get(expression_start..expression_end)?;
            let leading = expression.len() - expression.trim_start().len();
            let trailing = expression.trim_end().len();
            let trimmed = expression_start + leading..expression_start + trailing;
            if trimmed == target {
                if found {
                    return None;
                }
                found = true;
            } else if trimmed.start <= target.start && target.end <= trimmed.end {
                return None;
            } else {
                // Any other interpolation can create markup, repeat a derived alias, or change the
                // target's output contract.  This small operator handles exactly one interpolation.
                return None;
            }
            index = expression_end + 1;
            static_start = index;
            continue;
        }
        index += 1;
    }
    None
}

fn matching_simple_template_expression(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 1usize;
    let mut quote = None;
    let mut index = start;
    while let Some(&byte) = bytes.get(index) {
        if let Some(active) = quote {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        if byte == b'`' {
            return None;
        }
        if bytes.get(index..index + 2) == Some(b"//") {
            index = source
                .get(index..)?
                .find('\n')
                .map_or(bytes.len(), |at| index + at + 1);
            continue;
        }
        if bytes.get(index..index + 2) == Some(b"/*") {
            index += source.get(index + 2..)?.find("*/")? + 4;
            continue;
        }
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

fn unambiguous_html_text_context(before: &str, after: &str, require_static_markup: bool) -> bool {
    // JavaScript escape sequences can synthesize HTML delimiters after source-level parsing
    // (`\x3cscript>`).  This small operator intentionally handles literal static HTML only.
    if before.contains('\\') || after.contains('\\') {
        return false;
    }
    let lower = before.to_ascii_lowercase();
    // HTML has several non-obvious comment terminators (`<!-->`, `<!--->`, `--!>`).  Comments are
    // uncommon in response templates and unnecessary for this operator, so any prior opener makes
    // the context ambiguous and is declined rather than partially reimplementing the tokenizer.
    if lower.contains("<!--") {
        return false;
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Text,
        Tag {
            quote: Option<u8>,
            raw_after: Option<u8>,
        },
        RawText(u8),
    }

    let bytes = lower.as_bytes();
    let mut state = State::Text;
    let mut index = 0usize;
    while index < bytes.len() {
        let Some(&byte) = bytes.get(index) else {
            break;
        };
        match state {
            State::Text => {
                if byte == b'<' {
                    let mut name_at = index + 1;
                    let closing = bytes.get(name_at) == Some(&b'/');
                    if closing {
                        name_at += 1;
                    }
                    while bytes.get(name_at).is_some_and(u8::is_ascii_whitespace) {
                        name_at += 1;
                    }
                    let mut name_end = name_at;
                    while bytes
                        .get(name_end)
                        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
                    {
                        name_end += 1;
                    }
                    let name = lower.get(name_at..name_end).unwrap_or_default();
                    let raw_after = (!closing).then_some(match name {
                        "script" => 1,
                        "style" => 2,
                        "xmp" => 3,
                        "noscript" => 4,
                        "noembed" => 5,
                        "noframes" => 6,
                        "plaintext" => 7,
                        "iframe" => 8,
                        "title" => 9,
                        "textarea" => 10,
                        _ => 0,
                    });
                    state = State::Tag {
                        quote: None,
                        raw_after,
                    };
                }
                index += 1;
            }
            State::Tag {
                mut quote,
                raw_after,
            } => {
                if let Some(active) = quote {
                    if byte == active {
                        quote = None;
                    }
                    state = State::Tag { quote, raw_after };
                    index += 1;
                    continue;
                }
                if matches!(byte, b'\'' | b'"') {
                    let follows_equal = bytes
                        .get(..index)
                        .and_then(|prefix| prefix.iter().rfind(|byte| !byte.is_ascii_whitespace()))
                        == Some(&b'=');
                    if !follows_equal {
                        return false;
                    }
                    state = State::Tag {
                        quote: Some(byte),
                        raw_after,
                    };
                    index += 1;
                    continue;
                }
                if byte == b'>' {
                    state = match raw_after {
                        Some(kind @ 1..=10) => State::RawText(kind),
                        _ => State::Text,
                    };
                }
                index += 1;
            }
            State::RawText(kind) => {
                let name: &[u8] = match kind {
                    1 => b"script",
                    2 => b"style",
                    3 => b"xmp",
                    4 => b"noscript",
                    5 => b"noembed",
                    6 => b"noframes",
                    7 => b"plaintext",
                    8 => b"iframe",
                    9 => b"title",
                    10 => b"textarea",
                    _ => return false,
                };
                if kind != 7 && raw_text_closing_tag(bytes, index, name) {
                    state = State::Tag {
                        quote: None,
                        raw_after: None,
                    };
                    index += 2 + name.len();
                } else {
                    index += 1;
                }
            }
        }
    }
    if state != State::Text {
        return false;
    }
    if require_static_markup && !(before.contains('<') && after.contains('>')) {
        return false;
    }
    true
}

fn raw_text_closing_tag(bytes: &[u8], index: usize, name: &[u8]) -> bool {
    bytes.get(index..index + 2) == Some(b"</")
        && bytes.get(index + 2..index + 2 + name.len()) == Some(name)
        && bytes
            .get(index + 2 + name.len())
            .is_some_and(|byte| byte.is_ascii_whitespace() || matches!(*byte, b'>' | b'/'))
}

/// Keep a two-argument `new URL(requestValue, trustedBase)` construction on its trusted base. In
/// JavaScript, an absolute, protocol-relative, or backslash-prefixed first argument silently
/// replaces the base authority. This operator is deliberately limited to a base that is a literal
/// HTTP(S) URL or is selected from an array/object whose values are all literal HTTP(S) URLs.
fn anchor_ssrf_to_trusted_url_base(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::Ssrf || source.contains("__jssOriginPath") {
        return None;
    }
    let mut candidates = Vec::new();
    let mut cursor = 0usize;
    while let Some(found) = source.get(cursor..)?.find("new URL") {
        let call = cursor + found;
        cursor = call + "new URL".len();
        if !super::sink_binding::is_code_offset(source, call) {
            continue;
        }
        let before = source[..call].chars().next_back();
        let after = source[cursor..].chars().next();
        let identifier =
            |character: char| character.is_ascii_alphanumeric() || matches!(character, '_' | '$');
        if before.is_some_and(identifier) || after.is_some_and(identifier) {
            continue;
        }
        let whitespace = source.get(cursor..)?.len() - source.get(cursor..)?.trim_start().len();
        let open = cursor + whitespace;
        if source.as_bytes().get(open) != Some(&b'(') {
            continue;
        }
        let close = matching_paren(source, open)?;
        let arguments = split_top_level_ranges(source.get(open + 1..close)?, ',')?;
        if arguments.len() != 2 {
            continue;
        }
        let first = trimmed_range(source, open + 1, arguments.first()?)?;
        let second = trimmed_range(source, open + 1, arguments.get(1)?)?;
        if !trusted_http_base(source.get(second.clone())?, source, 0) {
            continue;
        }
        candidates.push((first, assigned_identifier_before(source, call)));
    }
    let selected = if candidates.len() == 1 {
        candidates.pop()?.0
    } else {
        let sink_argument = finding.sink.arg.trim();
        let matching = candidates
            .into_iter()
            .filter(|(_, name)| {
                name.as_deref()
                    .is_some_and(|name| contains_identifier_token(sink_argument, name))
            })
            .collect::<Vec<_>>();
        let [(range, _)] = matching.as_slice() else {
            return None;
        };
        range.clone()
    };
    let original = source.get(selected.clone())?;
    let mut changed = source.to_owned();
    changed.replace_range(selected, &format!("__jssOriginPath({original})"));
    Some(insert_after_shebang(
        &changed,
        "function __jssOriginPath(value) { const parsed = new URL(String(value), 'http://jsspector.invalid'); return parsed.pathname + parsed.search; }\n",
    ))
}

fn trimmed_range(source: &str, base: usize, relative: &Range<usize>) -> Option<Range<usize>> {
    let value = source.get(base + relative.start..base + relative.end)?;
    let leading = value.len() - value.trim_start().len();
    let trailing = value.len() - value.trim_end().len();
    Some(base + relative.start + leading..base + relative.end - trailing)
}

fn assigned_identifier_before(source: &str, expression: usize) -> Option<String> {
    let line_start = source.get(..expression)?.rfind('\n').map_or(0, |at| at + 1);
    let prefix = source.get(line_start..expression)?;
    let (left, right) = prefix.rsplit_once('=')?;
    if !right.trim().is_empty() {
        return None;
    }
    let name = left.split_ascii_whitespace().last()?.trim();
    simple_identifier(name).then(|| name.to_owned())
}

fn contains_identifier_token(source: &str, needle: &str) -> bool {
    source.match_indices(needle).any(|(at, _)| {
        let identifier =
            |character: char| character.is_ascii_alphanumeric() || matches!(character, '_' | '$');
        source[..at]
            .chars()
            .next_back()
            .is_none_or(|character| !identifier(character))
            && source[at + needle.len()..]
                .chars()
                .next()
                .is_none_or(|character| !identifier(character))
    })
}

fn trusted_http_base(expression: &str, source: &str, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    let expression = expression.trim();
    if literal_http_base(expression) {
        return true;
    }
    let root_end = expression.find(['[', '.']).unwrap_or(expression.len());
    let root = expression[..root_end].trim();
    if !simple_identifier(root) {
        return false;
    }
    let Some(initializer) = named_initializer(source, root) else {
        return false;
    };
    if expression.len() == root_end {
        return trusted_http_base(initializer, source, depth + 1);
    }
    let initializer = initializer.trim();
    if initializer.starts_with('[') && initializer.ends_with(']') {
        let Some(values) = split_top_level(
            initializer
                .get(1..initializer.len() - 1)
                .unwrap_or_default(),
            ',',
        ) else {
            return false;
        };
        let values = values
            .iter()
            .filter(|value| !value.trim().is_empty())
            .collect::<Vec<_>>();
        return !values.is_empty() && values.iter().all(|value| literal_http_base(value.trim()));
    }
    if initializer.starts_with('{') && initializer.ends_with('}') {
        let Some(entries) = split_top_level(
            initializer
                .get(1..initializer.len() - 1)
                .unwrap_or_default(),
            ',',
        ) else {
            return false;
        };
        let entries = entries
            .iter()
            .filter(|entry| !entry.trim().is_empty())
            .collect::<Vec<_>>();
        return !entries.is_empty()
            && entries.iter().all(|entry| {
                let Some(parts) = split_top_level(entry, ':') else {
                    return false;
                };
                parts.len() == 2
                    && parts
                        .get(1)
                        .is_some_and(|value| literal_http_base(value.trim()))
            });
    }
    false
}

fn literal_http_base(expression: &str) -> bool {
    let expression = expression.trim();
    let Some(quote) = expression.chars().next() else {
        return false;
    };
    if !matches!(quote, '\'' | '"') || !expression.ends_with(quote) || expression.len() < 3 {
        return false;
    }
    let value = &expression[1..expression.len() - 1];
    let Some(rest) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.is_empty()
        && !authority.contains(['@', '\\', '[', ']'])
        && authority.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | ':')
        })
}

fn named_initializer<'a>(source: &'a str, name: &str) -> Option<&'a str> {
    let mut initializers = Vec::new();
    for keyword in ["const", "let"] {
        let declaration = format!("{keyword} {name}");
        for (at, _) in source.match_indices(&declaration) {
            if !super::sink_binding::is_code_offset(source, at) {
                continue;
            }
            let before = source[..at].chars().next_back();
            if before.is_some_and(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '_' | '$')
            }) {
                continue;
            }
            let mut start = at + declaration.len();
            let after_name = source.get(start..)?.chars().next();
            if after_name.is_some_and(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '_' | '$')
            }) {
                continue;
            }
            start += source.get(start..)?.len() - source.get(start..)?.trim_start().len();
            if source.as_bytes().get(start) != Some(&b'=') {
                continue;
            }
            start += 1;
            start += source.get(start..)?.len() - source.get(start..)?.trim_start().len();
            let end = match source.as_bytes().get(start) {
                Some(b'{') => matching_brace(source, start)?.saturating_add(1),
                Some(b'[') => matching_square(source, start)?.saturating_add(1),
                _ => source
                    .get(start..)?
                    .find([';', '\n'])
                    .map_or(source.len(), |length| start + length),
            };
            initializers.push(source.get(start..end)?.trim());
        }
    }
    let [initializer] = initializers.as_slice() else {
        return None;
    };
    Some(initializer)
}

fn matching_square(source: &str, open: usize) -> Option<usize> {
    if source.as_bytes().get(open) != Some(&b'[') {
        return None;
    }
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut quote = None;
    let mut index = open;
    while let Some(&byte) = bytes.get(index) {
        if let Some(active) = quote {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        match byte {
            b'[' => depth += 1,
            b']' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

/// Attach a guarded DNS lookup to an existing Node core `http(s).get/request` call. The operator
/// preserves the URL, callback and literal request options, and declines the overloaded
/// options-only form or dynamically assembled option objects rather than guessing their shape.
fn pin_node_request_socket_lookup(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::Ssrf || source.contains("__jssPublicUrl") {
        return None;
    }
    let callee = sink_callee(finding);
    if !matches!(callee.as_str(), "get" | "request") {
        return None;
    }
    let line_range = line_range(source, finding.sink.line as usize)?;
    let line = source.get(line_range.clone())?;
    let call = find_word(line, &callee)?;
    let open = call + callee.len() + line.get(call + callee.len()..)?.find('(')?;
    if !line.get(call + callee.len()..open)?.trim().is_empty() {
        return None;
    }
    let global_open = line_range.start + open;
    if !super::sink_binding::is_code_offset(source, line_range.start + call) {
        return None;
    }
    let close = matching_paren(source, global_open)?;
    let arguments = split_top_level_ranges(source.get(global_open + 1..close)?, ',')?;
    if arguments.is_empty() || arguments.len() > 3 {
        return None;
    }
    let first = trimmed_range(source, global_open + 1, arguments.first()?)?;
    let raw = source.get(first.clone())?;
    if raw.starts_with('{') || raw.is_empty() {
        return None;
    }

    let mut edits = vec![(first, format!("__jssPublicUrl({raw})"))];
    match arguments.as_slice() {
        [_] => edits.push((close..close, ", { lookup: __jssLookup }".to_owned())),
        [_, second] => {
            let second = trimmed_range(source, global_open + 1, second)?;
            let value = source.get(second.clone())?;
            if value.starts_with('{') {
                if contains_identifier_token(value, "lookup") {
                    return None;
                }
                edits.push(object_tail_insertion(
                    source,
                    &second,
                    "lookup: __jssLookup",
                )?);
            } else if callback_expression(value) {
                edits.push((
                    second.start..second.start,
                    "{ lookup: __jssLookup }, ".to_owned(),
                ));
            } else {
                return None;
            }
        }
        [_, second, _] => {
            let second = trimmed_range(source, global_open + 1, second)?;
            let value = source.get(second.clone())?;
            if !value.starts_with('{') || contains_identifier_token(value, "lookup") {
                return None;
            }
            edits.push(object_tail_insertion(
                source,
                &second,
                "lookup: __jssLookup",
            )?);
        }
        _ => return None,
    }
    edits.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
    let mut changed = source.to_owned();
    for (range, replacement) in edits {
        changed.replace_range(range, &replacement);
    }
    // An SSRF repair edits the file the request is made in.
    let file = finding.sink.file.as_deref().unwrap_or(&finding.file);
    let imports = if es_module(file, source) {
        "import * as __jssDns from 'node:dns';\nimport * as __jssNet from 'node:net';\n"
    } else {
        "const __jssDns = require('node:dns');\nconst __jssNet = require('node:net');\n"
    };
    Some(insert_after_shebang(
        &changed,
        &format!("{imports}{SSRF_NODE_LOOKUP_HELPER}\n"),
    ))
}

/// Pin Axios to guarded Node HTTP(S) agents. `proxy: false` is part of the security boundary: an
/// ambient proxy would otherwise resolve and connect outside these agents. Axios' redirect layer
/// carries the selected agent into each redirected request, so the lookup is repeated per hop.
fn pin_axios_socket_lookup(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::Ssrf || source.contains("__jssHttpAgent") {
        return None;
    }
    let callee = sink_callee(finding);
    if !matches!(callee.as_str(), "get" | "head" | "request") {
        return None;
    }
    let line_range = line_range(source, finding.sink.line as usize)?;
    let line = source.get(line_range.clone())?;
    let call = find_word(line, &callee)?;
    if !line.get(..call)?.trim_end().ends_with("axios.") {
        return None;
    }
    let open = call + callee.len() + line.get(call + callee.len()..)?.find('(')?;
    if !line.get(call + callee.len()..open)?.trim().is_empty() {
        return None;
    }
    let global_open = line_range.start + open;
    if !super::sink_binding::is_code_offset(source, line_range.start + call) {
        return None;
    }
    let close = matching_paren(source, global_open)?;
    let arguments = split_top_level_ranges(source.get(global_open + 1..close)?, ',')?;
    if arguments.is_empty() || arguments.len() > 2 {
        return None;
    }
    let first = trimmed_range(source, global_open + 1, arguments.first()?)?;
    let raw = source.get(first.clone())?;
    if raw.starts_with('{') || raw.is_empty() {
        return None;
    }
    let agents = "httpAgent: __jssHttpAgent, httpsAgent: __jssHttpsAgent, proxy: false";
    let mut edits = vec![(first, format!("__jssPublicUrl({raw})"))];
    match arguments.as_slice() {
        [_] => edits.push((close..close, format!(", {{ {agents} }}"))),
        [_, second] => {
            let second = trimmed_range(source, global_open + 1, second)?;
            let value = source.get(second.clone())?;
            if !value.starts_with('{')
                || ["httpAgent", "httpsAgent", "proxy", "lookup"]
                    .iter()
                    .any(|name| contains_identifier_token(value, name))
            {
                return None;
            }
            edits.push(object_tail_insertion(source, &second, agents)?);
        }
        _ => return None,
    }
    edits.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
    let mut changed = source.to_owned();
    for (range, replacement) in edits {
        changed.replace_range(range, &replacement);
    }
    // An SSRF repair edits the file the request is made in.
    let file = finding.sink.file.as_deref().unwrap_or(&finding.file);
    let imports = if es_module(file, source) {
        "import * as __jssHttp from 'node:http';\nimport * as __jssHttps from 'node:https';\nimport * as __jssDns from 'node:dns';\nimport * as __jssNet from 'node:net';\n"
    } else {
        "const __jssHttp = require('node:http');\nconst __jssHttps = require('node:https');\nconst __jssDns = require('node:dns');\nconst __jssNet = require('node:net');\n"
    };
    let helper = format!(
        "{imports}{SSRF_NODE_LOOKUP_HELPER}\nconst __jssHttpAgent = new __jssHttp.Agent({{ lookup: __jssLookup }});\nconst __jssHttpsAgent = new __jssHttps.Agent({{ lookup: __jssLookup }});\n"
    );
    Some(insert_after_shebang(&changed, &helper))
}

fn object_tail_insertion(
    source: &str,
    object: &Range<usize>,
    fields: &str,
) -> Option<(Range<usize>, String)> {
    let value = source.get(object.clone())?;
    if !value.starts_with('{') || !value.ends_with('}') {
        return None;
    }
    let body = value.get(1..value.len() - 1)?;
    let trimmed = body.trim_end();
    let insertion = if trimmed.trim_start().is_empty() {
        format!(" {fields} ")
    } else if trimmed.ends_with(',') {
        format!(" {fields}")
    } else {
        format!(", {fields}")
    };
    let at = object.start.checked_add(1 + trimmed.len())?;
    Some((at..at, insertion))
}

fn callback_expression(value: &str) -> bool {
    let value = value.trim_start();
    value.starts_with("function")
        || value.starts_with("async ")
        || value.starts_with('(')
        || simple_identifier(value)
        || value.contains("=>")
}

const SSRF_NODE_LOOKUP_HELPER: &str = r#"const __jssBlocked = new __jssNet.BlockList();
for (const [address, prefix] of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],['172.16.0.0',12],['192.0.0.0',24],['192.0.2.0',24],['192.88.99.0',24],['192.168.0.0',16],['198.18.0.0',15],['198.51.100.0',24],['203.0.113.0',24],['224.0.0.0',4],['240.0.0.0',4]]) __jssBlocked.addSubnet(address, prefix, 'ipv4');
for (const [address, prefix] of [['::',128],['::1',128],['64:ff9b::',96],['100::',64],['2001::',32],['2001:db8::',32],['2002::',16],['fc00::',7],['fe80::',10],['ff00::',8]]) __jssBlocked.addSubnet(address, prefix, 'ipv6');
function __jssAddress(address) { const dotted = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address); if (dotted) return [dotted[1], 'ipv4']; const hexadecimal = /^(?:::ffff:|(?:0*:){5}ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(address); if (hexadecimal) { const high = parseInt(hexadecimal[1], 16); const low = parseInt(hexadecimal[2], 16); return [[high >> 8, high & 255, low >> 8, low & 255].join('.'), 'ipv4']; } return [address, __jssNet.isIP(address) === 6 ? 'ipv6' : 'ipv4']; }
function __jssIsPublic(address) { const [normalized, family] = __jssAddress(address); return __jssNet.isIP(normalized) !== 0 && !__jssBlocked.check(normalized, family); }
function __jssLookup(hostname, options, callback) { const lookupOptions = typeof options === 'number' ? { family: options } : (options && typeof options === 'object' ? options : {}); __jssDns.lookup(hostname, { ...lookupOptions, all: true, verbatim: true }, (error, addresses) => { if (error) return callback(error); if (!addresses.length || addresses.some(({ address }) => !__jssIsPublic(address))) return callback(new Error('blocked address')); if (lookupOptions.all) return callback(null, addresses); const selected = addresses.find(({ family }) => family === 4) || addresses[0]; callback(null, selected.address, selected.family); }); }
function __jssPublicUrl(raw) { const target = new URL(String(raw)); if (!['http:', 'https:'].includes(target.protocol) || target.username || target.password) throw new TypeError('blocked URL'); const literal = target.hostname.replace(/^\[|\]$/g, ''); if (__jssNet.isIP(literal) && !__jssIsPublic(literal)) throw new TypeError('blocked address'); return target; }"#;

/// Replace a raw global fetch with a socket-pinned HTTP(S) implementation. The emitted helper is
/// compiled code owned by JSSpector, not recipe text. It validates literal and DNS addresses,
/// normalizes IPv4-mapped IPv6, reuses the checked lookup for the actual socket, and revalidates
/// every redirect while returning a native Response-compatible value, its body decoded from the
/// response's `Content-Encoding` as fetch would.
fn pin_ssrf_socket_lookup(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::Ssrf
        || sink_callee(finding) != "fetch"
        || source.contains("__jssSafeFetch")
        || non_node_fetch_runtime(source)
    {
        return None;
    }
    let line_at = line_range(source, finding.sink.line as usize)?;
    let line = source.get(line_at.clone())?;
    let fetch_at = find_word(line, "fetch")?;
    if !line.get(fetch_at + 5..)?.trim_start().starts_with('(') {
        return None;
    }
    // An SSRF repair edits the file the request is made in.
    let file = finding.sink.file.as_deref().unwrap_or(&finding.file);
    let imports = if es_module(file, source) {
        "import * as __jssHttp from 'node:http';\nimport * as __jssHttps from 'node:https';\nimport * as __jssDns from 'node:dns';\nimport * as __jssNet from 'node:net';\nimport * as __jssZlib from 'node:zlib';\n"
    } else {
        "const __jssHttp = require('node:http');\nconst __jssHttps = require('node:https');\nconst __jssDns = require('node:dns');\nconst __jssNet = require('node:net');\nconst __jssZlib = require('node:zlib');\n"
    };
    let helper = format!("{imports}{SSRF_SOCKET_HELPER}\n");
    let mut changed_line = line.to_owned();
    changed_line.replace_range(fetch_at..fetch_at + 5, "__jssSafeFetch");
    let mut changed = source.to_owned();
    changed.replace_range(line_at, &changed_line);
    Some(insert_after_shebang(&changed, &helper))
}

/// The socket-pinned fetch operator is deliberately a Node.js codemod: it imports `node:http`,
/// `node:https`, `node:dns`, and `node:net`.  A global `fetch` spelling alone is not sufficient
/// evidence that those modules exist.  Decline known Edge/Worker/Deno/Bun entry points before a
/// candidate is materialized; the proof sandwich would reject the broken candidate later, but
/// applying it would waste the fixing budget and misstate the recipe's applicability.
fn non_node_fetch_runtime(source: &str) -> bool {
    let compact: String = source
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    [
        "runtime:'edge'",
        "runtime:\"edge\"",
        "runtime:`edge`",
        "Deno.serve(",
        "Bun.serve(",
        "addEventListener('fetch'",
        "addEventListener(\"fetch\"",
        "exportdefault{fetch(",
        "exportdefault{asyncfetch(",
    ]
    .iter()
    .any(|marker| compact.contains(marker))
}

/// Reuse a fixed HTTPS content gateway that the same Worker already uses for the same requested
/// URL. This covers a common edge-runtime shape: a gateway first returns normalized text, followed
/// by an unsafe direct-fetch fallback that consumes raw HTML. The gateway expression is captured
/// from the checkout; recipes do not store a hostname. The fallback explicitly requests HTML from
/// that gateway, so this is not a second copy of the already-failed text extraction. The URL
/// interpolation must occur strictly after a literal HTTPS authority, so request data can never
/// alter the scheme, credentials, host, or port.
pub(super) fn bind_ssrf_to_existing_https_gateway(
    finding: &Finding,
    source: &str,
) -> Option<String> {
    if finding.class != VulnClass::Ssrf
        || sink_callee(finding) != "fetch"
        || !non_node_fetch_runtime(source)
    {
        return None;
    }
    let argument = finding.sink.arg.trim();
    if argument.is_empty()
        || !argument.chars().enumerate().all(|(index, character)| {
            character == '_'
                || character == '$'
                || character.is_ascii_alphanumeric() && (index > 0 || !character.is_ascii_digit())
        })
    {
        return None;
    }
    let sink_line = line_range(source, finding.sink.line as usize)?;
    let before_sink = source.get(..sink_line.start)?;
    let normalized_before_sink = before_sink.to_ascii_lowercase();
    if !(normalized_before_sink.contains("x-return-format")
        || normalized_before_sink.contains("x-respond-with"))
        || !normalized_before_sink.contains("markdown")
    {
        return None;
    }
    let gateway = before_sink
        .match_indices("fetch")
        .filter_map(|(at, _)| {
            let before = before_sink.as_bytes().get(at.wrapping_sub(1)).copied();
            let after = before_sink.as_bytes().get(at + 5).copied();
            if before
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
                || after
                    .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
            {
                return None;
            }
            let open = at + 5 + before_sink.get(at + 5..)?.find('(')?;
            if !before_sink.get(at + 5..open)?.trim().is_empty() {
                return None;
            }
            let close = matching_paren(before_sink, open)?;
            let arguments = split_top_level(before_sink.get(open + 1..close)?, ',')?;
            let first = arguments.first()?.trim();
            fixed_https_gateway_template(first, argument).then(|| first.to_owned())
        })
        .last()?;

    let line = source.get(sink_line.clone())?;
    let fetch_at = find_word(line, "fetch")?;
    let open = fetch_at + 5 + line.get(fetch_at + 5..)?.find('(')?;
    if !line.get(fetch_at + 5..open)?.trim().is_empty() {
        return None;
    }
    let tail = line.get(open + 1..)?;
    let end = tail.find(',').or_else(|| tail.find(')'))?;
    let raw = tail.get(..end)?;
    if raw.trim() != argument {
        return None;
    }
    let response = line
        .get(..fetch_at)?
        .split_once('=')?
        .0
        .split_whitespace()
        .last()?;
    if !response.chars().enumerate().all(|(index, character)| {
        character == '_'
            || character == '$'
            || character.is_ascii_alphanumeric() && (index > 0 || !character.is_ascii_digit())
    }) {
        return None;
    }
    let global_open = sink_line.start + open;
    let global_close = matching_paren(source, global_open)?;
    let after_call = source
        .get(global_close + 1..)?
        .chars()
        .take(2500)
        .collect::<String>();
    if !after_call.contains(&format!("await {response}.text()"))
        || !["<title", "<body", "<article"]
            .iter()
            .any(|marker| after_call.contains(marker))
    {
        return None;
    }

    let call_tail = source.get(sink_line.start + open + 1 + end..global_close)?;
    let headers_at = find_word(call_tail, "headers")?;
    let after_headers = call_tail.get(headers_at + "headers".len()..)?;
    let colon = after_headers.find(':')?;
    if !after_headers.get(..colon)?.trim().is_empty() {
        return None;
    }
    let object_rel = colon + 1 + after_headers.get(colon + 1..)?.find('{')?;
    if !after_headers.get(colon + 1..object_rel)?.trim().is_empty() {
        return None;
    }
    let object_open = sink_line.start + open + 1 + end + headers_at + "headers".len() + object_rel;
    let object_close = matching_brace(source, object_open)?;
    if object_close > global_close {
        return None;
    }
    let headers = source.get(object_open + 1..object_close)?;
    if headers.to_ascii_lowercase().contains("x-respond-with")
        || headers.to_ascii_lowercase().contains("x-return-format")
    {
        return None;
    }
    let accept_key = ["'Accept'", "\"Accept\"", "Accept"]
        .iter()
        .filter_map(|key| headers.find(key).map(|at| (at, *key)))
        .min_by_key(|(at, _)| *at)?;
    if headers[accept_key.0 + accept_key.1.len()..].contains("Accept") {
        return None;
    }
    let after_accept = headers.get(accept_key.0 + accept_key.1.len()..)?;
    let accept_colon = after_accept.find(':')?;
    let value_tail = after_accept.get(accept_colon + 1..)?.trim_start();
    let quote = value_tail.chars().next()?;
    if !matches!(quote, '\'' | '"') {
        return None;
    }
    let value_end = value_tail.get(1..)?.find(quote)? + 2;
    let value_start = object_open
        + 1
        + accept_key.0
        + accept_key.1.len()
        + accept_colon
        + 1
        + after_accept.get(accept_colon + 1..)?.len()
        - value_tail.len();
    let value_range = value_start..value_start + value_end;
    let accept_line_start = source[..value_start].rfind('\n').map_or(0, |at| at + 1);
    let indent = &source[accept_line_start..value_start][..source[accept_line_start..value_start]
        .len()
        - source[accept_line_start..value_start].trim_start().len()];

    let leading = raw.len() - raw.trim_start().len();
    let trailing = raw.len() - raw.trim_end().len();
    let mut changed = source.to_owned();
    let argument_range =
        sink_line.start + open + 1 + leading..sink_line.start + open + 1 + raw.len() - trailing;
    let mut edits = vec![
        (value_range, "'text/plain'".to_owned()),
        (
            object_open + 1..object_open + 1,
            format!("\n{indent}'X-Respond-With': 'html',"),
        ),
        (argument_range, gateway),
    ];
    edits.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
    for (range, replacement) in edits {
        changed.replace_range(range, &replacement);
    }
    Some(changed)
}

fn fixed_https_gateway_template(expression: &str, argument: &str) -> bool {
    let Some(body) = expression
        .strip_prefix('`')
        .and_then(|body| body.strip_suffix('`'))
    else {
        return false;
    };
    let marker = format!("${{{argument}}}");
    let mut occurrences = body.match_indices(&marker);
    let Some((at, _)) = occurrences.next() else {
        return false;
    };
    if occurrences.next().is_some() || body.contains("${") && body.matches("${").count() != 1 {
        return false;
    }
    let prefix = &body[..at];
    let Some(authority_and_path) = prefix.strip_prefix("https://") else {
        return false;
    };
    let Some(slash) = authority_and_path.find('/') else {
        return false;
    };
    let authority = &authority_and_path[..slash];
    !authority.is_empty()
        && !authority.contains(['@', '[', ']', ':', '\\', '`'])
        && authority.split('.').count() >= 2
        && authority
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-'))
}

/// The literal, attacker-independent prefix of a fixed HTTPS gateway at the finding's sink after
/// [`bind_ssrf_to_existing_https_gateway`] materialized it. Fix proof uses this only to configure a
/// verifier-owned, in-process gateway fixture; the value is derived from the checkout and is never
/// stored in a recipe.
pub(super) fn fixed_https_gateway_prefix(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::Ssrf || sink_callee(finding) != "fetch" {
        return None;
    }
    let argument = finding.sink.arg.trim();
    let sink_line = line_range(source, finding.sink.line as usize)?;
    let line = source.get(sink_line.clone())?;
    let fetch_at = find_word(line, "fetch")?;
    let open = fetch_at + 5 + line.get(fetch_at + 5..)?.find('(')?;
    let global_open = sink_line.start + open;
    let global_close = matching_paren(source, global_open)?;
    let arguments = split_top_level(source.get(global_open + 1..global_close)?, ',')?;
    let expression = arguments.first()?.trim();
    if !fixed_https_gateway_template(expression, argument) {
        return None;
    }
    let body = expression.strip_prefix('`')?.strip_suffix('`')?;
    let marker = format!("${{{argument}}}");
    Some(body.strip_suffix(&marker)?.to_owned())
}

/// Derive an exact allowlist only from literal HTTPS upstreams already present in the current
/// source file. No hostname is stored in the recipe. A generic proxy with no local contract simply
/// does not match this operator and falls through to socket pinning/native/AI strategies.
fn enforce_exact_host_allowlist(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::Ssrf
        || sink_callee(finding) != "fetch"
        || source.contains("__jssFetchAllowed")
    {
        return None;
    }
    let hosts = literal_https_hosts(source);
    if hosts.is_empty() || hosts.len() > 16 {
        return None;
    }
    let at = line_range(source, finding.sink.line as usize)?;
    let line = source.get(at.clone())?;
    let fetch_at = find_word(line, "fetch")?;
    if !line.get(fetch_at + 5..)?.trim_start().starts_with('(') {
        return None;
    }
    let hosts = hosts
        .iter()
        .map(|host| serde_json::to_string(host).ok())
        .collect::<Option<Vec<_>>>()?
        .join(", ");
    let helper = format!(
        "const __jssAllowedHosts = new Set([{hosts}]);\nasync function __jssFetchAllowed(raw, init = {{}}, redirects = 0) {{\n  if (redirects > 5) throw new Error('too many redirects');\n  const target = new URL(String(raw));\n  if (target.protocol !== 'https:' || target.username || target.password || (target.port && target.port !== '443') || !__jssAllowedHosts.has(target.hostname.toLowerCase())) throw new Error('blocked target');\n  const response = await fetch(target, {{ ...init, redirect: 'manual' }});\n  if (response.status >= 300 && response.status < 400) {{\n    const location = response.headers.get('location');\n    if (!location) throw new Error('redirect without location');\n    return __jssFetchAllowed(new URL(location, target), init, redirects + 1);\n  }}\n  return response;\n}}\n"
    );
    let mut changed_line = line.to_owned();
    changed_line.replace_range(fetch_at..fetch_at + 5, "__jssFetchAllowed");
    let mut changed = source.to_owned();
    changed.replace_range(at, &changed_line);
    Some(insert_after_shebang(&changed, &helper))
}

const SSRF_SOCKET_HELPER: &str = r#"const __jssBlocked = new __jssNet.BlockList();
for (const [address, prefix] of [['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],['172.16.0.0',12],['192.0.0.0',24],['192.0.2.0',24],['192.88.99.0',24],['192.168.0.0',16],['198.18.0.0',15],['198.51.100.0',24],['203.0.113.0',24],['224.0.0.0',4],['240.0.0.0',4]]) __jssBlocked.addSubnet(address, prefix, 'ipv4');
for (const [address, prefix] of [['::',128],['::1',128],['64:ff9b::',96],['100::',64],['2001::',32],['2001:db8::',32],['2002::',16],['fc00::',7],['fe80::',10],['ff00::',8]]) __jssBlocked.addSubnet(address, prefix, 'ipv6');
function __jssAddress(address) {
  const dotted = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
  if (dotted) return [dotted[1], 'ipv4'];
  const hexadecimal = /^(?:::ffff:|(?:0*:){5}ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(address);
  if (hexadecimal) { const high = parseInt(hexadecimal[1], 16); const low = parseInt(hexadecimal[2], 16); return [[high >> 8, high & 255, low >> 8, low & 255].join('.'), 'ipv4']; }
  return [address, __jssNet.isIP(address) === 6 ? 'ipv6' : 'ipv4'];
}
function __jssIsPublic(address) { const [normalized, family] = __jssAddress(address); return __jssNet.isIP(normalized) !== 0 && !__jssBlocked.check(normalized, family); }
function __jssLookup(hostname, options, callback) {
  const lookupOptions = typeof options === 'number' ? { family: options } : (options && typeof options === 'object' ? options : {});
  __jssDns.lookup(hostname, { ...lookupOptions, all: true, verbatim: true }, (error, addresses) => {
    if (error) return callback(error);
    if (!addresses.length || addresses.some(({ address }) => !__jssIsPublic(address))) return callback(new Error('blocked address'));
    if (lookupOptions.all) return callback(null, addresses);
    const selected = addresses.find(({ family }) => family === 4) || addresses[0];
    callback(null, selected.address, selected.family);
  });
}
function __jssResponseHeaders(rawHeaders) {
  const headers = new Headers();
  for (let index = 0; index < rawHeaders.length; index += 2) headers.append(rawHeaders[index], rawHeaders[index + 1]);
  return headers;
}
// Decode the body as fetch does: codings in reverse order, an unknown one leaves the body as sent.
function __jssDecode(body, header) {
  if (!body.length) return body;
  let decoded = body;
  for (const coding of String(header || '').toLowerCase().split(',').map((value) => value.trim()).filter(Boolean).reverse()) {
    if (coding === 'gzip' || coding === 'x-gzip') decoded = __jssZlib.gunzipSync(decoded, { finishFlush: __jssZlib.constants.Z_SYNC_FLUSH });
    else if (coding === 'deflate') decoded = ((decoded[0] & 0x0f) === 0x08 ? __jssZlib.inflateSync : __jssZlib.inflateRawSync)(decoded, { finishFlush: __jssZlib.constants.Z_SYNC_FLUSH });
    else if (coding === 'br') decoded = __jssZlib.brotliDecompressSync(decoded, { finishFlush: __jssZlib.constants.BROTLI_OPERATION_FLUSH });
    else if (coding === 'zstd' && typeof __jssZlib.zstdDecompressSync === 'function') decoded = __jssZlib.zstdDecompressSync(decoded);
    else return body;
  }
  return decoded;
}
function __jssAbortReason(signal) { return signal && signal.reason ? signal.reason : new DOMException('This operation was aborted', 'AbortError'); }
async function __jssSafeFetch(raw, init = {}, redirects = 0, prepared) {
  if (redirects > 20) throw new TypeError('redirect count exceeded');
  const input = prepared || new Request(raw, init);
  const target = new URL(input.url);
  if (!['http:', 'https:'].includes(target.protocol) || target.username || target.password) throw new TypeError('blocked URL');
  const literal = target.hostname.replace(/^\[|\]$/g, '');
  if (__jssNet.isIP(literal) && !__jssIsPublic(literal)) throw new TypeError('blocked address');
  if (input.signal.aborted) throw __jssAbortReason(input.signal);
  const method = input.method.toUpperCase();
  const body = input.body && !['GET', 'HEAD'].includes(method) ? Buffer.from(await input.arrayBuffer()) : null;
  const headers = Object.fromEntries(input.headers.entries());
  delete headers.host;
  const transport = target.protocol === 'https:' ? __jssHttps : __jssHttp;
  return new Promise((resolve, reject) => {
    let settled = false;
    const cleanup = () => input.signal.removeEventListener('abort', abort);
    const fail = (error) => { if (!settled) { settled = true; cleanup(); reject(error); } };
    const outbound = transport.request(target, { method, headers, lookup: __jssLookup }, (upstream) => {
      const status = upstream.statusCode || 0;
      const location = upstream.headers.location;
      if (status >= 300 && status < 400 && location) {
        if (input.redirect === 'error') { upstream.resume(); fail(new TypeError('redirect mode is set to error')); return; }
        if (input.redirect === 'follow') {
          upstream.resume();
          let nextMethod = method;
          let nextBody = body;
          const nextHeaders = new Headers(input.headers);
          if (status === 303 && method !== 'HEAD' || (status === 301 || status === 302) && method === 'POST') {
            nextMethod = 'GET';
            nextBody = null;
            for (const name of ['content-encoding', 'content-language', 'content-length', 'content-location', 'content-type']) nextHeaders.delete(name);
          }
          const nextTarget = new URL(location, target);
          if (nextTarget.origin !== target.origin) for (const name of ['authorization', 'cookie', 'proxy-authorization']) nextHeaders.delete(name);
          const next = new Request(nextTarget, { method: nextMethod, headers: nextHeaders, body: nextBody, redirect: input.redirect, signal: input.signal });
          settled = true;
          cleanup();
          __jssSafeFetch(nextTarget, {}, redirects + 1, next).then(resolve, reject);
          return;
        }
      }
      const chunks = [];
      upstream.on('data', (chunk) => chunks.push(chunk));
      upstream.on('error', fail);
      upstream.on('end', () => {
        if (settled) return;
        const nullBody = method === 'HEAD' || [101, 204, 205, 304].includes(status);
        let payload = null;
        if (!nullBody) {
          try { payload = __jssDecode(Buffer.concat(chunks), upstream.headers['content-encoding']); } catch (error) { fail(error); return; }
        }
        settled = true;
        cleanup();
        const response = new Response(payload, { status, statusText: upstream.statusMessage || '', headers: __jssResponseHeaders(upstream.rawHeaders) });
        Object.defineProperties(response, { url: { value: target.href }, redirected: { value: redirects > 0 } });
        resolve(response);
      });
    });
    const abort = () => outbound.destroy(__jssAbortReason(input.signal));
    input.signal.addEventListener('abort', abort, { once: true });
    outbound.on('error', fail);
    if (body) outbound.write(body);
    outbound.end();
  });
}"#;

/// Coerce one directly-tainted member expression used on the sink line to a scalar string. This
/// blocks Mongo-style operator objects while avoiding guesses about shorthand properties or values
/// assembled on other lines. Contract changes (ObjectId/number fields, for example) are rejected by
/// the mandatory benign control rather than trusted from the recipe.
fn coerce_nosql_filter_leaf_to_string(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::NosqlInjection {
        return None;
    }
    let expression = finding.source.expr.trim();
    if !direct_request_leaf_expression(expression) {
        return None;
    }
    let sink_line = line_range(source, finding.sink.line as usize)?;
    let line = source.get(sink_line.clone())?;
    let sink = sink_callee(finding);
    let sink_at = find_word(line, &sink)?;
    if !line
        .get(sink_at + sink.len()..)?
        .trim_start()
        .starts_with('(')
    {
        return None;
    }
    let matches = expression_matches(line, expression);
    if matches.len() != 1 {
        return None;
    }
    let expression_range = matches.into_iter().next()?;
    let mut changed_line = line.to_owned();
    changed_line.replace_range(expression_range, &format!("String({expression})"));
    let mut changed = source.to_owned();
    changed.replace_range(sink_line, &changed_line);
    Some(changed)
}

/// Preserve an existing scalar contract without coercing its type. Mongo-style query operators
/// require an object (arrays are objects too), so rejecting object values at the unique direct
/// request leaf blocks operator injection while leaving strings, numbers and booleans unchanged.
/// The ordinary fix proof must still demonstrate both exploit closure and a preserved benign
/// request before this candidate can be attached to a finding.
fn reject_query_object_for_scalar_contract(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::NosqlInjection {
        return None;
    }
    let expression = finding.source.expr.trim();
    if !direct_request_leaf_expression(expression) {
        return None;
    }
    let sink_line = line_range(source, finding.sink.line as usize)?;
    let line = source.get(sink_line.clone())?;
    let sink = sink_callee(finding);
    let sink_at = find_word(line, &sink)?;
    if !line
        .get(sink_at + sink.len()..)?
        .trim_start()
        .starts_with('(')
    {
        return None;
    }
    let matches = expression_matches(line, expression);
    if matches.len() != 1 {
        return None;
    }
    let expression_range = matches.into_iter().next()?;
    let replacement = format!(
        "(() => {{ const __jssValue = {expression}; if (__jssValue !== null && typeof __jssValue === 'object') throw new Error('invalid scalar'); return __jssValue; }})()"
    );
    let mut changed_line = line.to_owned();
    changed_line.replace_range(expression_range, &replacement);
    let mut changed = source.to_owned();
    changed.replace_range(sink_line, &changed_line);
    Some(changed)
}

/// Replace an assignment from `eval(...)` with the same target's already-existing catch fallback.
///
/// The operator captures identifiers and the fallback from the current checkout. It does not know
/// the repository, file, route, variable names, formatting, or fallback expression that produced
/// the recipe. Both assignments must be simple, the fallback catch must contain only that
/// assignment, and the finding must point at the eval assignment itself.
fn replace_eval_with_existing_fallback(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::CodeInjection || sink_callee(finding) != "eval" {
        return None;
    }
    let sink_line = line_range(source, finding.sink.line as usize)?;
    let line = source.get(sink_line.clone())?;
    let (indent, target) = eval_assignment(line)?;

    let tail = source.get(sink_line.end..)?;
    let catch_at = find_word(tail, "catch")?;
    // A distant catch is more likely to belong to a different statement. Decline instead of
    // guessing when the structural relationship is not compact and obvious.
    if catch_at > 2_048 {
        return None;
    }
    let catch_tail = tail.get(catch_at + "catch".len()..)?;
    let open = catch_tail.find('{')?;
    let open = sink_line.end + catch_at + "catch".len() + open;
    let close = matching_brace(source, open)?;
    let body = source.get(open + 1..close)?;
    let fallback = single_assignment(body, target)?;

    let mut replacement = String::new();
    replacement.push_str(indent);
    replacement.push_str(fallback.trim());
    if line.ends_with('\n') {
        replacement.push('\n');
    }
    let mut changed = source.to_owned();
    changed.replace_range(sink_line, &replacement);
    (changed != source && !replacement.contains("eval(")).then_some(changed)
}

fn line_range(source: &str, line: usize) -> Option<Range<usize>> {
    if line == 0 {
        return None;
    }
    let mut start = 0;
    for _ in 1..line {
        start += source.get(start..)?.find('\n')? + 1;
    }
    let end = source
        .get(start..)?
        .find('\n')
        .map_or(source.len(), |offset| start + offset + 1);
    Some(start..end)
}

fn eval_assignment(line: &str) -> Option<(&str, &str)> {
    let indent_len = line.len() - line.trim_start_matches([' ', '\t']).len();
    let indent = line.get(..indent_len)?;
    let statement = line.get(indent_len..)?.trim_end();
    let eval_at = find_word(statement, "eval")?;
    let before = statement.get(..eval_at)?.trim_end();
    let target = before.strip_suffix('=')?.trim_end();
    if !simple_target(target) {
        return None;
    }
    let after = statement.get(eval_at + "eval".len()..)?.trim_start();
    if !after.starts_with('(') {
        return None;
    }
    Some((indent, target))
}

fn single_assignment<'a>(body: &'a str, expected_target: &str) -> Option<&'a str> {
    let mut statements = body
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("//"));
    let statement = statements.next()?;
    if statements.next().is_some() || statement.contains('{') || statement.contains('}') {
        return None;
    }
    let statement = statement.strip_suffix(';').unwrap_or(statement).trim_end();
    let equal = statement.find('=')?;
    if statement.get(equal + 1..)?.starts_with(['=', '>']) {
        return None;
    }
    let target = statement.get(..equal)?.trim();
    let value = statement.get(equal + 1..)?.trim();
    if target != expected_target || value.is_empty() || value.contains("eval(") {
        return None;
    }
    Some(statement)
}

fn simple_target(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'.'))
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$'))
}

fn simple_member_expression(value: &str) -> bool {
    value.contains('.') && value.split('.').all(simple_target) && !value.starts_with("String(")
}

fn simple_identifier(value: &str) -> bool {
    !value.contains('.') && simple_target(value)
}

fn direct_request_leaf_expression(value: &str) -> bool {
    if !simple_member_expression(value) {
        return false;
    }
    let parts: Vec<_> = value.split('.').collect();
    match parts.as_slice() {
        [receiver, collection, _leaf]
            if matches!(*receiver, "req" | "request")
                && matches!(*collection, "body" | "query" | "params") =>
        {
            true
        }
        ["ctx", "request", collection, _leaf]
            if matches!(*collection, "body" | "query" | "params") =>
        {
            true
        }
        _ => false,
    }
}

fn direct_request_path_expression(value: &str) -> bool {
    if !simple_member_expression(value) {
        return false;
    }
    let parts: Vec<_> = value.split('.').collect();
    match parts.as_slice() {
        [receiver, member]
            if matches!(*receiver, "req" | "request") && matches!(*member, "path" | "url") =>
        {
            true
        }
        [receiver, collection, _leaf]
            if matches!(*receiver, "req" | "request")
                && matches!(*collection, "body" | "query" | "params") =>
        {
            true
        }
        ["ctx", "request", collection, _leaf]
            if matches!(*collection, "body" | "query" | "params") =>
        {
            true
        }
        _ => false,
    }
}

fn path_flow_is_structurally_linked(finding: &Finding) -> bool {
    let sink_file = finding.sink.file.as_deref().unwrap_or(&finding.file);
    if sink_file == finding.file && finding.sink.line == finding.source.line {
        return true;
    }
    finding.trace.iter().any(|step| {
        step.line == finding.source.line
            && step.file.as_deref().is_none_or(|file| file == finding.file)
            && (step.note == "interpolated into a template"
                || step.note.starts_with("passed to ")
                || step.note.starts_with("through path."))
    })
}

fn expression_matches(haystack: &str, expression: &str) -> Vec<Range<usize>> {
    haystack
        .match_indices(expression)
        .filter_map(|(start, value)| {
            let before = start
                .checked_sub(1)
                .and_then(|at| haystack.as_bytes().get(at));
            let after = haystack.as_bytes().get(start + value.len());
            let boundary = |byte: Option<&u8>| {
                byte.is_none_or(|byte| {
                    !byte.is_ascii_alphanumeric() && !matches!(byte, b'_' | b'$' | b'.')
                })
            };
            (boundary(before) && boundary(after)).then_some(start..start + value.len())
        })
        .collect()
}

fn find_word(haystack: &str, needle: &str) -> Option<usize> {
    haystack.match_indices(needle).find_map(|(index, _)| {
        let before = index
            .checked_sub(1)
            .and_then(|at| haystack.as_bytes().get(at));
        let after = haystack.as_bytes().get(index + needle.len());
        let boundary = |byte: Option<&u8>| {
            byte.is_none_or(|byte| !byte.is_ascii_alphanumeric() && !matches!(byte, b'_' | b'$'))
        };
        (boundary(before) && boundary(after)).then_some(index)
    })
}

fn has_path_namespace(source: &str) -> bool {
    has_module_namespace(source, "path", &["path", "node:path"])
}

fn has_fs_namespace(source: &str) -> bool {
    has_module_namespace(source, "fs", &["fs", "node:fs"])
}

fn has_module_namespace(source: &str, binding: &str, modules: &[&str]) -> bool {
    source.lines().any(|line| {
        let statement = line.trim().trim_end_matches(';').trim_end();
        modules.iter().any(|module| {
            let single = format!("'{module}'");
            let double = format!("\"{module}\"");
            [
                format!("const {binding} = require({single})"),
                format!("const {binding} = require({double})"),
                format!("let {binding} = require({single})"),
                format!("let {binding} = require({double})"),
                format!("var {binding} = require({single})"),
                format!("var {binding} = require({double})"),
                format!("import {binding} from {single}"),
                format!("import {binding} from {double}"),
                format!("import * as {binding} from {single}"),
                format!("import * as {binding} from {double}"),
            ]
            .iter()
            .any(|candidate| statement == candidate)
        })
    })
}

fn path_call_with_request(
    source: &str,
    line: &str,
    expression: &str,
) -> Option<(Range<usize>, String)> {
    let mut matches = Vec::new();
    for callee in ["path.join", "path.resolve"] {
        let mut offset = 0;
        while let Some(relative) = find_word(line.get(offset..)?, callee) {
            let start = offset + relative;
            let open = start + callee.len() + line.get(start + callee.len()..)?.find('(')?;
            let close = matching_paren(line, open)?;
            let arguments = split_top_level(line.get(open + 1..close)?, ',')?;
            if let [root, candidate] = arguments.as_slice()
                && candidate.trim() == expression
            {
                let root = root.trim();
                if trusted_path_root(source, root) {
                    matches.push((start..close + 1, root.to_owned()));
                }
            }
            offset = start + callee.len();
        }
    }
    let [matched] = matches.as_slice() else {
        return None;
    };
    Some(matched.clone())
}

fn trusted_path_root(_source: &str, root: &str) -> bool {
    matches!(root, "__dirname" | "process.cwd()") || js_string_literal(root)
}

fn js_string_literal(value: &str) -> bool {
    serde_json::from_str::<String>(value).is_ok()
        || (value.len() >= 2
            && value.starts_with('\'')
            && value.ends_with('\'')
            && !value[1..value.len() - 1].contains(['\'', '\\', '\n', '\r']))
}

/// Capture a literal serving root from a template such as `public/css/${req.path}`. A static
/// suffix would change the meaning of the requested path and is declined; the operator is for a
/// request path appended below one literal root.
fn literal_path_template_with_request(
    line: &str,
    expression: &str,
) -> Option<(Range<usize>, String)> {
    let marker = format!("${{{expression}}}");
    let occurrences = line.match_indices(&marker).collect::<Vec<_>>();
    let [(marker_at, _)] = occurrences.as_slice() else {
        return None;
    };
    let open = line.get(..*marker_at)?.rfind('`')?;
    let after_marker = marker_at + marker.len();
    let close = after_marker + line.get(after_marker..)?.find('`')?;
    if !line.get(after_marker..close)?.is_empty() {
        return None;
    }
    let prefix = line.get(open + 1..*marker_at)?;
    let root = prefix.strip_suffix('/')?;
    if root.is_empty() || root.contains(['`', '$', '\0', '\n', '\r']) {
        return None;
    }
    Some((open..close + 1, serde_json::to_string(root).ok()?))
}

fn matching_paren(source: &str, open: usize) -> Option<usize> {
    if source.as_bytes().get(open) != Some(&b'(') {
        return None;
    }
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut quote = None;
    let mut index = open;
    while let Some(&byte) = bytes.get(index) {
        if let Some(active) = quote {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

fn split_top_level(source: &str, separator: char) -> Option<Vec<String>> {
    let bytes = source.as_bytes();
    let separator = separator as u8;
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote = None;
    let mut index = 0usize;
    while let Some(&byte) = bytes.get(index) {
        if let Some(active) = quote {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.checked_sub(1)?,
            _ if byte == separator && depth == 0 => {
                parts.push(source.get(start..index)?.to_owned());
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    if quote.is_some() || depth != 0 {
        return None;
    }
    parts.push(source.get(start..)?.to_owned());
    Some(parts)
}

fn split_top_level_ranges(source: &str, separator: char) -> Option<Vec<Range<usize>>> {
    let bytes = source.as_bytes();
    let separator = separator as u8;
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote = None;
    let mut index = 0usize;
    while let Some(&byte) = bytes.get(index) {
        if let Some(active) = quote {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"' | b'`') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.checked_sub(1)?,
            _ if byte == separator && depth == 0 => {
                parts.push(start..index);
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    if quote.is_some() || depth != 0 {
        return None;
    }
    parts.push(start..source.len());
    Some(parts)
}

fn shell_words(value: &str) -> Option<Vec<String>> {
    let value = value.trim();
    if value.is_empty() {
        return Some(Vec::new());
    }
    value
        .split_ascii_whitespace()
        .map(|word| {
            (!word.is_empty()
                && word.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || matches!(byte, b'_' | b'-' | b'.' | b'/' | b':' | b'=')
                }))
            .then(|| word.to_owned())
        })
        .collect()
}

fn add_child_process_binding(source: &str, old: &str, new: &str) -> Option<String> {
    if source.contains(&format!("{new} }} = require('child_process')"))
        || source.contains(&format!("{new} }} = require(\"child_process\")"))
        || source.contains(&format!("{new} }} from 'node:child_process'"))
    {
        return Some(source.to_owned());
    }
    for module in ["child_process", "node:child_process"] {
        for quote in ['\'', '"'] {
            let require = format!("{{ {old} }} = require({quote}{module}{quote})");
            if source.matches(&require).count() == 1 {
                return Some(source.replacen(
                    &require,
                    &format!("{{ {old}, {new} }} = require({quote}{module}{quote})"),
                    1,
                ));
            }
            let import = format!("{{ {old} }} from {quote}{module}{quote}");
            if source.matches(&import).count() == 1 {
                return Some(source.replacen(
                    &import,
                    &format!("{{ {old}, {new} }} from {quote}{module}{quote}"),
                    1,
                ));
            }
        }
    }
    None
}

fn insert_after_shebang(source: &str, prefix: &str) -> String {
    if source.starts_with("#!")
        && let Some(newline) = source.find('\n')
    {
        return format!(
            "{}{}{}",
            &source[..newline + 1],
            prefix,
            &source[newline + 1..]
        );
    }
    format!("{prefix}{source}")
}

fn literal_https_hosts(source: &str) -> Vec<String> {
    let mut hosts = std::collections::BTreeSet::new();
    for quote in ['\'', '"', '`'] {
        let needle = format!("{quote}https://");
        let mut rest = source;
        while let Some(start) = rest.find(&needle) {
            let after = &rest[start + needle.len()..];
            let Some(end) = after.find(quote) else {
                break;
            };
            let authority = after[..end].split('/').next().unwrap_or_default();
            if !authority.is_empty()
                && !authority.contains(['@', '$', '{', '}', '[', ']'])
                && authority
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
                && authority.contains('.')
            {
                hosts.insert(authority.to_ascii_lowercase());
            }
            rest = &after[end + 1..];
        }
    }
    hosts.into_iter().collect()
}

/// Find a closing brace while conservatively skipping strings and comments. Template interpolation
/// is intentionally unsupported: a recipe declines instead of editing an uncertain catch body.
fn matching_brace(source: &str, open: usize) -> Option<usize> {
    if source.as_bytes().get(open) != Some(&b'{') {
        return None;
    }
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut index = open;
    let mut quote = None;
    while let Some(&byte) = bytes.get(index) {
        if let Some(active) = quote {
            if byte == b'\\' {
                index += 2;
                continue;
            }
            if byte == active {
                quote = None;
            }
            index += 1;
            continue;
        }
        if matches!(byte, b'\'' | b'"') {
            quote = Some(byte);
            index += 1;
            continue;
        }
        if byte == b'`' {
            return None;
        }
        if bytes.get(index..index + 2) == Some(b"//") {
            index = source
                .get(index..)?
                .find('\n')
                .map_or(bytes.len(), |at| index + at + 1);
            continue;
        }
        if bytes.get(index..index + 2) == Some(b"/*") {
            let end = source.get(index + 2..)?.find("*/")?;
            index += end + 4;
            continue;
        }
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
        index += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::recipes::RecipeMaturity;
    use jss_core::{Auth, Severity, SinkLoc, SourceLoc, TraceStep};

    fn finding(line: u32) -> Finding {
        Finding {
            file: "route.js".to_owned(),
            sink: SinkLoc {
                file: None,
                api: "eval".to_owned(),
                arg: "expression".to_owned(),
                line,
                col: 1,
            },
            class: VulnClass::CodeInjection,
            severity: Severity::Critical,
            confidence: "high",
            auth: Auth::NoneDetected,
            function: "handler".to_owned(),
            entry: None,
            entry_at: None,
            source: SourceLoc {
                kind: "http",
                expr: "req.body.value".to_owned(),
                line: 1,
                col: 1,
            },
            stored_by: None,
            trace: Vec::new(),
            key: "key".to_owned(),
            fingerprint: "0123456789abcdef".to_owned(),
        }
    }

    #[test]
    fn path_read_controls_are_searched_among_files_the_source_names() {
        let checkout = tempfile::tempdir().unwrap();
        let root = checkout.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("public/css")).unwrap();
        std::fs::write(root.join("public/notes.txt"), "notes").unwrap();
        std::fs::write(root.join("public/.hidden"), "x").unwrap();
        std::fs::write(root.join("public/css/site.css"), "a{}").unwrap();
        std::fs::write(root.join("src/files.js"), "").unwrap();
        std::fs::write(root.join("package.json"), "{}").unwrap();
        let mut path = finding(3);
        path.class = VulnClass::PathTraversal;
        path.file = "src/files.js".to_owned();
        let source = "const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');\n\
                      res.sendFile(path.join(PUBLIC_DIR, req.query.file));\n\
                      const bad = '../../etc';\n";
        let candidates = in_root_path_candidates(&path, source, root);
        // The named directory's own files come first; hidden files and parent escapes never.
        assert_eq!(candidates.first().map(String::as_str), Some("notes.txt"));
        assert!(candidates.contains(&"files.js".to_owned()));
        assert!(candidates.contains(&"package.json".to_owned()));
        assert!(
            !candidates
                .iter()
                .any(|value| value.contains(".hidden") || value.contains(".."))
        );
        path.class = VulnClass::Ssrf;
        assert!(in_root_path_candidates(&path, source, root).is_empty());
    }

    fn recipe(maturity: RecipeMaturity) -> Recipe {
        Recipe {
            schema_version: 2,
            kind: super::super::recipes::FixRecipeKind::Fix,
            id: "generic-eval-fallback".to_owned(),
            class: "code-injection".to_owned(),
            sink: "eval".to_owned(),
            introduces: Vec::new(),
            note: None,
            operator: Some(FixOperator::ReplaceEvalWithExistingFallback),
            strategy: None,
            avoid_when: Vec::new(),
            maturity,
            gates: super::super::recipes::FixPromotionGates {
                peer_reviewed: true,
                positive_fixtures: 1,
                negative_fixtures: 1,
                holdout_passed: false,
            },
            stats: super::super::recipes::FixOutcomeStats {
                attempted: 1,
                materialized: 1,
                fix_proven: 1,
                independent_shapes: 1,
                ..Default::default()
            },
            applicability: Some(super::super::recipes::FixApplicability {
                class: "code-injection".to_owned(),
                sink_family: "eval".to_owned(),
                source_shape: "tainted-expression".to_owned(),
                flow_shape: "eval-assignment-with-local-fallback".to_owned(),
            }),
            preconditions: vec!["unique-eval-assignment".to_owned()],
            proof: vec!["exact-exploit-blocked".to_owned()],
            before: String::new(),
            after: String::new(),
            proven: 1,
            offered: 0,
            first_try: 0,
        }
    }

    #[test]
    fn captures_local_names_and_existing_fallback() {
        let source = "const expression = account.name.slice(2)\n\
try {\n\
  if (!expression) throw new Error('missing')\n\
  displayName = eval(expression)\n\
} catch (error) {\n\
  displayName = String(account.name)\n\
}\n";
        let changed = materialize_fix(&finding(4), source, &recipe(RecipeMaturity::Candidate))
            .expect("the structural operator should apply");
        assert!(!changed.contains("displayName = eval("));
        assert_eq!(
            changed
                .matches("displayName = String(account.name)")
                .count(),
            2
        );
    }

    #[test]
    fn guidance_ambiguous_and_different_targets_do_not_edit() {
        let source = "try {\n  result = eval(value)\n} catch (error) {\n  other = null\n}\n";
        assert!(materialize_fix(&finding(2), source, &recipe(RecipeMaturity::Candidate)).is_none());
        let source =
            "try {\n  result = eval(value)\n} catch (error) {\n  result = null\n  audit()\n}\n";
        assert!(materialize_fix(&finding(2), source, &recipe(RecipeMaturity::Candidate)).is_none());
        let source = "try {\n  result = eval(value)\n} catch (error) {\n  result = null\n}\n";
        assert!(materialize_fix(&finding(2), source, &recipe(RecipeMaturity::Guidance)).is_none());
    }

    fn nosql_finding(line: u32, expression: &str) -> Finding {
        let mut finding = finding(line);
        finding.class = VulnClass::NosqlInjection;
        finding.sink.api = "User.findOne".to_owned();
        finding.source.expr = expression.to_owned();
        finding
    }

    fn nosql_recipe(maturity: RecipeMaturity) -> Recipe {
        Recipe {
            schema_version: 2,
            kind: super::super::recipes::FixRecipeKind::Fix,
            id: "generic-nosql-scalar-leaf".to_owned(),
            class: "nosql-injection".to_owned(),
            sink: "findOne".to_owned(),
            introduces: vec!["String".to_owned()],
            note: None,
            operator: Some(FixOperator::CoerceNosqlFilterLeafToString),
            strategy: None,
            avoid_when: Vec::new(),
            maturity,
            gates: super::super::recipes::FixPromotionGates {
                peer_reviewed: true,
                positive_fixtures: 1,
                negative_fixtures: 1,
                holdout_passed: false,
            },
            stats: super::super::recipes::FixOutcomeStats {
                attempted: 1,
                materialized: 1,
                fix_proven: 1,
                independent_shapes: 1,
                ..Default::default()
            },
            applicability: Some(super::super::recipes::FixApplicability {
                class: "nosql-injection".to_owned(),
                sink_family: "findOne".to_owned(),
                source_shape: "direct-request-member".to_owned(),
                flow_shape: "untrusted-scalar-filter-leaf".to_owned(),
            }),
            preconditions: vec!["unique-source-occurrence".to_owned()],
            proof: vec!["exact-exploit-blocked".to_owned()],
            before: String::new(),
            after: String::new(),
            proven: 1,
            offered: 0,
            first_try: 0,
        }
    }

    fn typed_recipe(class: &str, sink: &str, operator: FixOperator) -> Recipe {
        Recipe {
            schema_version: 2,
            kind: super::super::recipes::FixRecipeKind::Fix,
            id: "typed-test-recipe".to_owned(),
            class: class.to_owned(),
            sink: sink.to_owned(),
            introduces: Vec::new(),
            note: None,
            operator: Some(operator),
            strategy: None,
            avoid_when: Vec::new(),
            maturity: RecipeMaturity::Candidate,
            gates: super::super::recipes::FixPromotionGates {
                peer_reviewed: true,
                positive_fixtures: 1,
                negative_fixtures: 1,
                holdout_passed: false,
            },
            stats: super::super::recipes::FixOutcomeStats {
                attempted: 1,
                materialized: 1,
                fix_proven: 1,
                independent_shapes: 1,
                ..Default::default()
            },
            applicability: Some(super::super::recipes::FixApplicability {
                class: class.to_owned(),
                sink_family: sink.to_owned(),
                source_shape: "test-source".to_owned(),
                flow_shape: "test-flow".to_owned(),
            }),
            preconditions: vec!["test-precondition".to_owned()],
            proof: vec!["test-proof".to_owned()],
            before: String::new(),
            after: String::new(),
            proven: 1,
            offered: 0,
            first_try: 0,
        }
    }

    fn sql_finding(line: u32) -> Finding {
        let mut finding = finding(line);
        finding.class = VulnClass::SqlInjection;
        finding.sink.api = ".query".to_owned();
        finding.sink.line = line;
        finding.source.expr = "req.body".to_owned();
        finding
    }

    #[test]
    fn sequelize_query_values_become_bind_parameters() {
        let source = "db.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${hash(req.body.password || '')}'`, { model: User, plain: true })\n";
        let changed = materialize_fix(
            &sql_finding(1),
            source,
            &typed_recipe(
                "sql-injection",
                "query",
                FixOperator::ParameterizeSequelizeQueryTemplate,
            ),
        )
        .expect("quoted scalar slots should be parameterized");
        assert_eq!(
            changed,
            "db.query(`SELECT * FROM Users WHERE email = $1 AND password = $2`, { bind: [String(req.body.email || ''), String(hash(req.body.password || ''))], model: User, plain: true })\n"
        );
    }

    #[test]
    fn sequelize_like_wildcards_move_into_bind_values() {
        let source = "db.query(`SELECT * FROM Products WHERE name LIKE '%${criteria}%' OR description LIKE '%${criteria}%'`)\n";
        let changed = materialize_fix(
            &sql_finding(1),
            source,
            &typed_recipe(
                "sql-injection",
                "query",
                FixOperator::ParameterizeSequelizeQueryTemplate,
            ),
        )
        .expect("LIKE value slots should be parameterized");
        assert_eq!(
            changed,
            "db.query(`SELECT * FROM Products WHERE name LIKE $1 OR description LIKE $2`, { bind: [`%${String(criteria)}%`, `%${String(criteria)}%`] })\n"
        );
    }

    #[test]
    fn sequelize_query_operator_declines_sql_grammar_and_existing_bind_modes() {
        for source in [
            "db.query(`SELECT * FROM ${table} WHERE id = 1`)\n",
            "db.query(`SELECT * FROM Users WHERE id = '${id}'`, options)\n",
            "db.query(`SELECT * FROM Users WHERE id = '${id}'`, { replacements: [id] })\n",
            "db.query('SELECT * FROM Users WHERE id = ?', { replacements: [id] })\n",
        ] {
            assert!(
                materialize_fix(
                    &sql_finding(1),
                    source,
                    &typed_recipe(
                        "sql-injection",
                        "query",
                        FixOperator::ParameterizeSequelizeQueryTemplate,
                    ),
                )
                .is_none(),
                "unsafe or already-parameterized shape must be declined: {source}"
            );
        }
    }

    #[test]
    fn coerces_one_direct_nosql_filter_leaf() {
        let source = "const user = await User.findOne({ email: req.body.email })\n";
        let changed = materialize_fix(
            &nosql_finding(1, "req.body.email"),
            source,
            &nosql_recipe(RecipeMaturity::Candidate),
        )
        .expect("the direct filter leaf should be materialized");
        assert_eq!(
            changed,
            "const user = await User.findOne({ email: String(req.body.email) })\n"
        );
    }

    #[test]
    fn nosql_operator_declines_ambiguous_or_indirect_shapes() {
        let ambiguous = "User.findOne({ a: req.body.email, b: req.body.email })\n";
        assert!(
            materialize_fix(
                &nosql_finding(1, "req.body.email"),
                ambiguous,
                &nosql_recipe(RecipeMaturity::Candidate),
            )
            .is_none()
        );
        let shorthand = "const email = req.body.email\nUser.findOne({ email })\n";
        assert!(
            materialize_fix(
                &nosql_finding(2, "email"),
                shorthand,
                &nosql_recipe(RecipeMaturity::Candidate),
            )
            .is_none()
        );
        let coarse = "User.findOne(req.body)\n";
        assert!(
            materialize_fix(
                &nosql_finding(1, "req.body"),
                coarse,
                &nosql_recipe(RecipeMaturity::Candidate),
            )
            .is_none()
        );
    }

    #[test]
    fn rejects_query_objects_without_coercing_valid_scalars() {
        let source = "const user = await User.findOne({ email: req.body.email })\n";
        let changed = materialize_fix(
            &nosql_finding(1, "req.body.email"),
            source,
            &typed_recipe(
                "nosql-injection",
                "findOne",
                FixOperator::RejectQueryObjectForScalarContract,
            ),
        )
        .expect("the direct scalar filter leaf should be guarded");
        assert!(changed.contains("const __jssValue = req.body.email"));
        assert!(changed.contains("typeof __jssValue === 'object'"));
        assert!(changed.contains("return __jssValue"));

        let coarse = "User.findOne(req.body)\n";
        assert!(
            materialize_fix(
                &nosql_finding(1, "req.body"),
                coarse,
                &typed_recipe(
                    "nosql-injection",
                    "findOne",
                    FixOperator::RejectQueryObjectForScalarContract,
                ),
            )
            .is_none()
        );
    }

    #[test]
    fn a_proven_change_is_recognized_only_when_the_operator_reproduces_it() {
        let source = "User.findOne({ email: req.body.email })\n";
        let proven = "User.findOne({ email: String(req.body.email) })\n";
        assert_eq!(
            recognize_fix_operator(&nosql_finding(1, "req.body.email"), source, proven),
            Some(FixOperator::CoerceNosqlFilterLeafToString)
        );
        assert_eq!(
            recognize_fix_operator(
                &nosql_finding(1, "req.body.email"),
                source,
                "User.findOne({ email: sanitize(req.body.email) })\n",
            ),
            None
        );
    }

    #[test]
    fn leaf_path_operator_captures_the_local_request_member() {
        let source = "const path = require('node:path')\nconst file = path.join(ROOT, req.params.name)\nfs.readFile(file, done)\n";
        let mut finding = finding(3);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.params.name".to_owned();
        finding.source.line = 2;
        finding.sink.api = "fs.readFile".to_owned();
        let changed = materialize_fix(
            &finding,
            source,
            &typed_recipe(
                "path-traversal",
                "readFile",
                FixOperator::UsePathBasenameForLeafOnlyContract,
            ),
        )
        .unwrap();
        assert!(changed.contains(
            "path.join(ROOT, path.basename(String(req.params.name).replace(/\\\\/g, '/')))"
        ));
    }

    #[test]
    fn leaf_path_operator_introduces_an_isolated_path_binding_when_needed() {
        let source = "import express from 'express'\nconst file = `public/css/${req.params.name}`\nrenderStaticFile(file)\n";
        let mut finding = finding(2);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.params.name".to_owned();
        finding.source.line = 2;
        finding.sink.api = "fs.readFile".to_owned();
        let changed = materialize_fix(
            &finding,
            source,
            &typed_recipe(
                "path-traversal",
                "",
                FixOperator::UsePathBasenameForLeafOnlyContract,
            ),
        )
        .expect("a unique leaf path should receive an isolated path binding");
        assert!(changed.starts_with("import * as __jssPath from 'node:path';\n"));
        assert!(changed.contains(
            "`public/css/${__jssPath.basename(String(req.params.name).replace(/\\\\/g, '/'))}`"
        ));
    }

    #[test]
    fn leaf_path_operator_never_wraps_a_request_collection_or_destructuring_rhs() {
        let source = "const path = require('node:path')\nconst { date } = req.params\nconst file = path.join(DATA, `archive/${date}.json`)\nfs.readFile(file, done)\n";
        let mut finding = finding(4);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.params".to_owned();
        finding.source.line = 2;
        finding.sink.api = "fs.readFile".to_owned();
        assert!(
            materialize_fix(
                &finding,
                source,
                &typed_recipe(
                    "path-traversal",
                    "readFile",
                    FixOperator::UsePathBasenameForLeafOnlyContract,
                ),
            )
            .is_none()
        );
    }

    #[test]
    fn traced_leaf_path_operator_rewrites_a_single_proven_template_local() {
        let source = "const path = require('node:path')\nconst { year } = req.query\nconst file = path.join(DATA, `archive/${year}.json`)\nfs.readFile(file, done)\n";
        let mut finding = finding(4);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.query".to_owned();
        finding.source.line = 2;
        finding.sink.api = "fs.readFile".to_owned();
        finding.trace = vec![
            TraceStep {
                file: None,
                line: 2,
                col: 9,
                note: "assigned to `year`".to_owned(),
            },
            TraceStep {
                file: None,
                line: 3,
                col: 40,
                note: "interpolated into a template".to_owned(),
            },
            TraceStep {
                file: None,
                line: 3,
                col: 14,
                note: "through path.join()".to_owned(),
            },
        ];
        let changed = materialize_fix(
            &finding,
            source,
            &typed_recipe(
                "path-traversal",
                "readFile",
                FixOperator::UseTracedPathBasenameForLeafOnlyContract,
            ),
        )
        .expect("the trace proves one local and one path template interpolation");
        assert!(
            changed.contains("`archive/${path.basename(String(year).replace(/\\\\/g, '/'))}.json`")
        );
        assert!(changed.contains("const { year } = req.query"));
    }

    #[test]
    fn traced_leaf_path_operator_declines_ambiguous_or_non_path_templates() {
        let source = "const path = require('node:path')\nconst userId = req.params.userId\nconst file = path.join(DATA, `${userId}/${userId}.json`)\nfs.readFile(file, done)\n";
        let mut finding = finding(4);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.params.userId".to_owned();
        finding.source.line = 2;
        finding.sink.api = "fs.readFile".to_owned();
        finding.trace = vec![
            TraceStep {
                file: None,
                line: 2,
                col: 16,
                note: "assigned to `userId`".to_owned(),
            },
            TraceStep {
                file: None,
                line: 3,
                col: 31,
                note: "interpolated into a template".to_owned(),
            },
        ];
        let recipe = typed_recipe(
            "path-traversal",
            "readFile",
            FixOperator::UseTracedPathBasenameForLeafOnlyContract,
        );
        assert!(materialize_fix(&finding, source, &recipe).is_none());

        let non_path = "const path = require('node:path')\nconst userId = req.params.userId\nconst file = `prefix/${userId}.json`\nfs.readFile(file, done)\n";
        assert!(materialize_fix(&finding, non_path, &recipe).is_none());
    }

    #[test]
    fn root_confinement_captures_root_and_rejects_non_read_sinks() {
        let source = "const fs = require('node:fs')\nconst path = require('node:path')\nconst file = path.join('public', req.params.name)\nfs.readFile(file, done)\n";
        let mut finding = finding(4);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.params.name".to_owned();
        finding.source.line = 3;
        finding.sink.api = "fs.readFile".to_owned();
        finding.trace = vec![TraceStep {
            file: None,
            line: 3,
            col: 37,
            note: "through path.join()".to_owned(),
        }];
        let recipe = typed_recipe(
            "path-traversal",
            "readFile",
            FixOperator::ConstrainPathToCanonicalRoot,
        );
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        assert!(changed.contains("fs.realpathSync(path.resolve('public'))"));
        assert!(changed.contains("path.relative(__jssRoot, __jssTarget)"));
        assert!(changed.contains("return __jssDenied"));
        assert!(changed.contains("catch (__jssError) { return __jssCandidate; }"));
        assert!(!changed.contains("throw new Error('invalid path')"));

        finding.sink.api = "fs.writeFile".to_owned();
        assert!(materialize_fix(&finding, source, &recipe).is_none());
    }

    #[test]
    fn canonical_path_control_selects_a_real_file_below_the_captured_root() {
        let checkout = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(checkout.path().join("public/css/nested")).unwrap();
        std::fs::write(checkout.path().join("public/css/nested/app.css"), "body{}").unwrap();
        let source = "const fs = require('node:fs')\nconst path = require('node:path')\nconst file = `public/css/${req.path}`\nfs.readFile(file, done)\n";
        let mut finding = finding(4);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.path".to_owned();
        finding.source.line = 3;
        finding.sink.api = "fs.readFile".to_owned();
        finding.trace = vec![TraceStep {
            file: None,
            line: 3,
            col: 36,
            note: "interpolated into a template".to_owned(),
        }];
        assert_eq!(
            canonical_path_benign_value(&finding, source, checkout.path()).as_deref(),
            Some("nested/app.css")
        );
    }

    #[test]
    fn root_confinement_declines_untrusted_or_unlinked_shapes() {
        let recipe = typed_recipe(
            "path-traversal",
            "",
            FixOperator::ConstrainPathToCanonicalRoot,
        );
        let mut finding = finding(4);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.params.name".to_owned();
        finding.source.line = 3;
        finding.sink.api = "fs.readFile".to_owned();

        let tainted_root = "const fs = require('node:fs')\nconst path = require('node:path')\nconst file = path.join(req.query.root, req.params.name)\nfs.readFile(file, done)\n";
        assert!(materialize_fix(&finding, tainted_root, &recipe).is_none());

        let unlinked = "const fs = require('node:fs')\nconst path = require('node:path')\nconst file = path.join('public', req.params.name)\nfs.readFile(file, done)\n";
        assert!(materialize_fix(&finding, unlinked, &recipe).is_none());

        finding.source.expr = "entry.path".to_owned();
        let non_request = "const fs = require('node:fs')\nconst path = require('node:path')\nconst file = path.join('public', entry.path)\nfs.readFile(file, done)\n";
        assert!(materialize_fix(&finding, non_request, &recipe).is_none());

        finding.source.expr = "req.params.name".to_owned();
        finding.trace = vec![TraceStep {
            file: None,
            line: 3,
            col: 34,
            note: "through path.join()".to_owned(),
        }];
        let wrong_callee = "const fs = require('node:fs')\nconst path = require('node:path')\nconst file = xpath.join('public', req.params.name)\nfs.readFile(file, done)\n";
        assert!(materialize_fix(&finding, wrong_callee, &recipe).is_none());

        let shadowable_root = "const fs = require('node:fs')\nconst path = require('node:path')\nconst PUBLIC = 'public'\nconst file = path.join(PUBLIC, req.params.name)\nfs.readFile(file, done)\n";
        assert!(materialize_fix(&finding, shadowable_root, &recipe).is_none());

        let ambiguous = "const fs = require('node:fs')\nconst path = require('node:path')\nconst a = path.join('public', req.params.name), b = path.resolve('backup', req.params.name)\nfs.readFile(a, done)\n";
        assert!(materialize_fix(&finding, ambiguous, &recipe).is_none());
    }

    #[test]
    fn module_namespace_detection_requires_the_exact_expected_binding() {
        assert!(has_path_namespace("const path = require('node:path')\n"));
        assert!(has_fs_namespace("import * as fs from \"node:fs\";\n"));
        assert!(!has_path_namespace("const { join } = require('path')\n"));
        assert!(!has_path_namespace("const p = require('path')\n"));
        assert!(!has_fs_namespace("const { readFile } = require('fs')\n"));
        assert!(!has_fs_namespace("const fs = require('fs').promises\n"));
    }

    #[test]
    fn root_confinement_captures_a_literal_template_root_and_adds_namespaces() {
        let source = "import express from 'express'\nconst file = `public/css/${req.path}`\nrenderStaticFile(file)\n";
        let mut finding = finding(2);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.path".to_owned();
        finding.source.line = 2;
        finding.sink.api = "fs.readFile".to_owned();
        let changed = materialize_fix(
            &finding,
            source,
            &typed_recipe(
                "path-traversal",
                "",
                FixOperator::ConstrainPathToCanonicalRoot,
            ),
        )
        .expect("one literal root and request path should be confined");
        assert!(changed.contains("import * as __jssPath from 'node:path';"));
        assert!(changed.contains("import * as __jssFs from 'node:fs';"));
        assert!(changed.contains("__jssFs.realpathSync(__jssPath.resolve(\"public/css\"))"));
        assert!(changed.contains("String(req.path).replace(/^[\\\\/]+/, '')"));
    }

    #[test]
    fn url_path_operator_normalizes_one_traced_prefix_strip() {
        let source = "const path = require('node:path')\nconst requestPath = req.url\nconst relativePath = requestPath.replace(routePrefix, '')\nres.sendFile(path.join(PUBLIC, relativePath))\n";
        let mut finding = finding(4);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.url".to_owned();
        finding.source.line = 2;
        finding.sink.api = "res.sendFile".to_owned();
        finding.trace = vec![
            TraceStep {
                file: None,
                line: 2,
                col: 7,
                note: "assigned to `requestPath`".to_owned(),
            },
            TraceStep {
                file: None,
                line: 4,
                col: 14,
                note: "through path.join()".to_owned(),
            },
        ];
        let changed = materialize_fix(
            &finding,
            source,
            &typed_recipe(
                "path-traversal",
                "sendFile",
                FixOperator::NormalizeUrlPathBelowRoot,
            ),
        )
        .expect("the trace binds one URL path to one path.join below a root");
        assert!(changed.contains(
            "const relativePath = path.posix.normalize('/' + String(requestPath).replace(routePrefix, '').replace(/\\\\/g, '/')).replace(/^\\/+/, '')"
        ));
        assert!(changed.contains("res.sendFile(path.join(PUBLIC, relativePath))"));
    }

    #[test]
    fn url_path_operator_declines_untraced_ambiguous_and_write_shapes() {
        let source = "const path = require('node:path')\nconst requestPath = req.url\nconst first = requestPath.replace(routePrefix, '')\nconst second = requestPath.replace(routePrefix, '')\nres.sendFile(path.join(PUBLIC, first))\n";
        let mut finding = finding(5);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.url".to_owned();
        finding.source.line = 2;
        finding.sink.api = "res.sendFile".to_owned();
        finding.trace = vec![
            TraceStep {
                file: None,
                line: 2,
                col: 7,
                note: "assigned to `requestPath`".to_owned(),
            },
            TraceStep {
                file: None,
                line: 5,
                col: 14,
                note: "through path.join()".to_owned(),
            },
        ];
        let recipe = typed_recipe(
            "path-traversal",
            "sendFile",
            FixOperator::NormalizeUrlPathBelowRoot,
        );
        assert!(materialize_fix(&finding, source, &recipe).is_none());
        finding
            .trace
            .retain(|step| !step.note.contains("path.join"));
        let unique = source.replace("const second = requestPath.replace(routePrefix, '')\n", "");
        assert!(materialize_fix(&finding, &unique, &recipe).is_none());
        finding.sink.api = "fs.writeFile".to_owned();
        assert!(materialize_fix(&finding, &unique, &recipe).is_none());
    }

    #[test]
    fn archive_entry_operator_confines_the_sink_target() {
        let source = "import fs from 'node:fs'\nimport path from 'node:path'\nfor (const entry of directory.files) {\n  const fileName = entry.path\n  await pipeline(entry.stream(), fs.createWriteStream('uploads/complaints/' + fileName))\n}\n";
        let mut finding = finding(5);
        finding.class = VulnClass::PathTraversal;
        finding.source.kind = "archive";
        finding.source.expr = "unzipper.Open.buffer(buffer)".to_owned();
        finding.sink.api = "fs.createWriteStream".to_owned();
        finding.sink.arg = "'uploads/complaints/' + fileName".to_owned();
        let changed = materialize_fix(
            &finding,
            source,
            &typed_recipe(
                "path-traversal",
                "createWriteStream",
                FixOperator::ConstrainArchiveEntryToCanonicalRoot,
            ),
        )
        .expect("the literal archive extraction root should be captured");
        assert!(changed.contains("path.resolve('uploads/complaints/')"));
        assert!(changed.contains("String(fileName).replace(/\\\\/g, '/')"));
        assert!(changed.contains("path.relative(__jssArchiveRoot, __jssArchiveTarget)"));
        assert!(changed.contains("fs.createWriteStream((() =>"));
        assert!(!changed.contains("createWriteStream('uploads/complaints/' + fileName)"));
    }

    #[test]
    fn archive_entry_operator_declines_computed_or_non_archive_targets() {
        let source = "import fs from 'node:fs'\nimport path from 'node:path'\nfs.createWriteStream(root + entry.path)\n";
        let mut finding = finding(3);
        finding.class = VulnClass::PathTraversal;
        finding.source.kind = "archive";
        finding.sink.api = "fs.createWriteStream".to_owned();
        let recipe = typed_recipe(
            "path-traversal",
            "createWriteStream",
            FixOperator::ConstrainArchiveEntryToCanonicalRoot,
        );
        assert!(materialize_fix(&finding, source, &recipe).is_none());
        finding.source.kind = "http";
        let literal = "import fs from 'node:fs'\nimport path from 'node:path'\nfs.createWriteStream('uploads/' + req.body.name)\n";
        assert!(materialize_fix(&finding, literal, &recipe).is_none());
    }

    #[test]
    fn shell_template_becomes_an_argument_vector_without_a_shell() {
        let source = "const { exec } = require('node:child_process')\nexec(`git show ${req.query.ref} --stat`, done)\n";
        let mut finding = finding(2);
        finding.class = VulnClass::CommandInjection;
        finding.source.expr = "req.query.ref".to_owned();
        finding.source.line = 2;
        finding.sink.api = "child_process.exec".to_owned();
        let changed = materialize_fix(
            &finding,
            source,
            &typed_recipe(
                "command-injection",
                "exec",
                FixOperator::ReplaceShellTemplateWithExecFile,
            ),
        )
        .unwrap();
        assert!(changed.contains("{ exec, execFile } = require('node:child_process')"));
        assert!(changed.contains(
            "execFile(\"git\", [\"show\", String(req.query.ref), \"--stat\"], { shell: false }, done)"
        ));
        assert!(!changed.contains("exec(`"));
    }

    #[test]
    fn shell_operator_declines_shell_grammar_and_multiple_tainted_values() {
        let mut finding = finding(2);
        finding.class = VulnClass::CommandInjection;
        finding.source.expr = "req.query.ref".to_owned();
        finding.sink.api = "child_process.exec".to_owned();
        let recipe = typed_recipe(
            "command-injection",
            "exec",
            FixOperator::ReplaceShellTemplateWithExecFile,
        );
        assert!(
            materialize_fix(
                &finding,
                "const { exec } = require('child_process')\nexec(`git show ${req.query.ref} | cat`, done)\n",
                &recipe,
            )
            .is_none()
        );
        assert!(
            materialize_fix(
                &finding,
                "const { exec } = require('child_process')\nexec(`git ${req.query.ref} ${req.query.ref}`, done)\n",
                &recipe,
            )
            .is_none()
        );
    }

    #[test]
    fn html_text_operator_encodes_only_the_tainted_expression() {
        let source =
            "function page(req, res) {\n  res.send(`<h1>Hello ${req.query.name}</h1>`)\n}\n";
        let mut finding = finding(2);
        finding.class = VulnClass::Xss;
        finding.source.expr = "req.query.name".to_owned();
        finding.sink.api = "res.send".to_owned();
        let changed = materialize_fix(
            &finding,
            source,
            &typed_recipe("xss", "send", FixOperator::EscapeHtmlTextExpression),
        )
        .expect("a unique expression in HTML text should be encoded");
        assert!(changed.contains("<h1>Hello ${String((req.query.name))"));
        assert!(changed.contains("replace(/&/g, '&amp;')"));
        assert!(changed.contains("replace(/'/g, '&#39;')"));
        assert!(changed.contains("</h1>"));
    }

    #[test]
    fn html_text_operator_follows_one_trace_and_preserves_a_fallback_expression() {
        let source = "const errorDescription = c.req.query(\"error_description\")\nconst error = c.req.query(\"error\")\nreturn c.html(`\n  <p>${errorDescription || error || \"No authorization code returned.\"}</p>\n`)\n";
        let mut finding = finding(3);
        finding.class = VulnClass::Xss;
        finding.source.expr = "c.req.query(\"error_description\")".to_owned();
        finding.source.line = 1;
        finding.sink.api = "c.html".to_owned();
        finding.trace = vec![
            TraceStep {
                file: None,
                line: 1,
                col: 7,
                note: "assigned to `errorDescription`".to_owned(),
            },
            TraceStep {
                file: None,
                line: 4,
                col: 9,
                note: "interpolated into a template".to_owned(),
            },
        ];
        let changed = materialize_fix(
            &finding,
            source,
            &typed_recipe("xss", "html", FixOperator::EscapeHtmlTextExpression),
        )
        .expect("one traced HTML text interpolation should be encoded");
        assert!(changed.contains(
            "${String((errorDescription || error || \"No authorization code returned.\")).replace(/&/g, '&amp;')"
        ));
        assert!(!changed.contains("${String((errorDescription)).replace"));
    }

    #[test]
    fn traced_html_fallback_accepts_other_values_from_the_same_request_context() {
        let source = "const code = c.req.query(\"code\")\nconst error = c.req.query(\"error\")\nconst errorDescription = c.req.query(\"error_description\")\n";
        let mut finding = finding(1);
        finding.class = VulnClass::Xss;
        finding.source.kind = "http";
        finding.source.expr = "c.req.query(\"error_description\")".to_owned();
        assert!(safe_traced_html_text_fallback(
            "errorDescription || error || \"No authorization code returned.\"",
            "errorDescription",
            &finding,
            source,
        ));
    }

    #[test]
    fn html_text_operator_declines_a_sequence_expression() {
        let source =
            "const value = c.req.query(\"value\")\nreturn c.html(`<p>${value, fallback}</p>`)\n";
        let mut finding = finding(2);
        finding.class = VulnClass::Xss;
        finding.source.expr = "c.req.query(\"value\")".to_owned();
        finding.source.line = 1;
        finding.sink.api = "c.html".to_owned();
        finding.trace = vec![
            TraceStep {
                file: None,
                line: 1,
                col: 7,
                note: "assigned to `value`".to_owned(),
            },
            TraceStep {
                file: None,
                line: 2,
                col: 22,
                note: "interpolated into a template".to_owned(),
            },
        ];
        assert!(
            materialize_fix(
                &finding,
                source,
                &typed_recipe("xss", "html", FixOperator::EscapeHtmlTextExpression),
            )
            .is_none(),
            "a comma expression may discard the tainted value and is not a scalar fallback"
        );
    }

    #[test]
    fn html_text_operator_declines_traced_helpers_sanitizers_and_markup_fallbacks() {
        let recipe = typed_recipe("xss", "html", FixOperator::EscapeHtmlTextExpression);
        for interpolation in [
            "renderItems(value)",
            "he.encode(value)",
            "encodeHTML(value)",
            "DOMPurify.sanitize(value)",
            "xss(value)",
            "sanitize(value)",
            "raw(value)",
            "value + '<br>'",
            "value || '<em>none</em>'",
            "value || trustedHtml",
        ] {
            let source = format!(
                "const value = c.req.query(\"value\")\nconst trustedHtml = renderTrusted()\nreturn c.html(`<p>${{{interpolation}}}</p>`)\n"
            );
            let mut finding = finding(3);
            finding.class = VulnClass::Xss;
            finding.source.expr = "c.req.query(\"value\")".to_owned();
            finding.source.line = 1;
            finding.sink.api = "c.html".to_owned();
            finding.trace = vec![
                TraceStep {
                    file: None,
                    line: 1,
                    col: 7,
                    note: "assigned to `value`".to_owned(),
                },
                TraceStep {
                    file: None,
                    line: 3,
                    col: 22,
                    note: "interpolated into a template".to_owned(),
                },
            ];
            assert!(
                materialize_fix(&finding, &source, &recipe).is_none(),
                "unsafe traced expression was edited: {interpolation}"
            );
        }
    }

    #[test]
    fn html_text_operator_declines_a_traced_script_interpolation() {
        let source = "const value = req.query.value\nres.send(`<script>show(${value || \"none\"})</script>`)\n";
        let mut finding = finding(2);
        finding.class = VulnClass::Xss;
        finding.source.expr = "req.query.value".to_owned();
        finding.source.line = 1;
        finding.sink.api = "res.send".to_owned();
        finding.trace = vec![
            TraceStep {
                file: None,
                line: 1,
                col: 7,
                note: "assigned to `value`".to_owned(),
            },
            TraceStep {
                file: None,
                line: 2,
                col: 25,
                note: "interpolated into a template".to_owned(),
            },
        ];
        assert!(
            materialize_fix(
                &finding,
                source,
                &typed_recipe("xss", "send", FixOperator::EscapeHtmlTextExpression),
            )
            .is_none()
        );
    }

    #[test]
    fn html_text_operator_declines_non_html_and_ambiguous_contexts() {
        let mut finding = finding(1);
        finding.class = VulnClass::Xss;
        finding.source.expr = "req.query.name".to_owned();
        finding.sink.api = "res.send".to_owned();
        let recipe = typed_recipe("xss", "send", FixOperator::EscapeHtmlTextExpression);
        for source in [
            "res.send(`<a href=\"${req.query.name}\">profile</a>`)\n",
            "res.send(`<script>show(${req.query.name})</script>`)\n",
            "res.send(`<style>.x{color:${req.query.name}}</style>`)\n",
            "res.send(`<!-- ${req.query.name} -->`)\n",
            "res.send(`<p>${req.query.name} ${req.query.name}</p>`)\n",
            "res.send(`<p>${String(req.query.name)}</p>`)\n",
        ] {
            assert!(
                materialize_fix(&finding, source, &recipe).is_none(),
                "unsafe or ambiguous context was edited: {source}"
            );
        }
        finding.sink.api = "location.href".to_owned();
        assert!(materialize_fix(&finding, "location.href = req.query.name\n", &recipe,).is_none());
    }

    #[test]
    fn html_text_operator_declines_multiline_contexts_and_generic_bare_values() {
        let recipe = typed_recipe("xss", "", FixOperator::EscapeHtmlTextExpression);
        let mut finding = finding(2);
        finding.class = VulnClass::Xss;
        finding.source.expr = "req.query.name".to_owned();
        finding.source.line = 2;
        finding.sink.api = "res.send".to_owned();
        for source in [
            "res.send(`<script>\nshow(${req.query.name})\n</script>`)\n",
            "res.send(`<a\n href=\"${req.query.name}\">profile</a>`)\n",
            "res.send(`<!--\n${req.query.name}\n-->`)\n",
        ] {
            assert!(
                materialize_fix(&finding, source, &recipe).is_none(),
                "unsafe multiline context was edited: {source}"
            );
        }
        finding.source.line = 1;
        finding.sink.line = 1;
        assert!(
            materialize_fix(&finding, "res.send(req.query.name)\n", &recipe).is_none(),
            "generic response sinks require a proven HTML template context"
        );
    }

    #[test]
    fn html_text_operator_declines_nested_templates_and_expression_markup_tokens() {
        let recipe = typed_recipe("xss", "html", FixOperator::EscapeHtmlTextExpression);
        let mut finding = finding(1);
        finding.class = VulnClass::Xss;
        finding.source.expr = "c.req.name".to_owned();
        finding.source.line = 1;
        finding.sink.line = 1;
        finding.sink.api = "c.html".to_owned();
        for source in [
            "c.html(`<script>init(${JSON.stringify(xs.map(i => `${i}`))}); show(${c.req.name})</script>`)\n",
            "c.html(`<a href=\"${n > 0 ? '' : ''}${c.req.name}\">profile</a>`)\n",
            "c.html(`<a href=\"${xs.map(i => i > 0).join('')} ${c.req.name}\">profile</a>`)\n",
        ] {
            assert!(
                materialize_fix(&finding, source, &recipe).is_none(),
                "nested or expression-derived markup context was edited: {source}"
            );
        }
    }

    #[test]
    fn html_text_operator_tracks_quotes_and_declines_html_sink_non_text_contexts() {
        let recipe = typed_recipe("xss", "html", FixOperator::EscapeHtmlTextExpression);
        let mut finding = finding(1);
        finding.class = VulnClass::Xss;
        finding.source.expr = "c.req.name".to_owned();
        finding.source.line = 1;
        finding.sink.line = 1;
        finding.sink.api = "c.html".to_owned();
        for source in [
            "c.html(`<a title=\"x>y\" href=\"${c.req.name}\">profile</a>`)\n",
            "c.html(`<iframe srcdoc=\"<p>${c.req.name}</p>\"></iframe>`)\n",
            "c.html(`<script>show(${c.req.name})</script>`)\n",
            "c.html(`<style>.x{color:${c.req.name}}</style>`)\n",
            "c.html(`<!-- ${c.req.name} -->`)\n",
            "c.html(`<!--><script>-->${c.req.name}</script>`)\n",
            "c.html(`<!-- a --!><script> -->${c.req.name}</script>`)\n",
            "c.html(`<script/>${c.req.name}</script>`)\n",
            "c.html(`<style/>${c.req.name}</style>`)\n",
            "c.html(`<iframe/>${c.req.name}</iframe>`)\n",
            "c.html(`<noscript/>${c.req.name}</noscript>`)\n",
            "c.html(`<p a\"b>x \"<script>${c.req.name}</script>`)\n",
            "c.html(`<p>${safe}</p><p>${c.req.name}</p>`)\n",
            "c.html(`<p>${c.req.name}</p><p>${other}</p>`)\n",
            "c.html(prefix + `${c.req.name}`)\n",
            "c.html(\"<script>var value=\" + `${c.req.name}`)\n",
            "c.html(layout(`${c.req.name}`))\n",
            "c.html(`${c.req.name}` + suffix)\n",
            "c.html(status, `${c.req.name}`)\n",
            "c.html(\"<script>var value=\" + c.req.name + \"</script>\")\n",
            "c.html(render(c.req.name))\n",
            "c.html(c.req.name)\n",
            "c.html(`<xmp>${c.req.name}</xmp>`)\n",
            "c.html(`<noscript>${c.req.name}</noscript>`)\n",
            "c.html(`<noembed>${c.req.name}</noembed>`)\n",
            "c.html(`<noframes>${c.req.name}</noframes>`)\n",
            "c.html(`<plaintext>${c.req.name}`)\n",
            "c.html(`<iframe>${c.req.name}</iframe>`)\n",
            "c.html(`<title>${c.req.name}</title>`)\n",
            "c.html(`<textarea>${c.req.name}</textarea>`)\n",
            "c.html(`\\x3cscript>show(${c.req.name})\\x3c/script>`)\n",
            "c.html(`\\u003cscript>show(${c.req.name})\\u003c/script>`)\n",
            "c.html(`<p>safe</p>`); c.html(`<p>${c.req.name}</p>`)\n",
        ] {
            assert!(
                materialize_fix(&finding, source, &recipe).is_none(),
                "non-text HTML sink context was edited: {source}"
            );
        }

        let text = "c.html(`<p title=\"x>y\">Hello ${c.req.name}</p>`)\n";
        assert!(
            materialize_fix(&finding, text, &recipe).is_some(),
            "a quoted greater-than in a completed tag must not hide a later text context"
        );

        for (api, source) in [
            ("scriptEl.html", "scriptEl.html(`<p>${c.req.name}</p>`)\n"),
            ("$.html", "$('script').html(`${c.req.name}`)\n"),
            ("html", "html(`<p>${c.req.name}</p>`)\n"),
        ] {
            finding.sink.api = api.to_owned();
            assert!(
                materialize_fix(&finding, source, &recipe).is_none(),
                "a DOM or unbound html receiver was treated as a response method: {source}"
            );
        }
    }

    #[test]
    fn ssrf_socket_operator_replaces_only_the_planned_fetch() {
        let source = "async function handler(req) {\n  return fetch(req.query.url)\n}\n";
        let mut finding = finding(2);
        finding.class = VulnClass::Ssrf;
        finding.source.expr = "req.query.url".to_owned();
        finding.sink.api = "fetch".to_owned();
        let changed = materialize_fix(
            &finding,
            source,
            &typed_recipe("ssrf", "fetch", FixOperator::PinSsrfSocketLookup),
        )
        .unwrap();
        assert!(changed.contains("return __jssSafeFetch(req.query.url)"));
        assert!(changed.contains("lookup: __jssLookup"));
        assert!(changed.contains("statusText: upstream.statusMessage"));
        assert!(changed.contains("url: { value: target.href }"));
        assert!(changed.contains("input.signal.addEventListener('abort'"));
        assert!(changed.contains("[101, 204, 205, 304].includes(status)"));
        assert!(changed.contains("const __jssZlib = require('node:zlib');"));
        assert!(
            changed.contains(
                "__jssDecode(Buffer.concat(chunks), upstream.headers['content-encoding'])"
            )
        );
        assert!(!changed.contains("['::ffff:0:0',"));
    }

    #[test]
    fn operators_import_node_modules_in_the_file_s_own_module_system() {
        // A handler module that only exports is an ES module, where `require` is undefined.
        let source = "export function platformOf(url) { return url }\n\nasync function get(url) {\n  return fetch(url)\n}\n";
        let mut finding = finding(4);
        finding.file = "api/_vault.js".to_owned();
        finding.class = VulnClass::Ssrf;
        finding.source.expr = "url".to_owned();
        finding.sink.api = "fetch".to_owned();
        let recipe = typed_recipe("ssrf", "fetch", FixOperator::PinSsrfSocketLookup);
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        assert!(changed.contains("import * as __jssHttp from 'node:http';"));
        assert!(!changed.contains("require("));
        // CommonJS stays CommonJS, and the extension wins over the file's syntax.
        let common = "const express = require('express')\n\nasync function get(url) {\n  return fetch(url)\n}\n";
        let changed = materialize_fix(&finding, common, &recipe).unwrap();
        assert!(changed.contains("const __jssHttp = require('node:http');"));
        finding.file = "api/get.mjs".to_owned();
        let changed = materialize_fix(&finding, common, &recipe).unwrap();
        assert!(changed.contains("import * as __jssHttp from 'node:http';"));

        assert!(es_module(
            "a.js",
            "export default async function handler(req, res) {}\n"
        ));
        assert!(es_module(
            "a.js",
            "  import { readFile } from 'node:fs/promises'\n"
        ));
        assert!(es_module("a.js", "export{ a }\n"));
        assert!(es_module("a.js", "const here = import.meta.url\n"));
        assert!(es_module("a.mts", "const a = 1\n"));
        assert!(!es_module("a.cjs", "export default 1\n"));
        assert!(!es_module(
            "a.js",
            "const m = await import('x')\nmodule.exports = m\n"
        ));
        assert!(!es_module("a.js", "exports.handler = async () => {}\n"));
        assert!(!es_module(
            "a.js",
            "// import this later\nconst importer = 1\n"
        ));
    }

    #[test]
    fn ssrf_socket_operator_declines_non_node_fetch_runtimes() {
        let mut finding = finding(5);
        finding.class = VulnClass::Ssrf;
        finding.source.expr = "req.query.url".to_owned();
        finding.sink.api = "fetch".to_owned();
        let recipe = typed_recipe("ssrf", "fetch", FixOperator::PinSsrfSocketLookup);
        for source in [
            "export const config = { runtime: 'edge' }\nasync function handler(req) {\n  return fetch(req.query.url)\n}\n",
            "export const runtime = \"edge\"\nasync function handler(req) {\n  return fetch(req.query.url)\n}\n",
            "Deno.serve((req) => fetch(req.query.url))\n\n\n\nfetch(req.query.url)\n",
            "export default { async fetch(req) { return fetch(req.query.url) } }\n\n\n\nfetch(req.query.url)\n",
        ] {
            assert!(materialize_fix(&finding, source, &recipe).is_none());
        }
    }

    #[test]
    fn ssrf_socket_helper_preserves_response_metadata_redirects_bodies_and_encodings() {
        if std::process::Command::new("node")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let script = format!(
            r#"const assert = require('node:assert/strict');
const EventEmitter = require('node:events');
const __jssNet = require('node:net');
const __jssDns = require('node:dns');
const __jssZlib = require('node:zlib');
let mode = 'null';
let requests = 0;
let encoded = null;
const transport = {{
  request(target, options, callback) {{
    const outbound = new EventEmitter();
    outbound.write = () => {{}};
    outbound.destroy = (error) => outbound.emit('error', error);
    outbound.end = () => queueMicrotask(() => {{
      const upstream = new EventEmitter();
      upstream.resume = () => {{}};
      upstream.headers = {{}};
      upstream.rawHeaders = [];
      if (mode === 'null') {{ upstream.statusCode = 204; upstream.statusMessage = 'No Content'; }}
      else if (mode === 'encoded') {{ upstream.statusCode = 200; upstream.statusMessage = 'OK'; upstream.headers['content-encoding'] = encoded.coding; upstream.rawHeaders = ['content-encoding', encoded.coding]; }}
      else if (requests++ === 0) {{ upstream.statusCode = 302; upstream.statusMessage = 'Found'; upstream.headers.location = '/final'; upstream.rawHeaders = ['location', '/final']; }}
      else {{ upstream.statusCode = 200; upstream.statusMessage = 'OK'; upstream.rawHeaders = ['content-type', 'text/plain']; }}
      callback(upstream);
      queueMicrotask(() => {{ if (upstream.statusCode === 200) upstream.emit('data', mode === 'encoded' ? encoded.body : Buffer.from('ok')); upstream.emit('end'); }});
    }});
    return outbound;
  }}
}};
const __jssHttp = transport;
const __jssHttps = transport;
{SSRF_SOCKET_HELPER}
(async () => {{
  const empty = await __jssSafeFetch('https://example.com/empty');
  assert.equal(empty.status, 204);
  assert.equal(empty.statusText, 'No Content');
  assert.equal(empty.url, 'https://example.com/empty');
  assert.equal(await empty.text(), '');
  mode = 'redirect';
  requests = 0;
  const redirected = await __jssSafeFetch('https://example.com/start');
  assert.equal(redirected.status, 200);
  assert.equal(redirected.statusText, 'OK');
  assert.equal(redirected.url, 'https://example.com/final');
  assert.equal(redirected.redirected, true);
  assert.equal(await redirected.text(), 'ok');
  // A compressed body reads as fetch would read it; a coding fetch does not know stays as sent.
  mode = 'encoded';
  const z = __jssZlib;
  for (const [coding, body, text] of [
    ['gzip', z.gzipSync('<html>gzip</html>'), '<html>gzip</html>'],
    ['X-Gzip', z.gzipSync('x-gzip'), 'x-gzip'],
    ['deflate', z.deflateSync('zlib deflate'), 'zlib deflate'],
    ['deflate', z.deflateRawSync('raw deflate'), 'raw deflate'],
    ['deflate, br', z.brotliCompressSync(z.deflateSync('chain')), 'chain'],
    ['compress', Buffer.from('as sent'), 'as sent'],
  ]) {{
    encoded = {{ coding, body }};
    const response = await __jssSafeFetch('https://example.com/encoded');
    assert.equal(await response.text(), text);
  }}
  encoded = {{ coding: 'gzip', body: Buffer.from('not gzip') }};
  await assert.rejects(__jssSafeFetch('https://example.com/encoded'));
}})().catch((error) => {{ console.error(error); process.exitCode = 1; }});
"#
        );
        let output = std::process::Command::new("node")
            .arg("-e")
            .arg(script)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn trusted_base_operator_anchors_literal_and_closed_upstream_sets() {
        let recipe = typed_recipe("ssrf", "", FixOperator::AnchorSsrfToTrustedUrlBase);

        let worker = "const UPSTREAMS = {\n  gemini: 'https://generativelanguage.googleapis.com',\n  aicode: 'https://aicode.googleapis.com',\n};\nexport default { async fetch(request) {\n  const url = new URL(request.url);\n  let alias = 'gemini';\n  let rest = url.pathname;\n  const upstream = new URL(rest + url.search, UPSTREAMS[alias]);\n  return fetch(upstream.toString());\n} };\n";
        let mut finding = finding(9);
        finding.class = VulnClass::Ssrf;
        finding.sink.api = "fetch".to_owned();
        finding.sink.arg = "upstream.toString()".to_owned();
        let changed = materialize_fix(&finding, worker, &recipe).unwrap();
        assert!(changed.contains("new URL(__jssOriginPath(rest + url.search), UPSTREAMS[alias])"));

        let fixed = "export default { async fetch(request) {\n  const incoming = new URL(request.url);\n  const upstream = new URL(incoming.pathname + incoming.search, \"https://bytebury.com\");\n  return fetch(upstream.toString());\n} };\n";
        finding.sink.line = 4;
        let changed = materialize_fix(&finding, fixed, &recipe).unwrap();
        assert!(changed.contains("new URL(__jssOriginPath(incoming.pathname + incoming.search), \"https://bytebury.com\")"));

        let load_balancer = "const http = require('http');\nconst targets = ['http://localhost:4000', 'http://localhost:4001'];\nlet i = 0;\nhttp.createServer((req) => {\n  const target = targets[i++ % targets.length];\n  const url = new URL(req.url, target);\n  return http.request(url);\n});\n";
        finding.sink.api = "http.request".to_owned();
        finding.sink.arg = "url".to_owned();
        finding.sink.line = 7;
        let changed = materialize_fix(&finding, load_balancer, &recipe).unwrap();
        assert!(changed.contains("new URL(__jssOriginPath(req.url), target)"));
    }

    #[test]
    fn trusted_base_operator_declines_dynamic_or_mixed_bases() {
        let recipe = typed_recipe("ssrf", "", FixOperator::AnchorSsrfToTrustedUrlBase);
        let mut finding = finding(2);
        finding.class = VulnClass::Ssrf;
        finding.sink.api = "fetch".to_owned();
        finding.sink.arg = "target".to_owned();
        for source in [
            "const target = new URL(req.url, req.query.base);\nfetch(target);\n",
            "const bases = { safe: 'https://example.com', other: process.env.UPSTREAM };\nconst target = new URL(req.url, bases[req.query.key]);\nfetch(target);\n",
            "const target = new URL(req.url);\nfetch(target);\n",
            "// example: new URL(req.url, 'https://safe.example')\nconst target = new URL(req.url);\nfetch(target);\n",
        ] {
            assert!(materialize_fix(&finding, source, &recipe).is_none());
        }
    }

    #[test]
    fn node_request_operator_pins_literal_options_to_the_socket() {
        let recipe = typed_recipe("ssrf", "", FixOperator::PinNodeRequestSocketLookup);
        let source = "const http = require('http');\nconst https = require('https');\nfunction follow(targetUrl) {\n  const target = new URL(targetUrl);\n  const client = target.protocol === 'https:' ? https : http;\n  return client.get(targetUrl, {\n    headers: { Accept: '*/*' }\n  }, (response) => response.resume());\n}\n";
        let mut finding = finding(6);
        finding.class = VulnClass::Ssrf;
        finding.sink.api = "http.get".to_owned();
        finding.sink.arg = "targetUrl".to_owned();
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        assert!(changed.contains("client.get(__jssPublicUrl(targetUrl), {"));
        assert!(changed.contains("}, lookup: __jssLookup"));
        assert!(changed.contains("all: true, verbatim: true"));
        assert!(changed.contains("::ffff:"));
    }

    #[test]
    fn node_request_operator_adds_options_before_a_callback_and_declines_dynamic_options() {
        let recipe = typed_recipe("ssrf", "", FixOperator::PinNodeRequestSocketLookup);
        let mut finding = finding(2);
        finding.class = VulnClass::Ssrf;
        finding.sink.api = "http.get".to_owned();
        finding.sink.arg = "targetUrl".to_owned();
        let callback =
            "const http = require('http');\nhttp.get(targetUrl, response => response.resume());\n";
        let changed = materialize_fix(&finding, callback, &recipe).unwrap();
        assert!(
            changed.contains(
                "http.get(__jssPublicUrl(targetUrl), { lookup: __jssLookup }, response =>"
            )
        );

        let dynamic =
            "const http = require('http');\nhttp.get(targetUrl, requestOptions, callback);\n";
        assert!(materialize_fix(&finding, dynamic, &recipe).is_none());
        let options_only =
            "const http = require('http');\nhttp.get({ hostname: req.query.host }, callback);\n";
        assert!(materialize_fix(&finding, options_only, &recipe).is_none());
    }

    #[test]
    fn axios_operator_pins_both_agents_and_preserves_request_options() {
        let recipe = typed_recipe("ssrf", "", FixOperator::PinAxiosSocketLookup);
        let source = "const axios = require('axios');\nasync function stream(videoURL, range) {\n  return axios.get(videoURL, {\n    headers: { Range: range },\n    responseType: 'stream',\n    timeout: 10000,\n    maxRedirects: 5\n  });\n}\n";
        let mut finding = finding(3);
        finding.class = VulnClass::Ssrf;
        finding.sink.api = "http-client.get".to_owned();
        finding.sink.arg = "videoURL".to_owned();
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        assert!(changed.contains("axios.get(__jssPublicUrl(videoURL), {"));
        assert!(
            changed
                .contains("httpAgent: __jssHttpAgent, httpsAgent: __jssHttpsAgent, proxy: false")
        );
        assert!(changed.contains("responseType: 'stream'"));
        assert!(changed.contains("timeout: 10000"));
        assert!(changed.contains("maxRedirects: 5"));
        assert!(changed.contains("new __jssHttp.Agent({ lookup: __jssLookup })"));
        assert!(changed.contains("new __jssHttps.Agent({ lookup: __jssLookup })"));
    }

    #[test]
    fn axios_operator_declines_dynamic_or_preconfigured_transport_options() {
        let recipe = typed_recipe("ssrf", "", FixOperator::PinAxiosSocketLookup);
        let mut finding = finding(2);
        finding.class = VulnClass::Ssrf;
        finding.sink.api = "http-client.get".to_owned();
        finding.sink.arg = "url".to_owned();
        for source in [
            "const axios = require('axios');\naxios.get(url, options);\n",
            "const axios = require('axios');\naxios.get(url, { proxy: proxyConfig });\n",
            "const client = require('axios').create();\nclient.get(url, {});\n",
        ] {
            assert!(materialize_fix(&finding, source, &recipe).is_none());
        }
    }

    #[test]
    fn edge_ssrf_operator_reuses_a_checkout_local_fixed_https_gateway() {
        let source = "export default {\n  async fetch(request) {\n    const targetUrl = new URL(request.url).searchParams.get('url')\n    const primary = await fetch(`https://reader.example/${targetUrl}`, { headers: { 'X-Return-Format': 'markdown' } })\n    const response = await fetch(targetUrl, {\n      headers: { 'Accept': 'text/html' },\n      redirect: 'follow'\n    })\n    const rawHtml = await response.text()\n    return rawHtml.match(/<body/i)\n  }\n}\n";
        let mut finding = finding(5);
        finding.class = VulnClass::Ssrf;
        finding.source.expr = "request.url".to_owned();
        finding.sink.arg = "targetUrl".to_owned();
        finding.sink.api = "fetch".to_owned();
        let recipe = typed_recipe("ssrf", "fetch", FixOperator::BindSsrfToExistingHttpsGateway);
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        assert!(
            changed
                .contains("const primary = await fetch(`https://reader.example/${targetUrl}`, {")
        );
        assert!(changed.contains("fetch(`https://reader.example/${targetUrl}`, {"));
        assert!(changed.contains("'X-Respond-With': 'html'"));
        assert!(changed.contains("'Accept': 'text/plain'"));
        assert_eq!(changed.matches("https://reader.example/").count(), 2);
        assert_eq!(
            fixed_https_gateway_prefix(&finding, &changed).as_deref(),
            Some("https://reader.example/")
        );
    }

    #[test]
    fn edge_ssrf_gateway_operator_declines_dynamic_authorities_and_ambiguity() {
        let mut finding = finding(5);
        finding.class = VulnClass::Ssrf;
        finding.sink.arg = "targetUrl".to_owned();
        finding.sink.api = "fetch".to_owned();
        let recipe = typed_recipe("ssrf", "fetch", FixOperator::BindSsrfToExistingHttpsGateway);
        for source in [
            "export default {\n  async fetch(request) {\n    const targetUrl = new URL(request.url).searchParams.get('url')\n    await fetch(`https://${targetUrl}/read`)\n    return fetch(targetUrl)\n  }\n}\n",
            "export default {\n  async fetch(request) {\n    const targetUrl = new URL(request.url).searchParams.get('url')\n    await fetch(`http://reader.example/${targetUrl}`)\n    return fetch(targetUrl)\n  }\n}\n",
            "export default {\n  async fetch(request) {\n    const targetUrl = new URL(request.url).searchParams.get('url')\n    await fetch(`https://reader.example/${otherUrl}`)\n    return fetch(targetUrl)\n  }\n}\n",
        ] {
            assert!(materialize_fix(&finding, source, &recipe).is_none());
        }
    }

    #[test]
    fn exact_host_operator_derives_hosts_from_the_checkout_not_the_recipe() {
        let source = "const docs = 'https://api.service.test/v1'\nasync function handler(req) {\n  return fetch(req.query.url)\n}\n";
        let mut finding = finding(3);
        finding.class = VulnClass::Ssrf;
        finding.source.expr = "req.query.url".to_owned();
        finding.sink.api = "fetch".to_owned();
        let recipe = typed_recipe("ssrf", "fetch", FixOperator::EnforceExactHostAllowlist);
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        assert!(changed.contains("new Set([\"api.service.test\"])"));
        assert!(changed.contains("return __jssFetchAllowed(req.query.url)"));
        assert!(changed.contains("redirect: 'manual'"));

        let generic = "async function handler(req) { return fetch(req.query.url) }\n";
        finding.sink.line = 1;
        assert!(materialize_fix(&finding, generic, &recipe).is_none());
    }
}

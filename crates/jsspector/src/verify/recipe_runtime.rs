//! Runtime for public deterministic recipes.
//!
//! Recipes select operators compiled into JSSpector. They never provide source to execute. Each
//! operator is deliberately conservative: an ambiguous structural match produces no candidate,
//! and every candidate is still untrusted until the ordinary dynamic fix proof accepts it.

use std::ops::Range;
use std::path::Path;

use jss_core::{Finding, TraceStep, VulnClass};

use super::code_style::{CodeStyle, behind_statement, below_imports, imports, literal};
use super::recipes::{FixOperator, Recipe, sink_callee};
use super::sandbox::normalize_rel;
use super::sink_binding::{is_code_offset, line_col_offset, open_brackets, takes};

/// Marks the names that an operator adds to a file. Each becomes a plain one that is free there.
pub(super) const ADDED: &str = "__jss_";

/// `read` gives another file of the `checkout` as it was scanned.
pub(super) fn materialize_fix(
    finding: &Finding,
    original: &str,
    recipe: &Recipe,
    checkout: &Path,
    read: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    if recipe.class != finding.class.name()
        || (!recipe.sink.is_empty() && recipe.sink != sink_callee(finding))
    {
        return None;
    }
    let operator = recipe.executable_operator()?;
    materialize_operator(finding, original, operator, checkout, read)
}

/// The file that the change of `recipe` belongs to: `usual`, or for a query the one where it is
/// written. There its value becomes text once for all who ask.
pub(super) fn place_of_change<'a>(
    finding: &'a Finding,
    recipe: &Recipe,
    usual: &'a str,
) -> &'a str {
    match recipe.executable_operator() {
        Some(FixOperator::CoerceNosqlFilterLeafToString) => sink_file(finding),
        _ => usual,
    }
}

fn sink_file(finding: &Finding) -> &str {
    finding.sink.file.as_deref().unwrap_or(&finding.file)
}

/// Choose one real, ordinary file below the serving root captured by the canonical path-read
/// operator. Fix proof uses this value instead of a made-up filename: an error response is not
/// evidence that a path fix preserved the route's useful behavior.
pub(super) fn canonical_path_benign_value(
    finding: &Finding,
    original: &str,
    checkout: &Path,
) -> Option<String> {
    if finding.class != VulnClass::PathTraversal || !reads_a_path(finding) {
        return None;
    }
    let expression = finding.source.expr.trim();
    if !direct_request_path_expression(expression)
        || !path_flow_is_structurally_linked(finding, finding.source.line)
    {
        return None;
    }
    let at = line_range(original, finding.source.line as usize)?;
    let line = original.get(at)?;
    let (_, root, _) = path_call_with_request(original, line, expression)
        .or_else(|| literal_path_template_with_request(line, expression))
        .or_else(|| path_sum_with_request(finding, original, line, expression))?;
    let root = static_path_root(original, &root, checkout, &finding.file)?;
    let mut candidates = Vec::new();
    collect_regular_files(&root, &root, 0, &mut candidates);
    candidates.sort_by_key(|value| (value.matches('/').count(), value.len(), value.clone()));
    candidates.into_iter().next()
}

/// Whether the sink reads the file or the folder that it is given, or sends that file.
fn reads_a_path(finding: &Finding) -> bool {
    matches!(
        sink_callee(finding).as_str(),
        "readFile"
            | "readFileSync"
            | "createReadStream"
            | "readdir"
            | "readdirSync"
            | "sendFile"
            | "download"
    )
}

fn static_path_root(
    source: &str,
    root: &str,
    checkout: &Path,
    file: &str,
) -> Option<std::path::PathBuf> {
    let joined = root.strip_prefix("path.join(");
    let joined = joined.or_else(|| root.strip_prefix("path.resolve("));
    let value = if root == "process.cwd()" {
        return Some(checkout.to_path_buf());
    } else if root == "__dirname" {
        return Some(checkout.join(Path::new(file).parent()?));
    } else if let Some((first, below)) = root.split_once(" + ") {
        let folder = static_path_root(source, first, checkout, file)?;
        return Some(folder.join(parse_js_string(below)?.trim_start_matches('/')));
    } else if let Some(parts) = joined.and_then(|parts| parts.strip_suffix(')')) {
        let parts = split_top_level(parts, ',')?;
        let (first, others) = parts.split_first()?;
        let mut folder = static_path_root(source, first.trim(), checkout, file)?;
        for part in others {
            folder.push(parse_js_string(part.trim())?.trim_start_matches('/'));
        }
        return Some(folder);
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

/// Whether `folder`, or a folder in it, has a link to a place outside of it, which may be there only
/// where the program runs.
fn has_a_link_out(folder: &Path) -> bool {
    let folder = std::path::absolute(folder).unwrap_or_else(|_| folder.to_path_buf());
    let entries = |folder: &Path| {
        let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
        entries.filter_map(|entry| Some((entry.path(), entry.file_type().ok()?)))
    };
    let leads_out = |(path, kind): (std::path::PathBuf, std::fs::FileType)| {
        let to = std::fs::read_link(&path).unwrap_or_default();
        let to = normalize_rel(&path.with_file_name("").join(to));
        kind.is_symlink() && !to.starts_with(normalize_rel(&folder))
    };
    entries(&folder).any(|(path, kind)| {
        kind.is_dir() && entries(&path).any(leads_out) || leads_out((path, kind))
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
    checkout: &Path,
    read: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    let changed = match operator {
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
            constrain_path_to_canonical_root(finding, original, checkout)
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
            pin_node_request_socket_lookup(finding, original, read)
        }
        FixOperator::PinAxiosSocketLookup => pin_axios_socket_lookup(finding, original, read),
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
    };
    changed.map(|changed| with_plain_names(original, &changed))
}

/// Gives the names that an operator marked with [`ADDED`] their plain form.
pub(super) fn with_plain_names(original: &str, changed: &str) -> String {
    let mut parts = changed.split(ADDED);
    let mut plain = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let end = part.find(|ch: char| !ch.is_ascii_alphanumeric());
        let (name, rest) = part.split_at(end.unwrap_or(part.len()));
        plain.push_str(&free_name(original, name));
        plain.push_str(rest);
    }
    plain
}

/// `name`, or another one where the code of `source` uses it already. A built-in module that the
/// file itself imports whole keeps its name.
fn free_name(source: &str, name: &str) -> String {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$';
    let used = |name: &String| {
        source.match_indices(name.as_str()).any(|(at, _)| {
            let (before, after) = (&source[..at], &source[at + name.len()..]);
            let member = before.ends_with('.') && !before.ends_with("...");
            !(member || before.ends_with(word) || after.starts_with(word))
                && super::sink_binding::is_code_offset(source, at)
        })
    };
    // `http2` is a module of its own.
    let of_node = ["http", "https"].contains(&name);
    let of_node = of_node.then(|| name.replacen('h', "nodeH", 1));
    let numbered = (2..).map(|number| format!("{name}{number}"));
    let mut names = std::iter::once(name.to_owned())
        .chain(of_node)
        .chain(numbered);
    let free = names.find(|free| !used(free));
    free.filter(|_| !imports_whole(source, name))
        .unwrap_or_else(|| name.to_owned())
}

/// Whether one of the first imports of `source` is of the whole built-in `module`, under its own
/// name. One that stands further down may be part of a function or a comment, and comes too late
/// for the code between.
fn imports_whole(source: &str, module: &str) -> bool {
    let first = &source[..below_imports(source)];
    let mut at = 0;
    first.split_inclusive('\n').any(|line| {
        let start = at;
        at += line.len();
        !line.starts_with([' ', '\t'])
            && has_module_namespace(line, module)
            && super::sink_binding::is_code_offset(source, start)
    })
}

/// Adds what the code of an operator needs to its change of `original`, the text of `file`: the
/// built-in `modules` that the file does not import yet, and `helper`. They stand below the first
/// imports, above all code that may use `helper` at once.
pub(super) fn with_helper(
    file: &str,
    original: &str,
    changed: &str,
    modules: &[&str],
    helper: &str,
) -> String {
    let style = CodeStyle::of(file, original);
    let helper = style.dressed(helper);
    let same = helper.replace(ADDED, "");
    if !same.is_empty() && original.replace("\r\n", "\n").contains(&same) {
        // An earlier fix brought it.
        return changed.replace(ADDED, "");
    }
    let missing = modules.iter();
    let missing = missing.filter(|module| !imports_whole(original, module));
    let import = |module: &&str| style.whole(&format!("{ADDED}{module}"), module);
    let mut added = missing.map(import).collect::<String>();
    let (above, below) = changed.split_at(below_imports(changed));
    if !helper.is_empty() {
        if !(above.is_empty() && added.is_empty()) {
            added.push('\n');
        }
        added.push_str(&helper);
        if !below.starts_with(['\n', '\r']) {
            added.push('\n');
        }
    }
    if original.contains("\r\n") {
        added = added.replace('\n', "\r\n");
    }
    format!("{above}{added}{below}")
}

/// The operators that change the file of the finding, the most exact ones first.
const OPERATORS: [FixOperator; 17] = [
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
];

/// Recognize only a compiled transform that reproduces the proven bytes exactly. This turns an
/// independently proven model fix into an abstract operator candidate without guessing from prose
/// or from tokens merely present in the diff.
pub(super) fn recognize_fix_operator(
    finding: &Finding,
    original: &str,
    proven: &str,
) -> Option<FixOperator> {
    OPERATORS.into_iter().find(|operator| {
        // Only this file is known here.
        let made = materialize_operator(finding, original, *operator, Path::new(""), &|_| None);
        made.as_deref() == Some(proven)
    })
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
    let mut changed_line = line.to_owned();
    changed_line.replace_range(target, &base_name(&finding.file, source, expression));
    let mut changed = source.to_owned();
    changed.replace_range(at, &changed_line);
    Some(with_helper(&finding.file, source, &changed, &["path"], ""))
}

/// The last part of the path that `expression` gives.
fn base_name(file: &str, source: &str, expression: &str) -> String {
    let code = format!("{ADDED}path.basename(String({expression}).replace(/\\\\/g, '/'))");
    CodeStyle::of(file, source).quoted(&code)
}

/// Preserve a leaf-only route contract when the scanner proved one request collection was first
/// assigned to a single local and that local was interpolated exactly once inside `path.join`.
/// The trace supplies roles, never replacement bytes. Ambiguous assignments, multiple template
/// uses, computed property access and cross-file interpolation are declined.
fn use_traced_path_basename_for_leaf_contract(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::PathTraversal || !has_module_namespace(source, "path") {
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
    let replacement = format!("${{{}}}", base_name(&finding.file, source, identifier));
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

const PATH_INSIDE: &str = r"// The path of `name` below `folder`. A name that leads out of it gets the path of a missing file.
function __jss_pathInside(folder«: string», name«: unknown») {
  const real = (file«: string») => (__jss_fs.existsSync(file) ? __jss_fs.realpathSync(file) : __jss_path.resolve(file));
  const root = real(folder);
  const file = real(__jss_path.join(root, String(name)));
  const inside = (file + __jss_path.sep).startsWith(root + __jss_path.sep);
  return __jss_path.join(folder, inside ? String(name) : 'no-such-file');
}";

/// Canonicalize a read target below the root already present in a `path.join(root, request)` call.
/// The root and request expression are captured locally. The operator uses real paths so a symlink
/// inside the serving root cannot redirect the sink outside it, and declines write/delete sinks
/// whose target may legitimately not exist yet. Where the program itself serves files through a link
/// that leads out of the root, they would be gone.
fn constrain_path_to_canonical_root(
    finding: &Finding,
    source: &str,
    checkout: &Path,
) -> Option<String> {
    if finding.class != VulnClass::PathTraversal || !reads_a_path(finding) {
        return None;
    }
    let requested = request_constant(finding, source).or_else(|| {
        let member = Requested::member(finding, source);
        direct_request_path_expression(&member.code).then_some(member)
    })?;
    if !path_flow_is_structurally_linked(finding, requested.line) {
        return None;
    }
    let expression = requested.code.as_str();
    let at = line_range(source, requested.line as usize)?;
    let line = source.get(at.clone())?;
    let (path, root, value) = path_call_with_request(source, line, expression)
        .or_else(|| literal_path_template_with_request(line, expression))
        .or_else(|| path_sum_with_request(finding, source, line, expression))?;
    let folder = static_path_root(source, &root, checkout, &finding.file);
    if folder.is_some_and(|folder| has_a_link_out(&folder)) {
        return None;
    }
    let mut changed_line = line.to_owned();
    changed_line.replace_range(path, &format!("{ADDED}pathInside({root}, {value})"));
    let mut changed = source.to_owned();
    changed.replace_range(at, &changed_line);
    let modules = ["fs", "path"];
    Some(with_helper(
        &finding.file,
        source,
        &changed,
        &modules,
        PATH_INSIDE,
    ))
}

const ENTRY_INSIDE: &str = r"// The path of the archive entry `name` below `folder`. Throws when it leads out of it.
function __jss_entryInside(folder«: string», name«: unknown») {
  const root = __jss_path.resolve(folder);
  const file = __jss_path.resolve(root, String(name).replace(/\\/g, '/'));
  const inside = (file + __jss_path.sep).startsWith(root + __jss_path.sep);
  if (!inside || file.includes('\0')) throw new Error('invalid archive entry');
  return file;
}";

/// Confine an uploaded archive entry to the literal extraction root already used by the write
/// sink. The recipe never supplies either path: both the root and the entry expression are captured
/// from the current checkout. Ambiguous targets and computed roots are deliberately declined.
fn constrain_archive_entry_to_canonical_root(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::PathTraversal
        || finding.source.kind != "archive"
        || !has_module_namespace(source, "path")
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
    let mut changed_line = line.to_owned();
    let confined = format!("{ADDED}entryInside({root}, {entry})");
    changed_line.replace_range(target_at..target_at + target.len(), &confined);
    let mut changed = source.to_owned();
    changed.replace_range(at, &changed_line);
    Some(with_helper(
        &finding.file,
        source,
        &changed,
        &["path"],
        ENTRY_INSIDE,
    ))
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
        || !has_module_namespace(source, "path")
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
    let requested = request_constant(finding, source).or_else(|| {
        let member = Requested::member(finding, source);
        simple_member_expression(&member.code).then_some(member)
    })?;
    let at = line_range(source, finding.sink.line as usize)?;
    let line = source.get(at.clone())?;
    let (callee, replacement_callee) = if find_word(line, "execSync").is_some() {
        ("execSync", "execFileSync")
    } else {
        ("exec", "execFile")
    };
    let name_at = at.start + find_word(line, callee)?;
    let open = name_at + callee.len() + source.get(name_at + callee.len()..at.end)?.find('(')?;
    // A callback usually goes on over the next lines.
    let close = matching_paren(source, open)?;
    let arguments = split_top_level(source.get(open + 1..close)?, ',')?;
    let mut others = arguments.iter().skip(1).map(|it| it.trim()).peekable();
    let options = others.next_if(|it| it.starts_with('{'));
    let callback = others.next().filter(|it| !it.is_empty());
    if others.next().is_some()
        || options.is_some_and(|it| it.contains("shell") || it.contains("..."))
    {
        return None;
    }
    let given = arguments.first()?.trim();
    let held = held_command(finding, source, given);
    let command = held.as_ref().map_or(given, |held| &held.command);
    let (prefix, expression, suffix) = &around_member(command, &requested.code)?;
    // Text that touches the value is part of the same argument: `data/${...}`.
    let (prefix, head) = prefix.rsplit_once(' ')?;
    let (tail, suffix) = suffix.split_once(' ').unwrap_or((suffix, ""));
    // So is what stands in quotes with it: `"data/${...}"`.
    let quoted = ['"', '\''].into_iter().find_map(|quote| {
        let (head, tail) = (head.strip_prefix(quote)?, tail.strip_suffix(quote)?);
        Some((head, tail))
    });
    let (head, tail) = quoted.unwrap_or((head, tail));
    let alone = shell_words(&format!("{head}{tail}"))?.is_empty();
    let mut fixed_before = shell_words(prefix)?;
    if fixed_before
        .first()
        .is_none_or(|word| is_of_the_shell(word))
        || hands_on_a_command(&fixed_before, head)
    {
        return None;
    }
    let fixed_after = shell_words(suffix)?;
    let style = CodeStyle::of(&finding.file, source);
    let typed = style.typescript && callee == "exec";
    let named = typed && contains_identifier_token(source, "ExecException");
    if typed && callback.is_some_and(|it| wants_the_error_of_exec(source, it)) {
        return None;
    }
    let word = |word: String| style.quoted(&literal(&word));
    let executable = word(fixed_before.first()?.clone());
    fixed_before.remove(0);
    // Without a shell a value that starts with a dash can still be an option of the program, and
    // some options run a command. An error could end an app that does not expect one. A number or
    // a size keeps its sign.
    let option = head.is_empty() && !fixed_before.iter().any(|word| word == "--");
    // Where such options are what the program asks for, they have to stay.
    let asked = requested.code.rsplit('.').next()?.to_ascii_lowercase();
    if option && OPTIONS.contains(&asked.as_str()) {
        return None;
    }
    // The program's own value for a request without one stood in the command as the shell reads it:
    // `*.js`, `-l -a`, or nothing. The program gets no argument for nothing.
    let own = with_default(inside_string(expression)).1;
    let own = [own, requested.default].into_iter().flatten();
    let (nothing, own): (Vec<_>, Vec<_>) = own.partition(String::is_empty);
    let optional = !nothing.is_empty() && alone && quoted.is_none();
    let stays = |text: &String| {
        shell_words(text).is_some_and(|it| it == [text.as_str()])
            && !(option && text.starts_with('-'))
    };
    if !own.iter().all(stays) {
        return None;
    }
    let text = if expression.starts_with("String(") {
        expression.clone()
    } else {
        format!("String({expression})")
    };
    let value = if option {
        text.clone() + &style.quoted(".replace(/^-+(?![\\d.]+[bckwMGT]?$)/, '')")
    } else {
        expression.clone()
    };
    let mut rendered = fixed_before.into_iter().map(word).collect::<Vec<_>>();
    rendered.push(if !alone {
        format!("`{head}${{{value}}}{tail}`")
    } else if option {
        value
    } else {
        text
    });
    rendered.extend(fixed_after.into_iter().map(word));
    let options = options.unwrap_or("{ shell: false }");
    let mut rendered = format!("[{}]", rendered.join(", "));
    if optional {
        rendered.push_str(".filter(Boolean)");
    }
    let call = match callback {
        Some(callback) if callee == "exec" => {
            format!("{replacement_callee}({executable}, {rendered}, {options}, {callback})")
        }
        None => format!("{replacement_callee}({executable}, {rendered}, {options})"),
        _ => return None,
    };
    let mut changed = source.to_owned();
    changed.replace_range(name_at..close + 1, &call);
    // Nothing else needs the variable that held the command.
    if let Some(held) = held.filter(|held| held.uses == 1) {
        changed.replace_range(held.line, "");
    }
    if named {
        for place in expression_matches(&changed, "ExecException").iter().rev() {
            changed.replace_range(place.clone(), "ExecFileException");
        }
        // `cp.ExecException`, or a file that imports both
        if contains_identifier_token(&changed, "ExecException")
            || contains_identifier_token(source, "ExecFileException")
        {
            return None;
        }
    }
    if source.get(..name_at)?.ends_with('.') {
        return Some(changed);
    }
    add_child_process_binding(&changed, callee, replacement_callee)
}

/// Whether the typed `callback` of an `exec` may want the error of `exec`: the one of `execFile` has
/// another type, whose `code` may be a text.
fn wants_the_error_of_exec(source: &str, callback: &str) -> bool {
    let imports = imports(source);
    let imported = |it: &str| {
        let mut names = imports.iter().flat_map(|import| &import.names);
        names.any(|name| name == it)
    };
    let word = |ch: char| ch.is_alphanumeric() || "_$".contains(ch);
    // `(error: Failed | null, out) => …`, `error => …`, `function (error, out) { … }`
    let (_, given) = callback.split_once('(').unwrap_or(("", callback));
    let parameter = given.split([',', ')']).next().unwrap_or_default();
    let mut names = parameter.split(|ch| !word(ch)).filter(|it| !it.is_empty());
    let error = names.next().unwrap_or_default();
    let of_another_type = !parameter.contains("ExecException") && names.any(imported);
    // `failed(error, res)`
    let handed_to = |at: usize| {
        let (open, _) = open_brackets(callback.get(..at)?).next()?;
        callback.get(..open)?.rsplit(|ch| !word(ch)).next()
    };
    let mut handed_to = words(callback, error).filter_map(handed_to);
    imported(callback) || of_another_type || handed_to.any(imported) || takes_the_code(source)
}

/// Whether `source` does more with a member `code` than to compare it: `texts[error.code]`,
/// `error['code'] ?? 1`, `const { code } = error`, `(error: { code?: number }) => …`.
fn takes_the_code(source: &str) -> bool {
    words(source, "code").any(|at| {
        let word = at..at + "code".len();
        let before = source.get(..word.start).unwrap_or_default();
        let behind = source.get(word.end..).unwrap_or_default().trim_start();
        let plain = before.trim_end_matches(['\'', '"']);
        let member = before.ends_with('.') && !behind.starts_with('=') && !behind.starts_with("!=");
        let quoted = plain.len() < before.len() && plain.ends_with('[');
        let kind = behind.strip_prefix(':').map(str::trim_start);
        let typed = behind.starts_with("?:") || kind.is_some_and(|kind| kind.starts_with("number"));
        let braces = open_brackets(before).next().filter(|(_, ch)| *ch == '{');
        let named = braces.is_some_and(|(open, _)| typed || takes(source, open, word));
        (member || quoted || named) && is_code_offset(source, plain.len())
    })
}

/// Names of values that are options of a program.
const OPTIONS: &[&str] = &[
    "flag",
    "flags",
    "opt",
    "opts",
    "option",
    "options",
    "args",
    "arguments",
];

/// Whether the first word of a command says something to the shell only: no program has that name.
fn is_of_the_shell(word: &str) -> bool {
    const COMMANDS: &[&str] = &[
        ".", ":", "alias", "cd", "command", "declare", "exec", "exit", "export", "hash", "jobs",
        "let", "local", "read", "return", "set", "source", "trap", "type", "ulimit", "umask",
        "unset", "wait",
    ];
    // `LANG=C sort`
    word.contains('=') || COMMANDS.contains(&word)
}

/// Whether a program takes its next argument, which starts with `head`, for a command or for code,
/// so that it does no good to start it without a shell: `sh -c`, `node -e`, `ssh web1 ls`, `sed`.
fn hands_on_a_command(words: &[String], head: &str) -> bool {
    let name = |word: &str| word.rsplit('/').next().unwrap_or(word).to_owned();
    // The option that the value belongs to: `-c`, `--eval=`.
    let before = words.last().filter(|_| head.is_empty());
    let option = before.map_or(head, String::as_str).split('=').next();
    let option = option
        .filter(|word| word.starts_with('-'))
        .unwrap_or_default();
    // Such options may stand together: `-lane`.
    let short = |letters: &str| {
        !option.starts_with("--") && option.ends_with(|last| letters.contains(last))
    };
    words.iter().enumerate().any(|(at, word)| {
        let mut after = words.iter().skip(at + 1).map(String::as_str);
        match name(word).as_str() {
            "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" | "su" => {
                after.any(|word| word.starts_with('-') && word.ends_with('c'))
            }
            "node" | "bun" | "tsx" | "ts-node" | "mongosh" | "python" | "python3" | "perl"
            | "ruby" | "php" => {
                short("cepr") || ["--eval", "--print", "--require"].contains(&option)
            }
            // What they get is a program of their own, which can run others.
            "sed" | "awk" | "gawk" | "mawk" | "nawk" | "ed" | "ex" | "vi" | "vim" | "nvim"
            | "emacs" | "gdb" | "expect" | "make" | "psql" | "mysql" | "sqlite3" => true,
            // They give all they get to a shell, `ssh` to the one of the other machine.
            "watch" | "parallel" | "cmd" | "powershell" | "pwsh" | "eval" => true,
            // They start what they get.
            "env" | "sudo" | "xargs" | "nohup" | "nice" | "time" | "timeout" | "setsid" | "npx" => {
                after.all(|word| {
                    word.starts_with(|first: char| first == '-' || first.is_ascii_digit())
                        || word.contains('=')
                })
            }
            "git" => ["-c", "--upload-pack", "--receive-pack", "--exec"].contains(&option),
            "tar" => {
                let commands = [
                    "-I",
                    "--use-compress-program",
                    "--to-command",
                    "--checkpoint-action",
                ];
                commands.contains(&option)
            }
            "zip" => ["-TT", "--unzip-command"].contains(&option),
            "scp" | "rsync" => {
                head.contains(':') || short("eoS") || ["--rsh", "--rsync-path"].contains(&option)
            }
            "ssh" if option == "-o" => true,
            "ssh" => loop {
                let Some(word) = after.next() else {
                    break false;
                };
                let Some(option) = word.strip_prefix('-') else {
                    break true;
                };
                // These have a value of their own.
                if option.len() == 1 && "BbcDEeFIiJLlmOoPpQRSWw".contains(option) {
                    after.next();
                }
            },
            _ => false,
        }
    })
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
/// HTTP(S) URL, is selected from an array/object whose values are all literal HTTP(S) URLs, comes
/// from another file, or is a setting with such a default.
fn anchor_ssrf_to_trusted_url_base(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::Ssrf || source.contains("urlOnBaseHost(") {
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
        let base = trimmed_range(source, open + 1, arguments.get(1)?)?;
        if !trusted_http_base(source.get(base)?, source, 0) {
            continue;
        }
        candidates.push((call..open, assigned_identifier_before(source, call)));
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
    let mut changed = source.to_owned();
    changed.replace_range(selected, &format!("{ADDED}urlOnBaseHost"));
    let file = finding.sink.file.as_deref().unwrap_or(&finding.file);
    Some(with_helper(file, source, &changed, &[], URL_ON_BASE_HOST))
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
    // `process.env.API_URL || 'http://localhost:7003'`
    let either = expression.split_once("||");
    if let Some((setting, default)) = either.or_else(|| expression.split_once("??")) {
        return setting.starts_with("process.env.")
            && trusted_http_base(default, source, depth + 1);
    }
    let root_end = expression.find(['[', '.']).unwrap_or(expression.len());
    let root = expression[..root_end].trim();
    if !simple_identifier(root) {
        return false;
    }
    let mut imports = imports(source).into_iter();
    if imports.any(|import| import.module.starts_with('.') && import.names.contains(&root.into())) {
        return true;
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

pub(super) fn named_initializer<'a>(source: &'a str, name: &str) -> Option<&'a str> {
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

/// Whether the `callee` that follows `before` in its line belongs to the client of a package, one
/// that is imported or made by it: `axios.create()`. Also when the line does not tell the client.
fn is_of_a_package(source: &str, before: &str, callee: &str) -> bool {
    let word = |ch: char| ch.is_alphanumeric() || "_$".contains(ch);
    let of_node = |module: &str| ["http", "https"].contains(&module.trim_start_matches("node:"));
    let imports = super::code_style::imports(source);
    let imported = |name: &str| {
        let mut imports = imports.iter();
        let import = imports.find(|import| import.names.iter().any(|own| own == name));
        import.is_some_and(|import| !of_node(&import.module))
    };
    let client = match before.strip_suffix('.') {
        Some(client) => client.trim_end_matches(['?', '!']),
        // `const { get } = require('axios');`
        None => callee,
    };
    // `require('https').get(url)`.
    if let Some((_, module)) = client.rsplit_once("require(")
        && let Some((module, members)) = module.split_once(')')
        && members.chars().all(|ch| word(ch) || ch == '.')
    {
        return !of_node(module.trim_matches(['\'', '"']));
    }
    let client = client.rsplit(|ch| !word(ch)).next().unwrap_or_default();
    let made = ["const", "let", "var"]
        .iter()
        .find_map(|keyword| source.split_once(&format!("{keyword} {client} = ")));
    let maker = made.and_then(|(_, value)| value.split(['.', '(', ';', ' ', '\n']).next());
    client.is_empty() || imported(client) || maker.is_some_and(imported)
}

/// The arguments of the call that opens at `open`. A comma may stand behind the last one.
pub fn call_arguments(source: &str, open: usize) -> Option<Vec<Range<usize>>> {
    let inside = source.get(open + 1..matching_paren(source, open)?)?;
    let mut arguments = split_top_level_ranges(inside, ',')?
        .iter()
        .map(|argument| trimmed_range(source, open + 1, argument))
        .collect::<Option<Vec<_>>>()?;
    arguments.pop_if(|last| last.start >= last.end);
    Some(arguments)
}

/// Where a step of a finding stands in `source`, the text of `file`.
fn place_of(finding: &Finding, step: &TraceStep, file: &str, source: &str) -> Option<usize> {
    (step.file.as_deref().unwrap_or(&finding.file) == file)
        .then(|| line_col_offset(source, step.line, step.col))
        .flatten()
}

/// The value that the statement at `at` gives to `name`, which stands there. A parameter has none.
fn value_given_to<'a>(source: &'a str, at: usize, name: &str) -> Option<&'a str> {
    let (kind, value) = source.get(at + name.len()..)?.split_once('=')?;
    let kind = kind.trim();
    let typed = kind.starts_with(':') && !kind.contains([',', ')', ';', '\n']);
    let start = source.len() - value.len();
    ((kind.is_empty() || typed) && !value.starts_with(['=', '>']))
        .then(|| source.get(start..behind_statement(source, start)))
        .flatten()
}

/// Whether the request's value reaches the sink as it is, as a text or as the `URL` made of it.
/// Node's `http` and `axios.request()` also take an object with the parts of an address, which no
/// `new URL()` can read. A step in another file than `source`, the one of the sink, is looked at
/// there.
fn is_an_address(
    finding: &Finding,
    source: &str,
    argument: &str,
    read: &dyn Fn(&str) -> Option<String>,
) -> bool {
    let own = finding.sink.file.as_deref().unwrap_or(&finding.file);
    let has_an_object = |text: &str| text.replace("${", "").contains('{');
    !argument.starts_with('{')
        && finding.trace.iter().all(|step| {
            let note = step.note.as_str();
            if note.starts_with("read by ") || note.starts_with("through .") {
                return true;
            }
            let file = step.file.as_deref().unwrap_or(&finding.file);
            let other = (file != own).then(|| read(file).unwrap_or_default());
            let source = other.as_deref().unwrap_or(source);
            let Some(at) = place_of(finding, step, file, source) else {
                return false;
            };
            if let Some(name) = assigned_identifier(note) {
                return !value_given_to(source, at, name).is_some_and(has_an_object);
            }
            let called = |start: &str| {
                let name = note
                    .strip_prefix(start)?
                    .trim_matches('`')
                    .strip_suffix("()")?;
                let open = at + source.get(at..)?.find(&format!("{name}("))? + name.len();
                Some((name, open))
            };
            if let Some((_, open)) = called("passed to ") {
                let given = call_arguments(source, open).unwrap_or_default();
                let given = given.into_iter().filter_map(|range| source.get(range));
                let mut data =
                    given.filter(|text| !text.contains("=>") && !text.starts_with("function"));
                return !data.any(has_an_object);
            }
            let Some((name, open)) = called("through ") else {
                return false;
            };
            // Of the object that `url.parse()` gives, a part is an address again.
            let behind = matching_paren(source, open).and_then(|close| source.get(close + 1..));
            let before = source.get(..at).unwrap_or_default().trim_end();
            let part = behind.is_some_and(|text| text.starts_with('.'))
                || before
                    .strip_suffix('=')
                    .is_some_and(|text| text.trim_end().ends_with('}'));
            name == "new URL" || name == "String" || name.contains("codeURI") || part
        })
}

/// What the program itself puts before the address that a request gives, or in its place: the base
/// of `new URL(value, base)`, a default. It may be a service in a private network.
pub(super) fn base_of_the_program(
    finding: &Finding,
    text_of: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let sink_source = text_of(finding.sink.file.as_deref().unwrap_or(&finding.file))?;
    let base_in = |value: &str| base_in(value, finding, &sink_source);
    // What is read out of a URL is on no base: `new URL(req.url, base).searchParams.get('url')`.
    let read = finding
        .trace
        .iter()
        .rposition(|step| step.note.starts_with("read by "));
    let mut way = finding.trace.iter().skip(read.map_or(0, |at| at + 1));
    base_in(&finding.sink.arg).or_else(|| {
        way.find_map(|step| {
            let file = step.file.as_deref().unwrap_or(&finding.file);
            let source = text_of(file)?;
            let at = place_of(finding, step, file, &source)?;
            let Some(name) = assigned_identifier(&step.note) else {
                let open = at + source.get(at..)?.find('(')?;
                let behind = matching_paren(&source, open)? + 1;
                let member = |ch: char| ch.is_alphanumeric() || ch == '.';
                let members = source.get(behind..)?.find(|ch| !member(ch))?;
                return base_in(source.get(at..behind + members)?);
            };
            // It may get its base later: `if (target.startsWith('/')) target = new URL(target, API);`
            // What another function calls by the same name is another value.
            let (from, to) =
                super::plan::enclosing_function_block(&source, at).unwrap_or((0, source.len()));
            let places = source.match_indices(name).map(|(at, _)| at);
            let mut places = places.filter(|place| (from..to).contains(place));
            places.find_map(|at| {
                let whole = !source
                    .get(..at)?
                    .ends_with(|ch: char| ch.is_alphanumeric() || "_$.".contains(ch));
                whole
                    .then(|| value_given_to(&source, at, name))
                    .flatten()
                    .and_then(base_in)
            })
        })
    })
}

/// The base of the address that `value` makes, code on the way to the sink in `source`.
fn base_in(value: &str, finding: &Finding, source: &str) -> Option<String> {
    for (call, base) in [("URL(", 1), ("url.resolve(", 0)] {
        for (at, _) in value.match_indices(call) {
            let open = at + call.len() - 1;
            let arguments = call_arguments(value, open).unwrap_or_default();
            let behind = matching_paren(value, open).and_then(|close| value.get(close + 1..));
            // `.pathname` and the like are no address any more.
            let part = behind.is_some_and(|text| {
                text.starts_with('.') && !text.starts_with(".href") && !text.starts_with(".to")
            });
            if let [_, _] = arguments.as_slice()
                && !part
            {
                return Some(value.get(arguments.get(base)?.clone())?.to_owned());
            }
        }
    }
    // `req.query.url || API`
    let request = format!("{}.", finding.source.expr.split('.').next()?);
    let either = value.replace("??", "||");
    let defaults = either.split("||").skip(1);
    let mut defaults = defaults.map(|text| leading_expression(text).trim());
    let own = defaults.find(|text| {
        let value = named_initializer(source, text).unwrap_or(text);
        let literal = value.trim_matches(['\'', '"', '`']);
        let host = literal.split('/').nth(2).unwrap_or_default();
        let on_the_internet = host.rsplit_once('.').is_some_and(|(_, zone)| {
            zone.chars().all(char::is_alphabetic) && !["local", "internal"].contains(&zone)
        });
        // `(req.query || {}).url` and `url || '/'`: nothing to ask, and no address.
        let words = literal != value && !literal.contains("://") && !literal.contains("${");
        let none = words
            || literal.is_empty()
            || ["null", "undefined"].contains(&literal)
            || value.starts_with(['{', '[']);
        !none && !text.starts_with(&request) && !(literal != value && on_the_internet)
    });
    own.map(str::to_owned)
}

/// The expression that `text` begins with: up to a `,`, `;`, `?` or `:` outside of brackets and
/// quotes, or to the bracket that closes what stands around it.
pub(super) fn leading_expression(text: &str) -> &str {
    let (mut depth, mut quote, mut escaped) = (0usize, None, false);
    for (at, byte) in text.bytes().enumerate() {
        if let Some(open) = quote {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                _ if byte == open => quote = None,
                _ => {}
            }
            continue;
        }
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' | b',' | b';' | b'?' | b':' if depth == 0 => {
                return text.get(..at).unwrap_or(text);
            }
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
    }
    text
}

/// Attach a guarded DNS lookup to an existing Node core `http(s).get/request` call. The operator
/// preserves the URL, callback and literal request options, and declines the overloaded
/// options-only form or dynamically assembled option objects rather than guessing their shape. It
/// also declines the client of a package: that one may follow a redirect to an address, for which
/// no lookup is made.
fn pin_node_request_socket_lookup(
    finding: &Finding,
    source: &str,
    read: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    if finding.class != VulnClass::Ssrf {
        return None;
    }
    let callee = sink_callee(finding);
    if !matches!(callee.as_str(), "get" | "request") {
        return None;
    }
    let line_range = line_range(source, finding.sink.line as usize)?;
    let line = source.get(line_range.clone())?;
    let call = find_word(line, &callee)?;
    if is_of_a_package(source, line.get(..call)?.trim_end(), &callee) {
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
    let arguments = call_arguments(source, global_open)?;
    let first = arguments.first()?.clone();
    let raw = source.get(first.clone())?;
    if !is_an_address(finding, source, raw, read) {
        return None;
    }

    let mut edits = vec![(first.clone(), format!("{ADDED}publicUrl({raw})"))];
    let lookup = format!("lookup: {ADDED}publicLookup");
    match arguments.as_slice() {
        [_] => edits.push((first.end..first.end, format!(", {{ {lookup} }}"))),
        [_, second] => {
            let value = source.get(second.clone())?;
            if value.starts_with('{') {
                if contains_identifier_token(value, "lookup") {
                    return None;
                }
                edits.push(object_tail_insertion(source, second, &lookup)?);
            } else if callback_expression(value) {
                edits.push((second.start..second.start, format!("{{ {lookup} }}, ")));
            } else {
                return None;
            }
        }
        [_, second, _] => {
            let value = source.get(second.clone())?;
            if !value.starts_with('{') || contains_identifier_token(value, "lookup") {
                return None;
            }
            edits.push(object_tail_insertion(source, second, &lookup)?);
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
    let modules = ["dns", "net"];
    Some(with_helper(file, source, &changed, &modules, PUBLIC_LOOKUP))
}

/// Pin Axios to guarded Node HTTP(S) agents. `proxy: false` is part of the security boundary: an
/// ambient proxy would otherwise resolve and connect outside these agents. Axios' redirect layer
/// carries the selected agent into each redirected request, so the lookup is repeated per hop.
fn pin_axios_socket_lookup(
    finding: &Finding,
    source: &str,
    read: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    if finding.class != VulnClass::Ssrf {
        return None;
    }
    let callee = sink_callee(finding);
    if !matches!(callee.as_str(), "get" | "head" | "request") {
        return None;
    }
    let line_range = line_range(source, finding.sink.line as usize)?;
    let line = source.get(line_range.clone())?;
    // The whole route may stand in this line: `app.get('/', (req) => axios.get(req.query.url))`.
    let call = find_word(line, &format!("axios.{callee}"))? + "axios.".len();
    let open = call + callee.len() + line.get(call + callee.len()..)?.find('(')?;
    if !line.get(call + callee.len()..open)?.trim().is_empty() {
        return None;
    }
    let global_open = line_range.start + open;
    if !super::sink_binding::is_code_offset(source, line_range.start + call) {
        return None;
    }
    let arguments = call_arguments(source, global_open)?;
    let first = arguments.first()?.clone();
    let raw = source.get(first.clone())?;
    if raw.starts_with('{') || callee == "request" && !is_an_address(finding, source, raw, read) {
        return None;
    }
    let agents =
        format!("httpAgent: {ADDED}httpAgent, httpsAgent: {ADDED}httpsAgent, proxy: false");
    // Its older versions take no URL, and its types say so.
    let mut edits = vec![(first.clone(), format!("{ADDED}publicUrl({raw}).href"))];
    match arguments.as_slice() {
        [_] => edits.push((first.end..first.end, format!(", {{ {agents} }}"))),
        [_, second] => {
            let value = source.get(second.clone())?;
            if !value.starts_with('{')
                || ["httpAgent", "httpsAgent", "proxy", "lookup"]
                    .iter()
                    .any(|name| contains_identifier_token(value, name))
            {
                return None;
            }
            edits.push(object_tail_insertion(source, second, &agents)?);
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
    let helper = format!("{PUBLIC_LOOKUP}\n\n{PUBLIC_AGENTS}");
    let modules = ["dns", "http", "https", "net"];
    Some(with_helper(file, source, &changed, &modules, &helper))
}

pub(super) fn object_tail_insertion(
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

const URL_ON_BASE_HOST: &str = r"// Like `new URL(value, base)`, but on the host of `base`, whatever host `value` names.
function __jss_urlOnBaseHost(value«: unknown», base«: string») {
  const { pathname, search } = new URL(String(value), base);
  const url = new URL(base);
  url.pathname = pathname;
  url.search = search;
  return url;
}";

/// Refuses every address that is not on the internet, for the socket itself: a name may lead to
/// another address the next time it is asked for.
pub(super) const PUBLIC_LOOKUP: &str = r"// Addresses that are not on the internet: this machine, private networks, reserved ranges.
const __jss_blockedAddresses = new __jss_net.BlockList();
for (const range of [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
  '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
  '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
  '::/128', '::1/128', '64:ff9b::/96', '100::/64', '2001::/32', '2001:db8::/32', '2002::/16',
  'fc00::/7', 'fe80::/10', 'ff00::/8',
]) {
  const [address, prefix] = range.split('/');
  __jss_blockedAddresses.addSubnet(address, Number(prefix), address.includes(':') ? 'ipv6' : 'ipv4');
}

// The IPv4 address that an IPv6 address stands for, else the address itself.
function __jss_plainAddress(address«: string») {
  const dotted = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
  if (dotted) return dotted[1];
  const hexadecimal = /^(?:::ffff:|(?:0*:){5}ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(address);
  if (!hexadecimal) return address;
  const high = parseInt(hexadecimal[1], 16);
  const low = parseInt(hexadecimal[2], 16);
  return [high >> 8, high & 255, low >> 8, low & 255].join('.');
}

function __jss_isPublic(address«: string») {
  const plain = __jss_plainAddress(address);
  const family = __jss_net.isIP(plain);
  return family !== 0 && !__jss_blockedAddresses.check(plain, family === 6 ? 'ipv6' : 'ipv4');
}

// Like dns.lookup, with an error for a name that has an address which is not public.
function __jss_publicLookup(hostname«: string», options«: any», callback«: any») {
  const wanted = typeof options === 'number' ? { family: options } : options || {};
  const all = { ...wanted, all: true, verbatim: true };
  __jss_dns.lookup(hostname, all, (error, addresses«: __jss_dns.LookupAddress[]») => {
    if (error) return callback(error);
    const blocked = !addresses.length || addresses.some(({ address }) => !__jss_isPublic(address));
    if (blocked) return callback(new Error('blocked address'));
    if (wanted.all) return callback(null, addresses);
    const selected = addresses.find(({ family }) => family === 4) || addresses[0];
    callback(null, selected.address, selected.family);
  });
}

// The URL, unless it names an address that is not public.
function __jss_publicUrl(raw«: any») {
  const target = new URL(String(raw));
  if (!['http:', 'https:'].includes(target.protocol) || target.username || target.password) {
    throw new TypeError('blocked URL');
  }
  const literal = target.hostname.replace(/^\[|\]$/g, '');
  if (__jss_net.isIP(literal) && !__jss_isPublic(literal)) throw new TypeError('blocked address');
  return target;
}";

const PUBLIC_AGENTS: &str = r"// Connects only to public addresses. No lookup is made for an address, and a redirect may name one.
function __jss_publicAgent(Agent«: any») {
  const agent = new Agent({ lookup: __jss_publicLookup });
  const connect = agent.createConnection;
  agent.createConnection = (options«: any», callback«: any») => {
    const host = String(options.host).replace(/^\[|\]$/g, '');
    if (__jss_net.isIP(host) && !__jss_isPublic(host)) return callback(new Error('blocked address'));
    return connect.call(agent, options, callback);
  };
  return agent;
}

const __jss_httpAgent = __jss_publicAgent(__jss_http.Agent);
const __jss_httpsAgent = __jss_publicAgent(__jss_https.Agent);";

/// Replace a raw global fetch with a socket-pinned HTTP(S) implementation. The emitted helper is
/// compiled code owned by JSSpector, not recipe text. It validates literal and DNS addresses,
/// normalizes IPv4-mapped IPv6, reuses the checked lookup for the actual socket, and revalidates
/// every redirect while returning a native Response-compatible value, its body decoded from the
/// response's `Content-Encoding` as fetch would.
fn pin_ssrf_socket_lookup(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::Ssrf
        || sink_callee(finding) != "fetch"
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
    let mut changed_line = line.to_owned();
    changed_line.replace_range(fetch_at..fetch_at + 5, &format!("{ADDED}publicFetch"));
    let mut changed = source.to_owned();
    changed.replace_range(line_at, &changed_line);
    let helper = format!("{PUBLIC_LOOKUP}\n\n{PUBLIC_FETCH}");
    let modules = ["dns", "http", "https", "net", "zlib"];
    Some(with_helper(file, source, &changed, &modules, &helper))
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
    if finding.class != VulnClass::Ssrf || sink_callee(finding) != "fetch" {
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
    let hosts = hosts.iter().map(|host| literal(host));
    let hosts = hosts.collect::<Vec<_>>().join(", ");
    let helper = format!("const {ADDED}allowedHosts = new Set([{hosts}]);\n\n{ALLOWED_FETCH}");
    let mut changed_line = line.to_owned();
    changed_line.replace_range(fetch_at..fetch_at + 5, &format!("{ADDED}allowedFetch"));
    let mut changed = source.to_owned();
    changed.replace_range(at, &changed_line);
    let file = finding.sink.file.as_deref().unwrap_or(&finding.file);
    Some(with_helper(file, source, &changed, &[], &helper))
}

const ALLOWED_FETCH: &str = r"// Like fetch, for these hosts only. A redirect is checked like the first URL.
async function __jss_allowedFetch(raw«: any», init«: any» = {}, redirects = 0)«: Promise<Response>» {
  if (redirects > 5) throw new Error('too many redirects');
  const target = new URL(String(raw));
  const { protocol, username, password, port, hostname } = target;
  const plain = protocol === 'https:' && !username && !password && !port;
  if (!plain || !__jss_allowedHosts.has(hostname)) throw new Error('blocked target');
  const response = await fetch(target, { ...init, redirect: 'manual' });
  if (response.status < 300 || response.status >= 400) return response;
  const location = response.headers.get('location');
  if (!location) throw new Error('redirect without location');
  return __jss_allowedFetch(new URL(location, target), init, redirects + 1);
}";

const PUBLIC_FETCH: &str = r"function __jss_responseHeaders(rawHeaders«: string[]») {
  const headers = new Headers();
  for (let index = 0; index < rawHeaders.length; index += 2) {
    headers.append(rawHeaders[index], rawHeaders[index + 1]);
  }
  return headers;
}

// Decodes the body as fetch does: codings in reverse order, an unknown one leaves the body as sent.
function __jss_decodedBody(body«: any», header«: any») {
  if (!body.length) return body;
  const codings = String(header || '').toLowerCase().split(',').map((value) => value.trim());
  const flush = { finishFlush: __jss_zlib.constants.Z_SYNC_FLUSH };
  let decoded = body;
  for (const coding of codings.filter(Boolean).reverse()) {
    if (coding === 'gzip' || coding === 'x-gzip') {
      decoded = __jss_zlib.gunzipSync(decoded, flush);
    } else if (coding === 'deflate') {
      const inflate = (decoded[0] & 0x0f) === 0x08 ? __jss_zlib.inflateSync : __jss_zlib.inflateRawSync;
      decoded = inflate(decoded, flush);
    } else if (coding === 'br') {
      const operation = { finishFlush: __jss_zlib.constants.BROTLI_OPERATION_FLUSH };
      decoded = __jss_zlib.brotliDecompressSync(decoded, operation);
    } else if (coding === 'zstd' && typeof __jss_zlib.zstdDecompressSync === 'function') {
      decoded = __jss_zlib.zstdDecompressSync(decoded);
    } else {
      return body;
    }
  }
  return decoded;
}

function __jss_abortReason(signal«: AbortSignal») {
  return signal.reason || new DOMException('This operation was aborted', 'AbortError');
}

// Like fetch, for public addresses only. A redirect is checked like the first URL.
async function __jss_publicFetch(raw«: any», init«: any» = {}, redirects = 0, prepared«?: Request»)«: Promise<Response>» {
  if (redirects > 20) throw new TypeError('redirect count exceeded');
  const input = prepared || new Request(raw, init);
  const target = __jss_publicUrl(input.url);
  if (input.signal.aborted) throw __jss_abortReason(input.signal);
  const method = input.method.toUpperCase();
  const hasBody = input.body && !['GET', 'HEAD'].includes(method);
  const body = hasBody ? Buffer.from(await input.arrayBuffer()) : null;
  const headers = Object.fromEntries(input.headers.entries());
  delete headers.host;
  const transport = target.protocol === 'https:' ? __jss_https : __jss_http;
  return new Promise((resolve, reject) => {
    let settled = false;
    const cleanup = () => input.signal.removeEventListener('abort', abort);
    const fail = (error«: unknown») => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(error);
    };
    const options = { method, headers, lookup: __jss_publicLookup };
    const outbound = transport.request(target, options, (upstream) => {
      const status = upstream.statusCode || 0;
      const location = upstream.headers.location;
      if (status >= 300 && status < 400 && location) {
        if (input.redirect === 'error') {
          upstream.resume();
          fail(new TypeError('redirect mode is set to error'));
          return;
        }
        if (input.redirect === 'follow') {
          upstream.resume();
          const moved = [301, 302].includes(status) && method === 'POST';
          const toGet = moved || (status === 303 && method !== 'HEAD');
          const nextHeaders = new Headers(input.headers);
          if (toGet) {
            for (const name of ['encoding', 'language', 'length', 'location', 'type']) {
              nextHeaders.delete(`content-${name}`);
            }
          }
          const nextTarget = new URL(location, target);
          if (nextTarget.origin !== target.origin) {
            for (const name of ['authorization', 'cookie', 'proxy-authorization']) {
              nextHeaders.delete(name);
            }
          }
          const next = new Request(nextTarget, {
            method: toGet ? 'GET' : method,
            headers: nextHeaders,
            body: toGet ? null : body,
            redirect: input.redirect,
            signal: input.signal,
          });
          settled = true;
          cleanup();
          __jss_publicFetch(nextTarget, {}, redirects + 1, next).then(resolve, reject);
          return;
        }
      }
      const chunks«: Buffer[]» = [];
      upstream.on('data', (chunk) => chunks.push(chunk));
      upstream.on('error', fail);
      upstream.on('end', () => {
        if (settled) return;
        const hasNoBody = method === 'HEAD' || [101, 204, 205, 304].includes(status);
        let payload = null;
        if (!hasNoBody) {
          try {
            const coding = upstream.headers['content-encoding'];
            payload = __jss_decodedBody(Buffer.concat(chunks), coding);
          } catch (error) {
            fail(error);
            return;
          }
        }
        settled = true;
        cleanup();
        const response = new Response(payload, {
          status,
          statusText: upstream.statusMessage || '',
          headers: __jss_responseHeaders(upstream.rawHeaders),
        });
        Object.defineProperties(response, {
          url: { value: target.href },
          redirected: { value: redirects > 0 },
        });
        resolve(response);
      });
    });
    const abort = () => outbound.destroy(__jss_abortReason(input.signal));
    input.signal.addEventListener('abort', abort, { once: true });
    outbound.on('error', fail);
    if (body) outbound.write(body);
    outbound.end();
  });
}";

/// Make text of what a request gives to the filter of a document database: `{ email }` becomes
/// `{ email: String(email) }`, and an object, which could hold the operators of a query, matches
/// nothing. All values of the filter that come from the same place are changed, not only the
/// attacked one: the others hold operators just as well. Contract changes (a number that no schema
/// converts back) are rejected by the mandatory benign control rather than trusted from the recipe.
/// `source` is the file of the query, which may be another one than that of the request.
fn coerce_nosql_filter_leaf_to_string(finding: &Finding, source: &str) -> Option<String> {
    if finding.class != VulnClass::NosqlInjection {
        return None;
    }
    let filter = filter_of_the_sink(finding, source)?;
    let given = request_names(finding, source);
    // What the request itself is called says something in its own file only.
    let holder = finding.source.expr.trim();
    let holder = if sink_file(finding) == finding.file {
        holder
    } else {
        ""
    };
    let mut values = Vec::new();
    if sink_callee(finding).starts_with("findById") {
        values.push((filter, None));
    } else {
        filter_values(source, filter, 0, &mut values)?;
    }
    values.retain(|(value, _)| {
        let text = source.get(value.clone()).unwrap_or_default();
        root_of_a_value(text)
            .is_some_and(|root| given.names.contains(root) || is_member_of(text, holder))
    });
    let attacked = |(value, _): &(Range<usize>, Option<String>)| {
        let text = source.get(value.clone()).unwrap_or_default();
        match &given.last {
            Some(last) => root_of_a_value(text) == Some(last.as_str()),
            None => is_member_of(text, holder),
        }
    };
    if !values.iter().any(attacked) {
        return None;
    }
    let mut changed = source.to_owned();
    for (value, key) in values.into_iter().rev() {
        let text = source.get(value.clone())?;
        let key = key.map(|key| format!("{key}: ")).unwrap_or_default();
        changed.replace_range(value, &format!("{key}String({})", without_a_cast(text)));
    }
    Some(changed)
}

/// Where the call of the sink has its first argument, the filter.
fn filter_of_the_sink(finding: &Finding, source: &str) -> Option<Range<usize>> {
    let at = line_col_offset(source, finding.sink.line, finding.sink.col)?;
    let callee = sink_callee(finding);
    let name = words(source.get(at..)?, &callee).find(|name| {
        source
            .get(at + name + callee.len()..)
            .is_some_and(|rest| rest.starts_with('('))
    })?;
    call_arguments(source, at + name + callee.len())?
        .into_iter()
        .next()
}

/// The values of the filter that stands at `filter`, each with the key that its short form leaves
/// out: `{ email }`. Those behind an operator that joins whole filters are among them. `None` where
/// a comment could hide a bracket, and for what is no filter that is written here.
fn filter_values(
    source: &str,
    filter: Range<usize>,
    depth: usize,
    found: &mut Vec<(Range<usize>, Option<String>)>,
) -> Option<()> {
    let text = source.get(filter.clone())?;
    let inside = text.strip_prefix('{')?.strip_suffix('}')?;
    if depth > 3 || inside.contains("//") || inside.contains("/*") {
        return None;
    }
    // A comma may stand behind the last one.
    let empty = |text: &str, part: &Range<usize>| text[part.clone()].trim().is_empty();
    for member in split_top_level_ranges(inside, ',')? {
        if empty(inside, &member) {
            continue;
        }
        let member = trimmed_range(source, filter.start + 1, &member)?;
        let text = source.get(member.clone())?;
        if simple_identifier(text) {
            found.push((member, Some(text.to_owned())));
            continue;
        }
        let Some((key, _)) = text.split_once(':') else {
            continue;
        };
        let (start, key) = (member.start + key.len() + 1, key.trim());
        let value = trimmed_range(source, start, &(0..member.end - start))?;
        match key.trim_matches(['\'', '"']) {
            "$or" | "$and" | "$nor" => {
                let list = source.get(value.clone())?;
                let Some(filters) = list.strip_prefix('[').and_then(|it| it.strip_suffix(']'))
                else {
                    continue;
                };
                for one in split_top_level_ranges(filters, ',')? {
                    if !empty(filters, &one) {
                        let one = trimmed_range(source, value.start + 1, &one)?;
                        filter_values(source, one, depth + 1, found)?;
                    }
                }
            }
            _ if !key.starts_with('[') => found.push((value, None)),
            _ => {}
        }
    }
    Some(())
}

/// The variables of this file that hold something of the request.
struct RequestNames {
    names: std::collections::BTreeSet<String>,
    /// The one that the attacked value was put into last.
    last: Option<String>,
}

fn request_names(finding: &Finding, source: &str) -> RequestNames {
    let mut found = RequestNames {
        names: std::collections::BTreeSet::new(),
        last: None,
    };
    for step in &finding.trace {
        let Some(name) = assigned_identifier(&step.note) else {
            continue;
        };
        let Some(at) = place_of(finding, step, sink_file(finding), source) else {
            continue;
        };
        found.names.extend(taken_with(source, at));
        found.names.insert(name.to_owned());
        found.last = Some(name.to_owned());
    }
    found
}

/// The names that `const { email, password: secret } = ..` takes out of one object, of which one
/// stands at `at`.
fn taken_with(source: &str, at: usize) -> Vec<String> {
    let mut depth = 0_usize;
    let open = source
        .get(..at)
        .unwrap_or_default()
        .char_indices()
        .rev()
        .find(|(_, ch)| match ch {
            '}' | ')' | ']' => {
                depth += 1;
                false
            }
            '{' | '(' | '[' if depth == 0 => true,
            '{' | '(' | '[' => {
                depth -= 1;
                false
            }
            ';' => true,
            _ => false,
        });
    let Some((open, '{')) = open else {
        return Vec::new();
    };
    let Some(close) = matching_brace(source, open) else {
        return Vec::new();
    };
    let declares = source.get(..open).unwrap_or_default().trim_end();
    let after = source.get(close + 1..).unwrap_or_default().trim_start();
    // A parameter that is taken apart may have a type, and others behind it.
    let given = after.starts_with(['=', ':', ',', ')']);
    if !(given
        && ["const", "let", "var", "("]
            .iter()
            .any(|word| declares.ends_with(word)))
    {
        return Vec::new();
    }
    let members = split_top_level(source.get(open + 1..close).unwrap_or_default(), ',');
    let members = members.unwrap_or_default().into_iter();
    let local = members.filter_map(|member| {
        let member = member.split('=').next()?.trim().to_owned();
        let name = member.rsplit(':').next()?.trim();
        (simple_identifier(name) && !member.starts_with("...")).then(|| name.to_owned())
    });
    local.collect()
}

/// `email` for `email`, `email as string` and `email!`, `body` for `body.email` and `body?.email`.
/// Not for a value that is computed: a call would fail for an object by itself.
fn root_of_a_value(text: &str) -> Option<&str> {
    let text = without_a_cast(text);
    let mut parts = text.split('.').map(|part| part.trim_end_matches('?'));
    let root = parts.next().filter(|root| simple_identifier(root))?;
    parts.all(simple_identifier).then_some(root)
}

fn without_a_cast(text: &str) -> &str {
    let text = text.strip_suffix(" as string").unwrap_or(text).trim_end();
    text.strip_suffix('!').unwrap_or(text)
}

/// Whether `text` is a member of `holder`: `req.body.email` of `req.body`.
fn is_member_of(text: &str, holder: &str) -> bool {
    let text = without_a_cast(text);
    let rest = text.strip_prefix(holder).filter(|_| !holder.is_empty());
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '?']))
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
    let mut changed_line = line.to_owned();
    changed_line.replace_range(
        expression_range,
        &format!("{ADDED}plainValue({expression})"),
    );
    let mut changed = source.to_owned();
    changed.replace_range(sink_line, &changed_line);
    Some(with_helper(
        &finding.file,
        source,
        &changed,
        &[],
        PLAIN_VALUE,
    ))
}

const PLAIN_VALUE: &str = r"// Throws for an object: it could hold the operators of a query.
function __jss_plainValue«<T>»(value«: T») {
  if (value !== null && typeof value === 'object') throw new Error('invalid scalar');
  return value;
}";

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

/// The request member that the code reads at the finding's source. The engine names only its
/// collection: `req.query` for `req.query.file`.
fn request_member(finding: &Finding, source: &str) -> String {
    let collection = finding.source.expr.trim();
    let member = line_col_offset(source, finding.source.line, finding.source.col).and_then(|at| {
        let read = source.get(at..)?;
        let end = read.find(|ch: char| !ch.is_ascii_alphanumeric() && !"_$.".contains(ch));
        let (member, rest) = read.split_at(end.unwrap_or(read.len()));
        let leaf = member.strip_prefix(collection)?.starts_with('.');
        (leaf && direct_request_leaf_expression(member) && !rest.starts_with(['(', '[']))
            .then(|| member.to_owned())
    });
    member.unwrap_or_else(|| collection.to_owned())
}

/// The code that stands for one member of the request.
struct Requested {
    code: String,
    /// The line that uses it.
    line: u32,
    /// The program's own value for a request without one.
    default: Option<String>,
}

impl Requested {
    /// The member itself.
    fn member(finding: &Finding, source: &str) -> Self {
        Self {
            code: request_member(finding, source),
            line: finding.source.line,
            default: None,
        }
    }
}

/// The constant that holds one member of the request:
/// `const file = req.query.file || 'a.txt'` or `const { file } = req.query`.
fn request_constant(finding: &Finding, source: &str) -> Option<Requested> {
    let [assigned, used, ..] = finding.trace.as_slice() else {
        return None;
    };
    let name = assigned_identifier(&assigned.note)?;
    let statement = whole_line(source, finding.source.line)?.1;
    let (target, value) = statement.strip_prefix("const ")?.split_once(" = ")?;
    let value = value.trim_end_matches(" as string");
    let picked = target.strip_prefix('{').and_then(|it| it.strip_suffix('}'));
    let (member, default) = match picked {
        Some(names) if names.split(',').any(|it| it.trim() == name) => {
            (format!("{value}.{name}"), None)
        }
        None if target == name => {
            let (member, default) = with_default(value);
            (member.to_owned(), default)
        }
        _ => return None,
    };
    direct_request_leaf_expression(&member).then(|| Requested {
        code: name.to_owned(),
        line: used.line,
        default,
    })
}

/// The statement on a line of its own, without its semicolon, and the place of the line. None where
/// it goes on below.
fn whole_line(source: &str, number: u32) -> Option<(Range<usize>, &str)> {
    let line = line_range(source, number as usize)?;
    let text = source.get(line.clone())?.trim();
    if let Some(statement) = text.strip_suffix(';') {
        return Some((line, statement));
    }
    let mut below = source.get(line.end..)?.trim_start();
    loop {
        below = if below.starts_with("//") {
            below.split_once('\n').map_or("", |it| it.1).trim_start()
        } else if below.starts_with("/*") {
            below.split_once("*/").map_or("", |it| it.1).trim_start()
        } else {
            break;
        };
    }
    let word = |ch: char| ch.is_alphanumeric() || "_$".contains(ch);
    let first = below.split(|ch| !word(ch)).next().unwrap_or_default();
    let ends = below.is_empty() || !first.is_empty() || below.starts_with(['}', ';', '\'', '"']);
    (ends && !["as", "in", "instanceof", "satisfies"].contains(&first)).then_some((line, text))
}

/// The two parts of `member || 'a.txt'`. The second is the program's own value for a request
/// without one.
fn with_default(code: &str) -> (&str, Option<String>) {
    let fixed = |value: &str| {
        let number = value.parse::<f64>().is_ok().then(|| value.to_owned());
        number.or_else(|| parse_js_string(value))
    };
    let parts = ["||", "??"].into_iter().find_map(|either| {
        let (value, other) = code.split_once(either)?;
        Some((value.trim(), Some(fixed(other.trim())?)))
    });
    parts.unwrap_or((code, None))
}

/// `code` of `String(code)`.
fn inside_string(code: &str) -> &str {
    let inside = code.strip_prefix("String(");
    let inside = inside.and_then(|value| value.strip_suffix(')'));
    inside.unwrap_or(code).trim()
}

/// Whether `code` gives the request's `member`, or a fixed value for a request without it, also
/// inside of `String(...)`.
fn gives_member(code: &str, member: &str) -> bool {
    with_default(inside_string(code)).0 == member
}

/// A part of a text that the program puts together.
enum Piece {
    Text(String),
    Code(String),
}

/// The parts of a template or of a sum (`'wc -c ' + file`) in their order, where they are certain.
fn pieces(text: &str) -> Option<Vec<Piece>> {
    let text = text.trim();
    let mut pieces = Vec::new();
    let Some(mut rest) = text.strip_prefix('`').and_then(|it| it.strip_suffix('`')) else {
        for part in split_top_level(text, '+')? {
            let part = part.trim();
            let alone = part.strip_prefix('(').and_then(|it| it.strip_suffix(')'));
            if let Some(fixed) = parse_js_string(part) {
                pieces.push(Piece::Text(fixed));
            } else if alone.is_none() && part.contains(['|', '?', '&']) {
                return None; // `'a' + b || 'c'` is `('a' + b) || 'c'`.
            } else {
                pieces.push(Piece::Code(alone.unwrap_or(part).trim().to_owned()));
            }
        }
        return Some(pieces);
    };
    while let Some((before, after)) = rest.split_once("${") {
        let end = matching_template_expression(after, 0)?;
        pieces.push(Piece::Text(before.to_owned()));
        pieces.push(Piece::Code(after.get(..end)?.trim().to_owned()));
        rest = after.get(end + 1..)?;
    }
    pieces.push(Piece::Text(rest.to_owned()));
    let plain =
        |piece: &Piece| !matches!(piece, Piece::Text(text) if text.contains(['`', '\\', '$']));
    pieces.iter().all(plain).then_some(pieces)
}

/// The variable that holds the command of a call.
struct Held {
    line: Range<usize>,
    command: String,
    /// How often it is used until another one of the same name.
    uses: usize,
}

/// The command that the variable `name` holds, as `const command = 'wc -c ' + req.query.file`
/// says on a line of its own in the flow of the finding.
fn held_command(finding: &Finding, source: &str, name: &str) -> Option<Held> {
    let mut steps = finding.trace.iter();
    let step = steps.find(|step| {
        assigned_identifier(&step.note) == Some(name)
            && (step.file.as_deref()).is_none_or(|file| file == finding.file)
    })?;
    let (line, statement) = whole_line(source, step.line)?;
    let (kind, value) = statement.split_once(' ')?;
    let command = value.strip_prefix(name)?.strip_prefix(" = ")?;
    let below = source.get(line.end..)?;
    let declared = |kind: &&str| below.find(&format!("{kind} {name} ="));
    let next = ["const", "let", "var"].iter().filter_map(declared).min();
    let uses = words(below.get(..next.unwrap_or(below.len()))?, name).count();
    // Another one may get a new value on the way to the call.
    let kept = kind == "const" || (uses == 1 && matches!(kind, "let" | "var"));
    kept.then(|| Held {
        line,
        command: command.to_owned(),
        uses,
    })
}

/// The text of a command before and after the one value in it, which gives the request's `member`,
/// and the code of that value between them. A command with the grammar of a shell has none.
fn around_member(command: &str, member: &str) -> Option<(String, String, String)> {
    let (mut before, mut value, mut after) = (String::new(), None, String::new());
    for piece in pieces(command)? {
        match piece {
            Piece::Text(text) if value.is_none() => before.push_str(&text),
            Piece::Text(text) => after.push_str(&text),
            Piece::Code(code) if value.is_none() && gives_member(&code, member) => {
                value = Some(code);
            }
            Piece::Code(_) => return None,
        }
    }
    let shell = |text: &str| text.contains(['|', ';', '&', '>', '<', '\n', '\r']);
    (!shell(&before) && !shell(&after)).then_some((before, value?, after))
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

fn path_flow_is_structurally_linked(finding: &Finding, line: u32) -> bool {
    let sink_file = finding.sink.file.as_deref().unwrap_or(&finding.file);
    if sink_file == finding.file && finding.sink.line == line {
        return true;
    }
    finding.trace.iter().any(|step| {
        step.line == line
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
    words(haystack, needle).next()
}

/// The places where `needle` stands as a word of its own.
pub(super) fn words<'a>(haystack: &'a str, needle: &'a str) -> impl Iterator<Item = usize> + 'a {
    haystack
        .match_indices(needle)
        .filter_map(|(index, needle)| {
            let before = index
                .checked_sub(1)
                .and_then(|at| haystack.as_bytes().get(at));
            let after = haystack.as_bytes().get(index + needle.len());
            let boundary = |byte: Option<&u8>| {
                byte.is_none_or(|byte| {
                    !byte.is_ascii_alphanumeric() && !matches!(byte, b'_' | b'$')
                })
            };
            (boundary(before) && boundary(after)).then_some(index)
        })
}

/// Whether a statement of `source` imports the whole built-in `module` under its own name.
fn has_module_namespace(source: &str, module: &str) -> bool {
    source.lines().any(|line| {
        let statement = line.trim().trim_end_matches(';').trim_end();
        [module.to_owned(), format!("node:{module}")]
            .iter()
            .any(|from| {
                let (single, double) = (format!("'{from}'"), format!("\"{from}\""));
                [single, double].iter().any(|from| {
                    [
                        format!("const {module} = require({from})"),
                        format!("let {module} = require({from})"),
                        format!("var {module} = require({from})"),
                        format!("import {module} from {from}"),
                        format!("import * as {module} from {from}"),
                    ]
                    .iter()
                    .any(|candidate| statement == candidate)
                })
            })
    })
}

/// The one `path.join(folder, ..., value)` of the line whose value gives the request's member and
/// whose other parts are fixed: its place, the code of the folder and the code of the value.
fn path_call_with_request(
    source: &str,
    line: &str,
    expression: &str,
) -> Option<(Range<usize>, String, String)> {
    let mut matches = Vec::new();
    for callee in ["path.join", "path.resolve"] {
        let mut offset = 0;
        while let Some(relative) = find_word(line.get(offset..)?, callee) {
            let start = offset + relative;
            let open = start + callee.len() + line.get(start + callee.len()..)?.find('(')?;
            let close = matching_paren(line, open)?;
            let arguments = split_top_level(line.get(open + 1..close)?, ',')?;
            let arguments = arguments.iter().map(|it| it.trim()).collect::<Vec<_>>();
            if let [fixed @ .., value] = arguments.as_slice()
                && let [root, parts @ ..] = fixed
                && gives_member(value, expression)
                && trusted_path_root(source, root)
                && parts.iter().all(|part| js_string_literal(part))
            {
                // `path.resolve('public', name)` gives a whole path, as `sendFile` wants it.
                let resolved = callee == "path.resolve" && js_string_literal(root);
                let folder = if parts.is_empty() && !resolved {
                    (*root).to_owned()
                } else {
                    format!("{callee}({})", fixed.join(", "))
                };
                matches.push((start..close + 1, folder, (*value).to_owned()));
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
) -> Option<(Range<usize>, String, String)> {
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
    Some((open..close + 1, literal(root), expression.to_owned()))
}

/// The same for a path that the call of the sink puts together itself, as in
/// `res.sendFile(__dirname + '/public/' + req.params.name)`.
fn path_sum_with_request(
    finding: &Finding,
    source: &str,
    line: &str,
    expression: &str,
) -> Option<(Range<usize>, String, String)> {
    let callee = sink_callee(finding);
    let open = find_word(line, &callee)? + callee.len();
    let close = matching_paren(line, open)?;
    let arguments = split_top_level_ranges(line.get(open + 1..close)?, ',')?;
    let first = arguments.first()?;
    let whole = line.get(open + 1..)?.get(first.clone())?;
    let start = open + 1 + first.start + whole.len() - whole.trim_start().len();
    let path = whole.trim();
    let pieces = pieces(path)?;
    let pieces = pieces
        .iter()
        .filter(|it| !matches!(it, Piece::Text(text) if text.is_empty()));
    let [Piece::Code(root), Piece::Text(folder), Piece::Code(value)] =
        pieces.collect::<Vec<_>>().as_slice()
    else {
        return None;
    };
    if !matches!(root.as_str(), "__dirname" | "process.cwd()")
        || !(folder.starts_with('/') && folder.ends_with('/'))
        || !gives_member(value, expression)
    {
        return None;
    }
    let folder = folder.trim_matches('/');
    let folder = if folder.is_empty() {
        root.clone()
    } else {
        let style = CodeStyle::of(&finding.file, source);
        format!("{root} + {}", style.quoted(&literal(&format!("/{folder}"))))
    };
    Some((start..start + path.len(), folder, value.clone()))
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
    // The replaced call may have been the only use of `old`.
    let names = if expression_matches(source, old).len() == 1 {
        new.to_owned()
    } else {
        format!("{old}, {new}")
    };
    for module in ["child_process", "node:child_process"] {
        for quote in ['\'', '"'] {
            for from in [
                format!(" }} = require({quote}{module}{quote})"),
                format!(" }} from {quote}{module}{quote}"),
            ] {
                let Some((before, _)) = source.split_once(&from) else {
                    continue;
                };
                if source.matches(&from).count() != 1 {
                    continue;
                }
                // The statement may bring other names too.
                let first = before.rfind("{ ")? + 2;
                let there = before.get(first..)?;
                if there.contains(['\n', '{', '}']) {
                    return None;
                }
                if there.split(", ").any(|name| name == new) {
                    return Some(source.to_owned());
                }
                let at = there.split(", ").position(|name| name == old)?;
                let start = first
                    + there
                        .split(", ")
                        .take(at)
                        .map(|it| it.len() + 2)
                        .sum::<usize>();
                let mut changed = source.to_owned();
                changed.replace_range(start..start + old.len(), &names);
                return Some(changed);
            }
        }
    }
    None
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
pub(super) mod tests {
    use super::*;
    use crate::verify::recipes::RecipeMaturity;
    use jss_core::{Auth, Severity, SinkLoc, SourceLoc, TraceStep};

    /// The change to a file with nothing around it.
    fn materialize_fix(finding: &Finding, original: &str, recipe: &Recipe) -> Option<String> {
        super::materialize_fix(finding, original, recipe, Path::new(""), &|_| None)
    }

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
                inputs: Vec::new(),
            },
            stored_by: None,
            trace: Vec::new(),
            key: "key".to_owned(),
            fingerprint: "0123456789abcdef".to_owned(),
        }
    }

    #[test]
    fn every_value_of_the_request_in_a_filter_becomes_text() {
        let fixed = |handler: &str, api: &str| {
            let source = format!("const {{ email, phone: tel }} = req.body;\n{handler}\n");
            let mut nosql = finding(2);
            nosql.class = VulnClass::NosqlInjection;
            nosql.sink.api = api.to_owned();
            nosql.source.expr = "req.body".to_owned();
            nosql.trace = vec![TraceStep {
                file: None,
                line: 1,
                col: 9,
                note: "assigned to `email`".to_owned(),
            }];
            let changed = coerce_nosql_filter_leaf_to_string(&nosql, &source)?;
            changed.lines().nth(1).map(str::to_owned)
        };
        for (handler, wanted) in [
            (
                "User.findOne({ email });",
                "User.findOne({ email: String(email) });",
            ),
            (
                "User.findOne({ email: email, tel, tenant, active: true, });",
                "User.findOne({ email: String(email), tel: String(tel), tenant, active: true, });",
            ),
            (
                "User.findOne({ $or: [{ email }, { phone: tel }] });",
                "User.findOne({ $or: [{ email: String(email) }, { phone: String(tel) }] });",
            ),
        ] {
            assert_eq!(fixed(handler, "User.findOne").as_deref(), Some(wanted));
        }
        assert_eq!(
            fixed("User.findById(email);", "User.findById").as_deref(),
            Some("User.findById(String(email));")
        );
        // Not the attacked value, a filter that is made elsewhere, and a comment.
        for handler in [
            "User.findOne({ tel });",
            "User.findOne(filter);",
            "User.findOne({ /* } */ email });",
        ] {
            assert_eq!(fixed(handler, "User.findOne"), None);
        }
    }

    #[test]
    fn a_query_in_another_file_is_fixed_where_it_is_written() {
        let service = "export async function logIn({ email, password }: Login) {\n\
                       \x20 return User.findOne({ email, active: true });\n}\n\
                       export const byName = (user) => User.findOne({ name: user.name });\n\
                       export const byId = (id, req) => User.findById(req.body.id);\n";
        let changed = |line: u32, col: u32, name: &str| {
            let mut nosql = finding(line);
            nosql.class = VulnClass::NosqlInjection;
            nosql.sink.api = "User.findOne".to_owned();
            nosql.sink.file = Some("users.ts".to_owned());
            nosql.source.expr = "req.body".to_owned();
            nosql.trace = vec![
                TraceStep {
                    file: None,
                    line: 9,
                    col: 9,
                    note: "passed to `logIn()`".to_owned(),
                },
                TraceStep {
                    file: Some("users.ts".to_owned()),
                    line: if line == 2 { 1 } else { line },
                    col,
                    note: format!("assigned to `{name}`"),
                },
            ];
            let recipe = nosql_recipe(RecipeMaturity::Candidate);
            assert_eq!(place_of_change(&nosql, &recipe, "route.js"), "users.ts");
            let changed = coerce_nosql_filter_leaf_to_string(&nosql, service)?;
            let lines = service.lines().zip(changed.lines());
            let new = lines.filter(|(before, after)| before != after);
            Some(
                new.map(|(_, after)| after.trim().to_owned())
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            changed(2, 31, "email"),
            Some(vec![
                "return User.findOne({ email: String(email), active: true });".to_owned()
            ])
        );
        assert_eq!(
            changed(4, 24, "user"),
            Some(vec![
                "export const byName = (user) => User.findOne({ name: String(user.name) });"
                    .to_owned()
            ])
        );
        // The name of the request in the file that got it says nothing here.
        assert_eq!(changed(5, 22, "id"), None);
    }

    /// A finding as a report writes it down.
    fn reported(value: &serde_json::Value) -> Option<Finding> {
        let text = |value: &serde_json::Value| value.as_str().map(str::to_owned);
        let number = |value: &serde_json::Value| u32::try_from(value.as_u64()?).ok();
        let (sink, source) = (&value["sink"], &value["source"]);
        let steps = value["trace"].as_array().into_iter().flatten();
        Some(Finding {
            file: text(&value["file"])?,
            sink: SinkLoc {
                file: text(&sink["file"]),
                api: text(&sink["api"])?,
                arg: text(&sink["arg"])?,
                line: number(&sink["line"])?,
                col: number(&sink["col"])?,
            },
            class: VulnClass::ALL
                .into_iter()
                .find(|class| Some(class.name()) == value["class"].as_str())?,
            source: SourceLoc {
                kind: ["http", "koa", "socket", "mcp", "cli"]
                    .into_iter()
                    .find(|kind| Some(*kind) == source["kind"].as_str())?,
                expr: text(&source["expr"])?,
                line: number(&source["line"])?,
                col: number(&source["col"])?,
                inputs: Vec::new(),
            },
            trace: steps
                .filter_map(|step| {
                    Some(TraceStep {
                        file: text(&step["file"]),
                        line: number(&step["line"])?,
                        col: number(&step["col"])?,
                        note: text(&step["note"])?,
                    })
                })
                .collect(),
            fingerprint: text(&value["fingerprint"])?,
            ..finding(1)
        })
    }

    /// Tries the operators on real cases that were fixed before: how many they fix as well, and how
    /// many in the very same way. The cases are private and stay on the computer that they were
    /// collected on. `JSS_FIX_SHOW=declined` or `other` prints `JSS_FIX_MOST` of these.
    #[test]
    #[ignore = "needs JSS_FIX_CASES, a file with one case in each line"]
    fn operators_on_real_cases() {
        let path = std::env::var_os("JSS_FIX_CASES").expect("JSS_FIX_CASES");
        let show = std::env::var("JSS_FIX_SHOW").unwrap_or_default();
        let most = std::env::var("JSS_FIX_MOST").ok();
        let mut most: usize = most.and_then(|it| it.parse().ok()).unwrap_or(5);
        let mut counts = std::collections::BTreeMap::<String, usize>::new();
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let case: serde_json::Value = serde_json::from_str(line).unwrap();
            let Some(finding) = reported(&case["finding"]) else {
                *counts.entry("not read".to_owned()).or_default() += 1;
                continue;
            };
            let read = |file: &str| case["files"][file].as_str().map(str::to_owned);
            let (Some(original), Some(written)) = (read(&finding.file), read(sink_file(&finding)))
            else {
                *counts.entry("no source".to_owned()).or_default() += 1;
                continue;
            };
            let proven = case["proven"].as_str();
            let mut made = Vec::new();
            for operator in OPERATORS {
                let query = operator == FixOperator::CoerceNosqlFilterLeafToString;
                let source = if query { &written } else { &original };
                let changed =
                    materialize_operator(&finding, source, operator, Path::new(""), &read);
                made.extend(changed.map(|changed| (operator, changed)));
            }
            let same = made
                .iter()
                .any(|(_, changed)| Some(changed.as_str()) == proven);
            let end = match made.first() {
                None => "declined",
                Some(_) if same => "the same",
                Some(_) => "other",
            };
            *counts.entry(end.to_owned()).or_default() += 1;
            for (operator, _) in &made {
                *counts.entry(format!("  {operator:?}")).or_default() += 1;
            }
            if show == end && most > 0 {
                most -= 1;
                println!("--- {} {}", finding.sink.api, finding.sink.arg);
                for step in &finding.trace {
                    println!("  step {}:{} {}", step.line, step.col, step.note);
                }
                if let Some((operator, after)) = made.first() {
                    let query = *operator == FixOperator::CoerceNosqlFilterLeafToString;
                    let before = if query { &written } else { &original };
                    let lines = before.lines().zip(after.lines());
                    for (a, b) in lines.filter(|(a, b)| a != b).take(4) {
                        println!("  - {}\n  + {}", a.trim(), b.trim());
                    }
                }
                let model = case["finding"]["fix"]["diff"].as_str().unwrap_or_default();
                let changes = |line: &&str| line.starts_with(['+', '-']);
                for line in model.lines().skip(2).filter(changes).take(12) {
                    println!("  model {}", line.chars().take(150).collect::<String>());
                }
            }
        }
        println!("{counts:#?}");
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
    fn nosql_operator_changes_each_use_and_declines_indirect_shapes() {
        let twice = "User.findOne({ a: req.body.email, b: req.body.email })\n";
        assert_eq!(
            materialize_fix(
                &nosql_finding(1, "req.body.email"),
                twice,
                &nosql_recipe(RecipeMaturity::Candidate),
            )
            .as_deref(),
            Some("User.findOne({ a: String(req.body.email), b: String(req.body.email) })\n")
        );
        let shorthand = "const email = req.body.email\nUser.findOne({ email })\n";
        let changed = materialize_fix(
            &nosql_finding(2, "email"),
            shorthand,
            &nosql_recipe(RecipeMaturity::Candidate),
        );
        assert!(changed.is_some_and(|it| it.ends_with("User.findOne({ email: String(email) })\n")));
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
        assert!(changed.contains("User.findOne({ email: plainValue(req.body.email) })"));
        assert!(changed.contains("value !== null && typeof value === 'object'"));
        assert!(changed.contains("return value\n"));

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
    fn leaf_path_operator_introduces_a_free_path_binding_when_needed() {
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
        .expect("a unique leaf path should receive a free path binding");
        assert!(changed.starts_with("import express from 'express'\nimport path from 'path'\n"));
        assert!(changed.contains(
            "`public/css/${path.basename(String(req.params.name).replace(/\\\\/g, '/'))}`"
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

    /// The fix proof refuses such a change.
    fn names_the_sandbox(changed: &str) -> bool {
        let names = crate::verify::fix::SANDBOX_NAMES;
        names.iter().any(|name| changed.contains(name))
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
        assert_eq!(
            changed,
            r"const fs = require('node:fs')
const path = require('node:path')

// The path of `name` below `folder`. A name that leads out of it gets the path of a missing file.
function pathInside(folder, name) {
  const real = (file) => (fs.existsSync(file) ? fs.realpathSync(file) : path.resolve(file))
  const root = real(folder)
  const file = real(path.join(root, String(name)))
  const inside = (file + path.sep).startsWith(root + path.sep)
  return path.join(folder, inside ? String(name) : 'no-such-file')
}

const file = pathInside('public', req.params.name)
fs.readFile(file, done)
"
        );
        assert!(!names_the_sandbox(&changed));

        // The engine names only the collection.
        finding.source.expr = "req.params".to_owned();
        finding.source.col = 34;
        assert_eq!(materialize_fix(&finding, source, &recipe), Some(changed));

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
    fn root_confinement_knows_the_common_ways_to_write_a_folder() {
        let recipe = typed_recipe(
            "path-traversal",
            "",
            FixOperator::ConstrainPathToCanonicalRoot,
        );
        let checkout = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(checkout.path().join("src/public/en")).unwrap();
        std::fs::create_dir_all(checkout.path().join("public")).unwrap();
        for file in ["src/public/en/in-src.html", "public/in-root.html"] {
            std::fs::write(checkout.path().join(file), "").unwrap();
        }
        let look = |api: &str, call: &str| {
            let mut finding = finding(3);
            finding.file = "src/app.js".to_owned();
            finding.class = VulnClass::PathTraversal;
            finding.source.expr = "req.params.name".to_owned();
            finding.source.line = 3;
            finding.source.col = 1 + call.find("req.params.name").unwrap() as u32;
            finding.sink.api = api.to_owned();
            let source =
                format!("const fs = require('fs')\nconst path = require('path')\n{call}\n");
            let normal = canonical_path_benign_value(&finding, &source, checkout.path());
            let changed = materialize_fix(&finding, &source, &recipe)?;
            Some((changed.lines().last()?.to_owned(), normal))
        };
        for (api, call, expected, normal) in [
            (
                "fs.readFile",
                "fs.readFile(path.join(__dirname, 'public', req.params.name || 'a.png'), done)",
                "fs.readFile(pathInside(path.join(__dirname, 'public'), req.params.name || 'a.png'), done)",
                "en/in-src.html",
            ),
            (
                "fs.readFile",
                "fs.readFile(path.resolve(__dirname, '../public', String(req.params.name || 'a.png')), done)",
                "fs.readFile(pathInside(path.resolve(__dirname, '../public'), String(req.params.name || 'a.png')), done)",
                "in-root.html",
            ),
            (
                "res.sendFile",
                "res.sendFile(path.join(process.cwd(), 'src', 'public', req.params.name))",
                "res.sendFile(pathInside(path.join(process.cwd(), 'src', 'public'), req.params.name))",
                "en/in-src.html",
            ),
            (
                "res.sendFile",
                "res.sendFile(__dirname + '/public/' + req.params.name)",
                "res.sendFile(pathInside(__dirname + '/public', req.params.name))",
                "en/in-src.html",
            ),
            // Only one of the two gives a whole path.
            (
                "res.sendFile",
                "res.sendFile(path.resolve('public', req.params.name))",
                "res.sendFile(pathInside(path.resolve('public'), req.params.name))",
                "in-root.html",
            ),
            (
                "fs.readFile",
                "fs.readFile(path.join('public', req.params.name), done)",
                "fs.readFile(pathInside('public', req.params.name), done)",
                "in-root.html",
            ),
            (
                "res.sendFile",
                "res.sendFile(path.resolve(__dirname, req.params.name))",
                "res.sendFile(pathInside(__dirname, req.params.name))",
                "public/en/in-src.html",
            ),
            (
                "res.download",
                "res.download(`${process.cwd()}/public/${req.params.name}`, 'page.html')",
                "res.download(pathInside(process.cwd() + '/public', req.params.name), 'page.html')",
                "in-root.html",
            ),
        ] {
            let (changed, found) = look(api, call).expect(call);
            assert_eq!(changed, expected);
            assert_eq!(found.as_deref(), Some(normal), "{call}");
        }
        for call in [
            "res.sendFile(path.join(__dirname, folder, req.params.name))",
            "res.sendFile(path.join(__dirname, 'public', req.params.name, 'index.html'))",
            "res.sendFile(path.join(__dirname, 'public', req.params.name || fallback))",
            "res.sendFile(path.join(folder, 'public', req.params.name))",
            "res.sendFile(folder + '/public/' + req.params.name)",
            "res.sendFile(__dirname + '/public/page-' + req.params.name)",
            "res.sendFile(__dirname + '/public/' + req.params.name + '.html')",
            "res.sendFile(__dirname + '/public/' + folder + '/' + req.params.name)",
        ] {
            assert_eq!(look("res.sendFile", call), None, "{call}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn root_confinement_keeps_what_a_link_out_of_the_folder_serves() {
        let recipe = typed_recipe(
            "path-traversal",
            "",
            FixOperator::ConstrainPathToCanonicalRoot,
        );
        let mut finding = finding(2);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.params.name".to_owned();
        finding.source.line = 2;
        finding.sink.api = "res.sendFile".to_owned();
        let source = "const path = require('path')\n\
                      res.sendFile(path.join(__dirname, 'public', req.params.name))\n";
        for (link, to, stays) in [
            ("public/uploads", "../data", false),
            ("public/a/uploads", "../../data", false),
            ("public/uploads", "/srv/uploads", false),
            ("public/latest", "2026", true),
            ("public/a/b.txt", "../c.txt", true),
            ("public/a/b/uploads", "../../../data", true),
            ("uploads", "data", true),
        ] {
            let checkout = tempfile::tempdir().unwrap();
            let link = checkout.path().join(link);
            std::fs::create_dir_all(checkout.path().join("public")).unwrap();
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(to, &link).unwrap();
            let read = |_: &str| None;
            let changed = super::materialize_fix(&finding, source, &recipe, checkout.path(), &read);
            assert_eq!(changed.is_some(), stays, "{} -> {to}", link.display());
        }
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
        assert!(has_module_namespace(
            "const path = require('node:path')\n",
            "path"
        ));
        assert!(has_module_namespace(
            "import * as fs from \"node:fs\";\n",
            "fs"
        ));
        assert!(!has_module_namespace(
            "const { join } = require('path')\n",
            "path"
        ));
        assert!(!has_module_namespace("const p = require('path')\n", "path"));
        assert!(!has_module_namespace(
            "const { readFile } = require('fs')\n",
            "fs"
        ));
        assert!(!has_module_namespace(
            "const fs = require('fs').promises\n",
            "fs"
        ));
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
        assert!(changed.starts_with(
            "import express from 'express'\nimport fs from 'fs'\nimport path from 'path'\n\n// "
        ));
        assert!(changed.contains("\nconst file = pathInside('public/css', req.path)\n"));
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
        assert!(
            changed.contains("fs.createWriteStream(entryInside('uploads/complaints/', fileName))")
        );
        assert!(changed.contains("path.resolve(root, String(name).replace(/\\\\/g, '/'))"));
        assert!(changed.contains("if (!inside || file.includes('\\0')) throw new Error("));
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
    fn a_typed_callback_gets_the_error_of_exec_file() {
        let recipe = typed_recipe(
            "command-injection",
            "exec",
            FixOperator::ReplaceShellTemplateWithExecFile,
        );
        let mut finding = finding(3);
        finding.class = VulnClass::CommandInjection;
        finding.source.expr = "req.query.file".to_owned();
        finding.source.line = 3;
        finding.sink.api = "child_process.exec".to_owned();
        let mut fixed = |file: &str, import: &str, callback: &str| {
            finding.file = file.to_owned();
            let (callback, below) = callback.split_once(" // ").unwrap_or((callback, ""));
            let source = format!(
                "import {{ {import} }} from 'node:child_process';\n\n\
                 exec(`wc -c data/${{req.query.file}}`, {callback});\n{below}\n"
            );
            let changed = materialize_fix(&finding, &source, &recipe)?;
            let (_, callback) = changed.split_once("false }, ")?;
            Some((changed.lines().next()?.to_owned(), callback.to_owned()))
        };
        let typed = "(error: ExecException | null) => done(error)";
        let (import, callback) = fixed("app.ts", "exec, type ExecException", typed).unwrap();
        let expected = "import { execFile, type ExecFileException } from 'node:child_process';";
        assert_eq!(import, expected);
        assert_eq!(
            callback,
            "(error: ExecFileException | null) => done(error));\n\n"
        );
        // Its `code` is no number any more.
        for (callback, declines) in [
            ("(error) => process.exit(error.code)", true),
            ("(error) => done(error?.code ?? 0)", true),
            (
                "(error: ExecException | null) => done(error?.code ?? 0)",
                true,
            ),
            ("(error: cp.ExecException | null) => done(error)", true),
            (
                "(error: ExecException | ExecFileException) => done(error)",
                true,
            ),
            ("(error) => done(error && error.code === 1)", false),
            ("(error) => done(error?.code !== 1)", false),
            ("(error: Error | null) => done(error)", false),
            (
                "(error) => { const { code = 1 } = error!; done(texts[code]); }",
                true,
            ),
            ("(error) => done(error!['code'] ?? 1)", true),
            ("(error) => done(texts[error!.code!])", true),
            ("({ code }, out) => done(code)", true),
            (
                "(error) => { /* The exit code. */ done('the code', { code: 1 }); }",
                false,
            ),
            // Its type stands in another file.
            ("exec", true),
            ("(error) => exec(error)", true),
            ("(error) => error ? exec('ls') : done()", false),
            // It goes on to another function of this file.
            (
                "(error, out) => error ? failed(error, res) : done(out) // function failed(error: { code?: number }) {}",
                true,
            ),
            (
                "(error) => done(1, error) // const done = (at: number, { code }: Failed) => {}",
                true,
            ),
            (
                "async (error: Error | null) => { throw error; } // const texts = { [error.code]: '' };",
                true,
            ),
            (
                "function (error) { result = error; } // let result: { code: number };",
                true,
            ),
            (
                "done // const done = (error: { code?: number } | null) => {};",
                true,
            ),
            (
                "(error) => failed(error) // const failed = (error: Error) => error.code === 1;",
                false,
            ),
            (
                "(error, out) => error ? failed(res) : done(out) // process.on('exit', (code) => log(code, { code }));",
                false,
            ),
            // The type of the error stands in another file, or the function that gets it.
            (
                "(error: Failed | null) => done(error) // import { Failed } from './failed';",
                true,
            ),
            (
                "(error) => done(error) // import { done } from './done';",
                true,
            ),
            (
                "(error, out) => done(out) // import { done } from './done';",
                false,
            ),
            (
                "(error, out) => { if (error) return done(); done(out); } // process.exit(code);",
                false,
            ),
            ("done", false),
        ] {
            assert_eq!(
                fixed("app.ts", "exec", callback).is_none(),
                declines,
                "{callback}"
            );
            assert!(fixed("app.js", "exec", callback).is_some(), "{callback}");
        }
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
        assert!(changed.contains("{ execFile } = require('node:child_process')"));
        assert!(changed.contains(
            "execFile('git', ['show', String(req.query.ref).replace(/^-+(?![\\d.]+[bckwMGT]?$)/, ''), '--stat'], { shell: false }, done)"
        ));
        assert!(!changed.contains("exec(`"));
    }

    #[test]
    fn shell_operator_reads_the_member_behind_the_collection_that_the_engine_names() {
        let recipe = typed_recipe(
            "command-injection",
            "exec",
            FixOperator::ReplaceShellTemplateWithExecFile,
        );
        let fixed = |imports: &str, call: &str| {
            let mut finding = finding(2);
            finding.class = VulnClass::CommandInjection;
            finding.source.expr = "req.query".to_owned();
            finding.source.line = 2;
            finding.source.col = 1 + call.find("req.query").unwrap() as u32;
            finding.sink.api = "child_process.exec".to_owned();
            let source = format!("{imports}\n{call}, (err, out) => {{\n  res.send(out)\n}})\n");
            materialize_fix(&finding, &source, &recipe)
        };
        let import = "const { exec } = require('child_process')";
        assert_eq!(
            fixed(import, "exec(`wc -l data/${req.query.file}`").as_deref(),
            Some(
                "const { execFile } = require('child_process')\nexecFile('wc', ['-l', `data/${req.query.file}`], { shell: false }, (err, out) => {\n  res.send(out)\n})\n"
            )
        );
        let two_calls = format!("{import}; exec('uptime')");
        let changed = fixed(&two_calls, "exec(`wc ${req.query.file}`").unwrap();
        assert!(changed.starts_with("const { exec, execFile } = "));
        let namespace = "const cp = require('child_process')";
        let changed = fixed(namespace, "cp.exec(`wc ${req.query.file}`").unwrap();
        assert!(changed.contains(
            "cp.execFile('wc', [String(req.query.file).replace(/^-+(?![\\d.]+[bckwMGT]?$)/, '')], "
        ));
        let double = "const { exec } = require(\"child_process\")";
        let changed = fixed(double, "exec(`wc ${req.query.file}`").unwrap();
        assert!(changed.contains(
            "execFile(\"wc\", [String(req.query.file).replace(/^-+(?![\\d.]+[bckwMGT]?$)/, \"\")], "
        ));
        // Only a value that starts a word of its own can be an option.
        for (command, argument) in [
            (
                "wc ${req.query.file}.log",
                "`${String(req.query.file).replace(/^-+(?![\\d.]+[bckwMGT]?$)/, '')}.log`",
            ),
            ("wc -l -- ${req.query.file}", "String(req.query.file)"),
            ("wc -- ${req.query.file}.log", "`${req.query.file}.log`"),
            ("wc --file=${req.query.file}", "`--file=${req.query.file}`"),
        ] {
            let changed = fixed(import, &format!("exec(`{command}`")).unwrap();
            assert!(changed.contains(&format!("{argument}], ")), "{changed}");
        }
        for call in [
            "exec(`wc ${req.query.file.trim()}`",
            "exec(`wc ${req.query.files[0]}`",
            "exec(`${req.query.tool} -v`",
        ] {
            assert_eq!(fixed(import, call), None);
        }
        // These run a command of the request also without a shell here.
        for (command, declines) in [
            ("ssh web1 ls ${req.query.a}", true),
            ("ssh -p 22 -i key -v web1 cat logs/${req.query.a}", true),
            ("sudo /usr/bin/ssh web1 ${req.query.a}", true),
            ("ssh -p 22 ${req.query.a} uptime", false),
            ("scp web1:${req.query.a} /tmp", true),
            ("scp ${req.query.a} web1:/tmp", false),
            ("sh -c ${req.query.a}", true),
            ("docker exec web /bin/bash -lc ${req.query.a}", true),
            ("sh bin/report.sh ${req.query.a}", false),
            ("node -e ${req.query.a}", true),
            ("node bin/report.js -e daily ${req.query.a}", false),
            ("watch ls ${req.query.a}", true),
            // What these take is a program of its own, or the name of one.
            ("sed -n app.log -e ${req.query.a}p", true),
            ("awk -F: ${req.query.a} app.log", true),
            ("gawk ${req.query.a} app.log", true),
            ("mawk ${req.query.a} app.log", true),
            ("nawk ${req.query.a} app.log", true),
            ("make -s ${req.query.a}", true),
            ("sqlite3 shop.db ${req.query.a}", true),
            ("vim -c ${req.query.a} notes.txt", true),
            ("perl -lane ${req.query.a} app.log", true),
            ("perl bin/report.pl ${req.query.a}", false),
            ("node --require ${req.query.a} app.js", true),
            ("node -c ${req.query.a}.js", true),
            ("mongosh shop --eval ${req.query.a}", true),
            ("find files -exec ${req.query.a} {} +", true),
            ("env LANG=C ${req.query.a}", true),
            ("env LANG=C wc -c ${req.query.a}", false),
            ("timeout 5 ${req.query.a}", true),
            ("timeout 5 wc -c ${req.query.a}", false),
            ("xargs -n 1 ${req.query.a}", true),
            ("git -c ${req.query.a} log", true),
            ("git fetch --upload-pack=${req.query.a} origin", true),
            ("git log -n ${req.query.a}", false),
            ("tar -xf a.tar --to-command=${req.query.a}", true),
            ("tar -cf a.tar -I ${req.query.a} data", true),
            ("tar -cf a.tar -C ${req.query.a} data", false),
            ("zip -T -TT ${req.query.a} a.zip data", true),
            ("zip a.zip ${req.query.a}", false),
            ("rsync -ae ${req.query.a} data backup", true),
            ("rsync --rsh=${req.query.a} data backup", true),
            ("rsync -a ${req.query.a} backup", false),
            ("ssh -o ${req.query.a} web1", true),
            ("find files -size ${req.query.a}", false),
        ] {
            let changed = fixed(import, &format!("exec(`{command}`"));
            assert_eq!(changed.is_none(), declines, "{command}");
        }
    }

    #[test]
    fn a_value_is_no_option_and_a_number_keeps_its_sign() {
        let recipe = typed_recipe(
            "command-injection",
            "exec",
            FixOperator::ReplaceShellTemplateWithExecFile,
        );
        let mut finding = finding(2);
        finding.class = VulnClass::CommandInjection;
        finding.source.expr = "req.query.a".to_owned();
        finding.source.line = 2;
        finding.sink.api = "child_process.exec".to_owned();
        let source =
            "const { exec } = require('child_process')\nexec(`echo ${req.query.a}`, done)\n";
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        let (_, value) = changed.split_once("('echo', [").unwrap();
        let (value, _) = value.split_once("], {").unwrap();
        run_in_node(&format!(
            r"const given = (a) => {{ const req = {{ query: {{ a }} }}; return {value}; }};
for (const [a, expected] of [
  ['-oProxyCommand=x', 'oProxyCommand=x'], ['--upload-pack=x', 'upload-pack=x'], ['-4x', '4x'],
  ['-5', '-5'], ['-34.6', '-34.6'], ['--5', '-5'], ['--', ''], ['a-b', 'a-b'], [undefined, 'undefined'],
  ['-10k', '-10k'], ['-1.5G', '-1.5G'], ['-3ofile', '3ofile'], ['-k', 'k'], ['-9kc', '9kc'],
]) {{
  require('assert').strictEqual(given(a), expected);
}}
"
        ));
    }

    #[test]
    fn a_command_may_be_a_sum_and_its_value_may_have_a_default() {
        let recipe = typed_recipe(
            "command-injection",
            "exec",
            FixOperator::ReplaceShellTemplateWithExecFile,
        );
        let fixed = |import: &str, call: &str| {
            let mut finding = finding(2);
            finding.class = VulnClass::CommandInjection;
            finding.source.expr = "req.query".to_owned();
            finding.source.line = 2;
            finding.source.col = 1 + call.find("req.query").unwrap() as u32;
            finding.sink.api = "child_process.exec".to_owned();
            materialize_fix(&finding, &format!("{import}\n{call}\n"), &recipe)
        };
        let import = "const { exec } = require('child_process')";
        let plain = |value: &str| format!("{value}.replace(/^-+(?![\\d.]+[bckwMGT]?$)/, '')");
        for (command, before, argument) in [
            (
                "`getent hosts ${req.query.a || 'localhost'}`",
                "'getent', ['hosts', ",
                plain("String(req.query.a || 'localhost')"),
            ),
            (
                "`getent hosts ${req.query.a ?? \"localhost\"}`",
                "'getent', ['hosts', ",
                plain("String(req.query.a ?? \"localhost\")"),
            ),
            (
                "`head -n ${String(req.query.a || 5)} app.log`",
                "'head', ['-n', ",
                plain("String(req.query.a || 5)") + ", 'app.log'",
            ),
            (
                "'wc -l ' + req.query.a",
                "'wc', ['-l', ",
                plain("String(req.query.a)"),
            ),
            (
                "'wc -l data/' + req.query.a + '.txt'",
                "'wc', ['-l', ",
                "`data/${req.query.a}.txt`".to_owned(),
            ),
            (
                "'wc -l ' + (req.query.a || 'a.txt')",
                "'wc', ['-l', ",
                plain("String(req.query.a || 'a.txt')"),
            ),
            (
                "`wc -l \"${req.query.a}\"`",
                "'wc', ['-l', ",
                plain("String(req.query.a)"),
            ),
            (
                "\"wc -l 'data/\" + req.query.a + \"'\"",
                "'wc', ['-l', ",
                "`data/${req.query.a}`".to_owned(),
            ),
            // Nothing is still a part of such an argument, and a dash no option.
            (
                "`ls data/${req.query.a || ''}`",
                "'ls', [",
                "`data/${req.query.a || ''}`".to_owned(),
            ),
            (
                "`grep -c \"${req.query.a || ''}\" app.log`",
                "'grep', ['-c', ",
                plain("String(req.query.a || '')") + ", 'app.log'",
            ),
            (
                "`git show --format=${req.query.a || '-'}`",
                "'git', ['show', ",
                "`--format=${req.query.a || '-'}`".to_owned(),
            ),
            (
                "`git log -- ${req.query.a || '-la'}`",
                "'git', ['log', '--', ",
                "String(req.query.a || '-la')".to_owned(),
            ),
            (
                "`git show --format=x ${req.query.format}`",
                "'git', ['show', '--format=x', ",
                plain("String(req.query.format)"),
            ),
        ] {
            let changed = fixed(import, &format!("exec({command}, done)")).unwrap();
            let call = format!("execFile({before}{argument}], {{ shell: false }}, done)\n");
            // The code's own quotes decide the ones that are added.
            let same = |text: &str| text.replace('"', "'");
            assert!(same(&changed).ends_with(&same(&call)), "{changed}\n{call}");
        }
        for command in [
            "'wc -l ' + req.query.a || 'a.txt'", // The default of the whole command.
            "'wc -l ' + folder + req.query.a",
            "'wc -l ' + req.query.a + req.query.b",
            "`wc -l ${folder}/${req.query.a}`",
            "`wc -l ${req.query.a || fallback()}`",
            "`wc -l ${req.query.a && 'a.txt'}`",
            "`wc -l ${req.query.all || 'a.txt'} ${req.query.a}`",
            "`grep \"a b\" ${req.query.a}`",
            "`wc -l \"data ${req.query.a}\"`",
            "`wc -l \"${req.query.a}`",
            "'wc -l ' + req.query.a + ' | head'",
            "`wc -l ${req.query.a}\nuptime`",
            "'wc -l $HOME/' + req.query.a",
            // The shell gave the program something else for a request without a value.
            "`ls ${req.query.a || '-la'} docs`",
            "`ls ${req.query.a || '-l docs'}`",
            "`ls ${req.query.a || 'docs src'}`",
            "`ls ${req.query.a || '*.js'}`",
            "`ls ${req.query.a || '~'}`",
            "`ls ${req.query.a || '$HOME'}`",
            "`ls docs ${req.query.a || '2>/dev/null'}`",
            // No program has these names.
            "`command -v ${req.query.a}`",
            "`type ${req.query.a}`",
            "`cd ${req.query.a}`",
            "`LANG=C sort ${req.query.a}`",
            "`ls ${req.query.a || ' '}`",
            // What is asked for are options.
            "`ls ${req.query.options} docs`",
            "`ls ${req.query.Flags}`",
        ] {
            let changed = fixed(import, &format!("exec({command}, done)"));
            assert_eq!(changed, None, "{command}");
        }

        // Nothing was no argument for the shell.
        for (command, arguments) in [
            (
                "`ls ${req.query.a || ''}`",
                plain("String(req.query.a || '')"),
            ),
            (
                "'ls ' + (req.query.a ?? '') + ' docs'",
                plain("String(req.query.a ?? '')") + ", 'docs'",
            ),
        ] {
            let changed = fixed(import, &format!("exec({command}, done)")).unwrap();
            let call = format!(
                "execFile('ls', [{arguments}].filter(Boolean), {{ shell: false }}, done)\n"
            );
            assert!(changed.ends_with(&call), "{changed}\n{call}");
        }

        // The options of the call stay, unless they ask for a shell.
        let options = |call: &str| {
            let import = import.replace("exec ", "execSync ");
            fixed(&import, call).and_then(|it| Some(it.split_once("a.txt'], ")?.1.to_owned()))
        };
        let call = |rest: &str| format!("const out = execSync(`wc ${{req.query.a}} a.txt`{rest}");
        assert_eq!(
            options(&call(", { encoding: 'utf8' }).trim()")).as_deref(),
            Some("{ encoding: 'utf8' }).trim()\n")
        );
        assert_eq!(options(&call(", { shell: '/bin/bash' })")), None);
        assert_eq!(options(&call(", { ...settings })")), None);
        assert_eq!(options(&call(", settings)")), None);
        let fourth = "exec(`wc ${req.query.a}`, { cwd: root }, done, 5)";
        assert_eq!(fixed(import, fourth), None);
        let changed = fixed(import, "exec(`wc ${req.query.a}`, { cwd: root }, done)").unwrap();
        assert!(changed.ends_with("], { cwd: root }, done)\n"), "{changed}");

        // The function comes with others.
        for (import, expected) in [
            (
                "import { exec, spawn } from 'node:child_process'",
                "import { execFile, spawn } from 'node:child_process'",
            ),
            (
                "const { spawn, exec, fork } = require(\"child_process\")",
                "const { spawn, execFile, fork } = require(\"child_process\")",
            ),
            (
                "const { execFile, exec } = require('child_process')",
                "const { execFile, exec } = require('child_process')",
            ),
            (
                "const { exec, fork } = require('child_process'); exec('uptime')",
                "const { exec, execFile, fork } = require('child_process'); exec('uptime')",
            ),
        ] {
            let changed = fixed(import, "exec(`wc ${req.query.a}`, done)").unwrap();
            assert_eq!(changed.lines().next(), Some(expected));
        }
        let renamed = "const { exec: run, fork } = require('child_process')";
        assert_eq!(fixed(renamed, "exec(`wc ${req.query.a}`, done)"), None);
    }

    #[test]
    fn a_command_may_be_held_by_a_variable() {
        let recipe = typed_recipe(
            "command-injection",
            "exec",
            FixOperator::ReplaceShellTemplateWithExecFile,
        );
        let fixed = |body: &str| {
            let mut finding = finding(3);
            finding.class = VulnClass::CommandInjection;
            finding.source.expr = "req.query".to_owned();
            finding.source.line = 2;
            let first = body.lines().next().unwrap();
            finding.source.col = 1 + first.find("req.query").unwrap() as u32;
            finding.sink.api = "child_process.exec".to_owned();
            let at = body
                .lines()
                .position(|line| line.contains("exec("))
                .unwrap();
            finding.sink.line = 2 + at as u32;
            finding.trace = vec![TraceStep {
                file: None,
                line: 2,
                col: 1,
                note: "assigned to `command`".to_owned(),
            }];
            let import = "const { exec } = require('child_process')\n";
            let changed = materialize_fix(&finding, &format!("{import}{body}"), &recipe)?;
            let (_, changed) = changed.split_once('\n').unwrap();
            Some(changed.to_owned())
        };
        let call = "execFile('wc', ['-c', `data/${req.query.a}`], { shell: false }, done)\n";
        for body in [
            "  const command = 'wc -c data/' + req.query.a;\n  exec(command, done)\n",
            "  let command = `wc -c data/${req.query.a}`\n  exec(command, done)\n",
        ] {
            assert_eq!(fixed(body), Some(format!("  {call}")));
        }
        // Without semicolons the next line can be a statement of its own.
        let next = "  // Now.\n  const other = 'it is'\n";
        assert_eq!(
            fixed(&format!(
                "  const command = `wc -c data/${{req.query.a}}`\n{next}  exec(command, done)\n"
            )),
            Some(format!("{next}  {call}"))
        );
        // It stays for what else uses it.
        let caught = "const command = `wc -c data/${req.query.a}`\ntry {\n";
        let end = "} catch { log(command.length) }\n";
        assert_eq!(
            fixed(&format!("{caught}exec(command, done)\n{end}")),
            Some(format!("{caught}{call}{end}"))
        );
        let logged = "const command = `wc -c data/${req.query.a}`\nconsole.log(command)\n";
        assert_eq!(
            fixed(&format!("{logged}exec(command, done)\n")),
            Some(format!("{logged}{call}"))
        );
        // The one of the next entry is another one.
        let next = "const command = 'uptime'\nexec(command, done)\n";
        let changed = fixed(&format!(
            "const command = `wc -c data/${{req.query.a}}`\nexec(command, done)\n{next}"
        ));
        assert_eq!(changed, Some(format!("{call}{next}")));
        for body in [
            "let command = 'wc ' + req.query.a\ncommand += ' | head'\nexec(command, done)\n",
            "const command = 'wc ' + req.query.a\n  + ' b.txt'\nexec(command, done)\n",
            "const command = 'wc ' + req.query.a\n\n  // Not more.\n  /* Of it. */ .trim()\nexec(command, done)\n",
            "const command = 'wc ' + req.query.a\n  as string\nexec(command, done)\n",
            "const command = 'wc ' + req.query.a +\n  ' b.txt'\nexec(command, done)\n",
            "const command = 'wc ' + req.query.a; log()\nexec(command, done)\n",
            "const command = 'wc ' + req.query.a\nexec(other, done)\n",
        ] {
            assert_eq!(fixed(body), None, "{body}");
        }
    }

    #[test]
    fn operators_follow_the_constant_that_holds_a_request_member() {
        let step = |line: u32, note: &str| TraceStep {
            file: None,
            line,
            col: 1,
            note: note.to_owned(),
        };
        let recipe = typed_recipe(
            "command-injection",
            "exec",
            FixOperator::ReplaceShellTemplateWithExecFile,
        );
        let fixed = |assignment: &str| {
            let sink = 3 + assignment.matches('\n').count() as u32;
            let mut finding = finding(sink);
            finding.class = VulnClass::CommandInjection;
            finding.source.expr = "req.query".to_owned();
            finding.source.line = 2;
            finding.sink.api = "child_process.exec".to_owned();
            finding.trace = vec![
                step(2, "assigned to `file`"),
                step(sink, "interpolated into a template"),
            ];
            let source = format!(
                "const {{ exec }} = require('child_process')\n{assignment}\nexec(`wc ${{file}}`, done)\n"
            );
            materialize_fix(&finding, &source, &recipe)
        };
        for assignment in [
            "const file = req.query.file",
            "const file = req.query.file as string;",
            "const { all, file } = req.query;",
            "const file = req.query.file || 'a.log';",
        ] {
            let changed = fixed(assignment).unwrap();
            assert!(
                changed.ends_with(
                    "\nexecFile('wc', [String(file).replace(/^-+(?![\\d.]+[bckwMGT]?$)/, '')], { shell: false }, done)\n"
                ),
                "{changed}"
            );
        }
        let changed = fixed("const file = req.query.file || '';").unwrap();
        assert!(changed.contains(".replace(/^-+(?![\\d.]+[bckwMGT]?$)/, '')].filter(Boolean), {"));
        for assignment in [
            "let file = req.query.file;",
            "const file = quote(req.query.file);",
            "const { file = 'a.log' } = req.query;",
            "const { name: file } = req.query;",
            "const other = req.query.other;",
            // The shell gave the program something else for a request without a value.
            "const file = req.query.file ?? '-la';",
            "const file = req.query.file || '*.log'",
            "const file = req.query.file\n  || '*.log'",
        ] {
            assert_eq!(fixed(assignment), None, "{assignment}");
        }

        let mut finding = finding(5);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.query".to_owned();
        finding.source.line = 3;
        finding.sink.api = "fs.readFile".to_owned();
        finding.trace = vec![
            step(3, "assigned to `name`"),
            step(4, "through path.join()"),
            step(4, "assigned to `file`"),
        ];
        let source = "const fs = require('fs')\nconst path = require('path')\nconst { name } = req.query\nconst file = path.join('reports', name)\nfs.readFile(file, done)\n";
        let recipe = typed_recipe(
            "path-traversal",
            "readFile",
            FixOperator::ConstrainPathToCanonicalRoot,
        );
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        assert!(
            changed
                .contains("const { name } = req.query\nconst file = pathInside('reports', name)\n")
        );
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
        assert!(changed.contains("return publicFetch(req.query.url)"));
        assert!(changed.contains("lookup: publicLookup"));
        assert!(changed.contains("statusText: upstream.statusMessage"));
        assert!(changed.contains("url: { value: target.href }"));
        assert!(changed.contains("input.signal.addEventListener('abort'"));
        assert!(changed.contains("[101, 204, 205, 304].includes(status)"));
        assert!(changed.contains("const zlib = require('zlib')"));
        assert!(changed.contains("const coding = upstream.headers['content-encoding']"));
        assert!(changed.contains("decodedBody(Buffer.concat(chunks), coding)"));
        assert!(!changed.contains("'::ffff:0:0/"));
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
        assert!(changed.contains("import http from 'http'\n"));
        assert!(!changed.contains("require("));
        // CommonJS stays CommonJS, and the extension wins over the file's syntax.
        let common = "const express = require('express')\n\nasync function get(url) {\n  return fetch(url)\n}\n";
        let changed = materialize_fix(&finding, common, &recipe).unwrap();
        assert!(changed.contains("const http = require('http')\n"));
        finding.file = "api/get.mjs".to_owned();
        let changed = materialize_fix(&finding, common, &recipe).unwrap();
        assert!(changed.contains("import http from 'http'\n"));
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
        let script = |helper: &str| {
            format!(
                r#"const assert = require('node:assert/strict');
const EventEmitter = require('node:events');
const __jss_net = require('node:net');
const __jss_dns = require('node:dns');
const __jss_zlib = require('node:zlib');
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
const __jss_http = transport;
const __jss_https = transport;
{helper}
(async () => {{
  const empty = await __jss_publicFetch('https://example.com/empty');
  assert.equal(empty.status, 204);
  assert.equal(empty.statusText, 'No Content');
  assert.equal(empty.url, 'https://example.com/empty');
  assert.equal(await empty.text(), '');
  mode = 'redirect';
  requests = 0;
  const redirected = await __jss_publicFetch('https://example.com/start');
  assert.equal(redirected.status, 200);
  assert.equal(redirected.statusText, 'OK');
  assert.equal(redirected.url, 'https://example.com/final');
  assert.equal(redirected.redirected, true);
  assert.equal(await redirected.text(), 'ok');
  // A compressed body reads as fetch would read it; a coding fetch does not know stays as sent.
  mode = 'encoded';
  const z = __jss_zlib;
  for (const [coding, body, text] of [
    ['gzip', z.gzipSync('<html>gzip</html>'), '<html>gzip</html>'],
    ['X-Gzip', z.gzipSync('x-gzip'), 'x-gzip'],
    ['deflate', z.deflateSync('zlib deflate'), 'zlib deflate'],
    ['deflate', z.deflateRawSync('raw deflate'), 'raw deflate'],
    ['deflate, br', z.brotliCompressSync(z.deflateSync('chain')), 'chain'],
    ['compress', Buffer.from('as sent'), 'as sent'],
  ]) {{
    encoded = {{ coding, body }};
    const response = await __jss_publicFetch('https://example.com/encoded');
    assert.equal(await response.text(), text);
  }}
  encoded = {{ coding: 'gzip', body: Buffer.from('not gzip') }};
  await assert.rejects(__jss_publicFetch('https://example.com/encoded'));
}})().catch((error) => {{ console.error(error); process.exitCode = 1; }});
"#
            )
        };
        let helper = format!("{PUBLIC_LOOKUP}\n\n{PUBLIC_FETCH}");
        // Also where the file ends no statement with a semicolon.
        for source in ["a();\n", "a()\n"] {
            run_in_node(&script(&CodeStyle::of("a.js", source).dressed(&helper)));
        }
    }

    /// Runs a script that ends with an error when an assertion of it fails.
    pub(in crate::verify) fn run_in_node(script: &str) {
        let node = std::process::Command::new("node")
            .arg("-e")
            .arg(script)
            .output();
        if (node.as_ref()).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) {
            return;
        }
        let output = node.unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{error}");
    }

    #[test]
    fn the_path_helpers_keep_a_name_inside_its_folder() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("public");
        std::fs::create_dir_all(folder.join("en")).unwrap();
        std::fs::create_dir(dir.path().join("public-too")).unwrap();
        for file in [
            "secret",
            "public-too/a",
            "public/a",
            "public/en/b",
            "public/..c",
        ] {
            std::fs::write(dir.path().join(file), "").unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path(), folder.join("out")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(folder.join("a"), folder.join("link")).unwrap();
        let helpers = CodeStyle::of("a.js", "a();\n")
            .dressed(&format!("{PATH_INSIDE}\n\n{ENTRY_INSIDE}"))
            .replace(ADDED, "");
        let folder = literal(&folder.display().to_string());
        run_in_node(&format!(
            r"const assert = require('assert');
const fs = require('fs');
const path = require('path');
{helpers}
const root = {folder};
const inside = (name) => pathInside(root, name);
// The path stays as the program had it: a slash at its end asks for the page of a folder, and a
// link has a name of its own.
for (const name of ['a', '/a', 'en/../en/b', '..c', '', 'new', '/', 'en/', '/en/', 'new/', 'link']) {{
  assert.strictEqual(inside(name), path.join(root, name));
}}
process.chdir(path.dirname(root));
assert.strictEqual(pathInside('public', 'en/'), path.join('public', 'en/'));
assert.strictEqual(pathInside('public', '../secret'), path.join('public', 'no-such-file'));
for (const name of ['..', '../secret', 'en/../../secret', '../public-too/a', 'out/secret', 'out']) {{
  assert.strictEqual(inside(name), path.join(root, 'no-such-file'), name);
}}
assert.strictEqual(entryInside(root, 'en\\b'), path.join(root, 'en/b'));
for (const name of ['../secret', '..\\secret', '/etc/hosts', '../public-too/a', 'a\0']) {{
  assert.throws(() => entryInside(root, name), /invalid archive entry/, name);
}}
"
        ));
    }

    #[test]
    fn the_base_host_helper_changes_nothing_but_the_host_that_a_value_names() {
        let style = CodeStyle::of("a.js", "a();\n");
        let helper = style.dressed(URL_ON_BASE_HOST).replace(ADDED, "");
        run_in_node(&format!(
            r"const assert = require('assert');
{helper}
for (const base of ['https://trusted.example', 'https://key@trusted.example:8443/api/v2/?all=1']) {{
  for (const value of ['', '?last=2', 'days', './days?last=2', '../days', '/v1/days?last=2', '/a%2Fb/ä', new URL('/v1/days', base)]) {{
    assert.strictEqual(urlOnBaseHost(value, base).href, new URL(value, base).href);
  }}
  const other = 'other.example/x';
  for (const start of ['http://', '//', '\\\\', '/\\', '\t//', '/\n/', '/.//', '/a/..//', '/.\\\\', 'http://x//', 'https:', 'https:/', 'x:http://', 'x:\\\\', 'x://y//', 'data:http://', 'blob:http://']) {{
    const url = urlOnBaseHost(start + other, base);
    for (const read of [url, new URL(url.href), new URL(String(url), 'http://elsewhere.example')]) {{
      assert.strictEqual(read.origin, new URL(base).origin, start);
    }}
  }}
}}"
        ));
    }

    #[test]
    fn the_lookup_helper_refuses_every_address_that_is_not_public() {
        let helper = CodeStyle::of("a.js", "a();\n").dressed(PUBLIC_LOOKUP);
        run_in_node(&format!(
            r"const assert = require('assert');
const __jss_net = require('net');
const __jss_dns = {{ lookup: (name, options, done) => done(null, name.split(',').map((address) => ({{ address, family: address.includes(':') ? 6 : 4 }}))) }};
{helper}
for (const address of ['0.0.0.0', '10.9.8.7', '100.64.0.1', '127.0.0.1', '169.254.169.254', '172.16.0.1', '172.31.255.255', '192.168.1.1', '198.18.0.1', '224.0.0.1', '255.255.255.255', '::', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '64:ff9b::a00:1', '2001:db8::1', 'fd00::1', 'fe80::1', 'ff02::1', 'name']) {{
  assert.ok(!__jss_isPublic(address), address);
}}
for (const address of ['1.1.1.1', '9.255.255.255', '172.32.0.1', '192.167.1.1', '::ffff:1.1.1.1', '2606:4700::1111']) {{
  assert.ok(__jss_isPublic(address), address);
}}
const answer = (name, options) => {{
  let result;
  __jss_publicLookup(name, options, (error, address, family) => {{ result = error ? error.message : [address, family]; }});
  return result;
}};
assert.deepStrictEqual(answer('2606:4700::1111,1.1.1.1', {{}}), ['1.1.1.1', 4]);
assert.strictEqual(answer('1.1.1.1', {{ all: true }})[0].length, 1);
assert.strictEqual(answer('1.1.1.1,10.0.0.1', {{}}), 'blocked address');
assert.strictEqual(__jss_publicUrl('https://example.com/a').pathname, '/a');
for (const url of ['file:///etc/hosts', 'http://a:b@example.com/', 'http://127.1/', 'http://[::1]/', 'http://0x7f000001/']) {{
  assert.throws(() => __jss_publicUrl(url), /blocked/, url);
}}
"
        ));
    }

    #[test]
    fn added_code_takes_free_names_and_the_style_of_the_file() {
        let mut finding = finding(6);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.query.name".to_owned();
        finding.source.line = 5;
        finding.sink.api = "fs.readFile".to_owned();
        finding.trace = vec![TraceStep {
            file: None,
            line: 5,
            col: 1,
            note: "through path.join()".to_owned(),
        }];
        let recipe = typed_recipe(
            "path-traversal",
            "readFile",
            FixOperator::ConstrainPathToCanonicalRoot,
        );
        let source = "\"use strict\"\r\nconst path = require(\"node:path\")\r\nconst fs = require(\"node:fs/promises\")\r\nconst pathInside = (req) => {\r\n\treturn fs.readFile(path.join(\"reports\", req.query.name))\r\n}\r\n";
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        let lines = changed.lines().collect::<Vec<_>>();
        assert_eq!(
            lines[..5],
            [
                "\"use strict\"",
                "const path = require(\"node:path\")",
                "const fs = require(\"node:fs/promises\")",
                "const fs2 = require(\"node:fs\")",
                "",
            ]
        );
        assert_eq!(lines[6], "function pathInside2(folder, name) {");
        assert_eq!(
            lines[7],
            "\tconst real = (file) => (fs2.existsSync(file) ? fs2.realpathSync(file) : path.resolve(file))"
        );
        assert!(changed.contains(": \"no-such-file\")"));
        assert!(
            changed.contains("\treturn fs.readFile(pathInside2(\"reports\", req.query.name))\r\n")
        );
        assert_eq!(
            changed.matches('\n').count(),
            changed.matches("\r\n").count()
        );

        // A second finding in the file uses the function that the first one brought.
        let typed = "import fs from 'fs';\nimport path from 'path';\n\n\nfs.readFile(path.join('reports', req.query.name), done);\n";
        finding.file = "app.ts".to_owned();
        let once = materialize_fix(&finding, typed, &recipe).unwrap();
        assert!(once.contains("function pathInside(folder: string, name: unknown) {\n"));
        let next = "fs.readFile(path.join('drafts', req.query.name), done);\n";
        let line = once.lines().count() as u32 + 1;
        (finding.source.line, finding.trace[0].line) = (line, line);
        let twice = materialize_fix(&finding, &format!("{once}{next}"), &recipe).unwrap();
        let next = "fs.readFile(pathInside('drafts', req.query.name), done);\n";
        assert_eq!(twice, format!("{once}{next}"));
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
        assert!(changed.contains("= urlOnBaseHost(rest + url.search, UPSTREAMS[alias]);"));
        assert!(!names_the_sandbox(&changed));

        let fixed = "export default { async fetch(request) {\n  const incoming = new URL(request.url);\n  const upstream = new URL(incoming.pathname + incoming.search, \"https://bytebury.com\");\n  return fetch(upstream.toString());\n} };\n";
        finding.sink.line = 4;
        let changed = materialize_fix(&finding, fixed, &recipe).unwrap();
        assert!(changed.contains(
            "= urlOnBaseHost(incoming.pathname + incoming.search, \"https://bytebury.com\");"
        ));

        let load_balancer = "const http = require('http');\nconst targets = ['http://localhost:4000', 'http://localhost:4001'];\nlet i = 0;\nhttp.createServer((req) => {\n  const target = targets[i++ % targets.length];\n  const url = new URL(req.url, target);\n  return http.request(url);\n});\n";
        finding.sink.api = "http.request".to_owned();
        finding.sink.arg = "url".to_owned();
        finding.sink.line = 7;
        let changed = materialize_fix(&finding, load_balancer, &recipe).unwrap();
        assert!(changed.contains("= urlOnBaseHost(req.url, target);"));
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
        assert!(changed.contains("client.get(publicUrl(targetUrl), {"));
        assert!(changed.contains("}, lookup: publicLookup"));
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
            changed
                .contains("http.get(publicUrl(targetUrl), { lookup: publicLookup }, response =>")
        );

        let dynamic =
            "const http = require('http');\nhttp.get(targetUrl, requestOptions, callback);\n";
        assert!(materialize_fix(&finding, dynamic, &recipe).is_none());
        let options_only =
            "const http = require('http');\nhttp.get({ hostname: req.query.host }, callback);\n";
        assert!(materialize_fix(&finding, options_only, &recipe).is_none());

        // These may follow a redirect to an address, for which no lookup is made.
        finding.sink.line = 3;
        for (import, client, declines) in [
            ("const axios = require('axios');", "axios", true),
            ("import got from 'got';", "got", true),
            ("const api = require('axios').create();", "api", true),
            (
                "const axios = require('axios'); const api = axios.create();",
                "api",
                true,
            ),
            (
                "const { https } = require('follow-redirects');",
                "https",
                true,
            ),
            ("const web = require('node:https');", "web", false),
            ("", "require('node:https')", false),
            ("", "require('follow-redirects').https", true),
            ("const axios = require('axios'); axios", "  ", true),
            (
                "const web = url.startsWith('https') ? https : http;",
                "web",
                false,
            ),
        ] {
            let source = format!(
                "const express = require('express');\n{import}\n{client}.get(targetUrl);\n"
            );
            let changed = materialize_fix(&finding, &source, &recipe);
            assert_eq!(changed.is_none(), declines, "{import}");
        }
        for (module, declines) in [("axios", true), ("./client", true), ("https", false)] {
            let source = format!(
                "const express = require('express');\nconst {{ get }} = require('{module}');\nget(targetUrl);\n"
            );
            let changed = materialize_fix(&finding, &source, &recipe);
            assert_eq!(changed.is_none(), declines, "{module}");
        }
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
        assert!(changed.contains("axios.get(publicUrl(videoURL).href, {"));
        assert!(changed.contains("httpAgent: httpAgent, httpsAgent: httpsAgent, proxy: false"));
        assert!(changed.contains("responseType: 'stream'"));
        assert!(changed.contains("timeout: 10000"));
        assert!(changed.contains("maxRedirects: 5"));
        assert!(changed.contains("const httpAgent = publicAgent(http.Agent);"));
        assert!(changed.contains("const httpsAgent = publicAgent(https.Agent);"));

        // The agents are made when the file is loaded, and it may import their modules late.
        let source = "const axios = require('axios');\nconst app = require('express')();\nconst http = require('http');\nconst server = http.createServer(app);\napp.get('/', (req) => axios.get(req.query.url));\n";
        finding.sink.line = 5;
        finding.sink.arg = "req.query.url".to_owned();
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        let place = |text: &str| changed.find(text).unwrap();
        assert!(place("const http = ") < place("publicAgent(http.Agent)"));
        assert!(place("publicAgent(http.Agent)") < place("const server = "));
        // An import in a function, in a comment or further down is not there for the others.
        for more in [
            "function start(app) {\n  const http = require('http');\n  http.createServer(app);\n}\n",
            "function start(app) {\nconst http = require('http');\nhttp.createServer(app);\n}\n",
            "if (require.main === module) {\nconst http = require('http');\nhttp.createServer(app);\n}\n",
            "app.listen(1);\nconst http = require('http');\nhttp.createServer(app);\n",
        ] {
            let source =
                format!("const axios = require('axios');\n{more}axios.get(req.query.url);\n");
            finding.sink.line = source.lines().count() as u32;
            let changed = materialize_fix(&finding, &source, &recipe).unwrap();
            let top = changed.split(more).next().unwrap();
            assert!(
                top.contains("const nodeHttp = require('http');"),
                "{changed}"
            );
            assert!(top.contains("publicAgent(nodeHttp.Agent)"), "{changed}");
        }
        let source = "const axios = require('axios');\naxios.get(req.query.url);\n/*\nconst http = require('http');\n*/\n";
        finding.sink.line = 2;
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        assert!(changed.ends_with("\n/*\nconst http = require('http');\n*/\n"));
        assert!(changed.contains("const http = require('http');\nconst https = "));
        // One statement may import all.
        let source = "var axios = require('axios'),\n    http = require('http');\naxios.get(req.query.url);\n";
        finding.sink.line = 3;
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        assert!(changed.starts_with(
            "var axios = require('axios'),\n    http = require('http');\nconst dns = "
        ));
    }

    #[test]
    fn the_agents_connect_to_no_address_that_is_not_public() {
        let helper =
            CodeStyle::of("a.js", "a();\n").dressed(&format!("{PUBLIC_LOOKUP}\n\n{PUBLIC_AGENTS}"));
        run_in_node(&format!(
            r"const assert = require('assert');
const [__jss_dns, __jss_http, __jss_https, __jss_net] = ['dns', 'http', 'https', 'net'].map(require);
for (const {{ Agent }} of [__jss_http, __jss_https]) {{
  Agent.prototype.createConnection = function connect(options) {{ return [this, options.host]; }};
}}
{helper}
for (const agent of [__jss_httpAgent, __jss_httpsAgent]) {{
  assert.strictEqual(agent.options.lookup, __jss_publicLookup);
  for (const host of ['127.0.0.1', '::1', '[::1]', '::ffff:7f00:1', '169.254.169.254']) {{
    let result;
    assert.strictEqual(agent.createConnection({{ host }}, (error) => {{ result = error.message; }}), undefined);
    assert.strictEqual(result, 'blocked address', host);
  }}
  for (const host of ['1.1.1.1', 'example.com']) {{
    assert.deepStrictEqual(agent.createConnection({{ host }}, assert.fail), [agent, host]);
  }}
}}
let failed;
__jss_http.get({{ host: '127.0.0.1', port: 9, agent: __jss_httpAgent }}).on('error', (error) => {{ failed = error.message; }});
process.on('exit', () => assert.strictEqual(failed, 'blocked address'));
"
        ));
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

    /// Steps of a trace, each at the place of a text in `source`.
    fn way(source: &str, steps: &[(&str, &str)]) -> Vec<TraceStep> {
        let steps = steps.iter().map(|(text, note)| {
            let before = &source[..source.find(text).unwrap()];
            TraceStep {
                file: None,
                line: before.matches('\n').count() as u32 + 1,
                col: (before.len() - before.rfind('\n').map_or(0, |at| at + 1)) as u32 + 1,
                note: (*note).to_owned(),
            }
        });
        steps.collect()
    }

    #[test]
    fn a_request_whose_argument_may_be_an_object_gets_no_lookup() {
        let mut finding = finding(1);
        finding.class = VulnClass::Ssrf;
        finding.source.expr = "req.query".to_owned();
        let parse = "through url.parse()";
        for (source, steps, declines) in [
            ("GET(req.query.url, done);\n", vec![], false),
            (
                "GET(url.parse(req.query.url), done);\n",
                vec![("url.p", parse)],
                true,
            ),
            (
                "const options = url.parse(req.query.url);\noptions.headers = {};\nGET(options, done);\n",
                vec![("url.p", parse), ("options", "assigned to `options`")],
                true,
            ),
            (
                "const target = url.parse(req.url, true).query.url;\nGET(target, done);\n",
                vec![("url.p", parse), ("target", "assigned to `target`")],
                false,
            ),
            (
                "const { query } = url.parse(req.url, true);\nGET(query.url, done);\n",
                vec![("url.p", parse), ("query", "assigned to `query`")],
                false,
            ),
            (
                "const options = {\n  host: req.query.host,\n};\nGET(options, done);\n",
                vec![("options", "assigned to `options`")],
                true,
            ),
            (
                "const options: http.RequestOptions = { host: req.query.host };\nGET(options, done);\n",
                vec![("options", "assigned to `options`")],
                true,
            ),
            (
                "const target = `http://${req.query.host}/`;\nGET(target, done);\n",
                vec![("target", "assigned to `target`")],
                false,
            ),
            (
                "const target = new URL(req.query.url);\nGET(target, done);\n",
                vec![
                    ("new URL", "through new URL()"),
                    ("target", "assigned to `target`"),
                ],
                false,
            ),
            (
                "const target = req.query.url.trim();\nGET(target, done);\n",
                vec![
                    ("req", "through .trim()"),
                    ("target", "assigned to `target`"),
                ],
                false,
            ),
            (
                "function load(target, done) {\n  GET(target, done);\n}\nload(req.query.url, (page) => { show(page); });\n",
                vec![
                    ("load(req", "passed to `load()`"),
                    ("target", "assigned to `target`"),
                ],
                false,
            ),
            (
                "function load(options, done) {\n  GET(options, done);\n}\nload({ host: req.query.host }, done);\n",
                vec![
                    ("load({", "passed to `load()`"),
                    ("options", "assigned to `options`"),
                ],
                true,
            ),
            (
                "const target = pick(req);\nGET(target, done);\n",
                vec![
                    ("pick", "returned by `pick()`"),
                    ("target", "assigned to `target`"),
                ],
                true,
            ),
        ] {
            let trace = way(source, &steps);
            for (api, call, operator) in [
                (
                    "http.get",
                    "http.get",
                    FixOperator::PinNodeRequestSocketLookup,
                ),
                (
                    "http-client.request",
                    "axios.request",
                    FixOperator::PinAxiosSocketLookup,
                ),
            ] {
                let source = source.replace("GET", call).replace(", done);\n}", ");\n}");
                let source = if call == "http.get" {
                    source
                } else {
                    source.replace(", done", "")
                };
                let line = source.lines().position(|line| line.contains(call)).unwrap();
                finding.sink.line = line as u32 + 1;
                finding.sink.api = api.to_owned();
                finding.trace.clone_from(&trace);
                let recipe = typed_recipe("ssrf", "", operator);
                let changed = materialize_fix(&finding, &source, &recipe);
                assert_eq!(changed.is_none(), declines, "{source}");
                // What another file does to the value stands there.
                if let Some(step) = finding
                    .trace
                    .iter_mut()
                    .find(|step| !step.note.contains('.'))
                {
                    step.file = Some("lib/other.js".to_owned());
                    assert_eq!(materialize_fix(&finding, &source, &recipe), None);
                    let read = |file: &str| (file == "lib/other.js").then(|| source.clone());
                    let there = Path::new("");
                    let there = super::materialize_fix(&finding, &source, &recipe, there, &read);
                    assert_eq!(there, changed);
                }
            }
        }
    }

    #[test]
    fn a_comma_may_stand_behind_the_last_argument_of_a_request() {
        let mut finding = finding(2);
        finding.class = VulnClass::Ssrf;
        for (api, operator, source, expected) in [
            (
                "http-client.get",
                FixOperator::PinAxiosSocketLookup,
                "run();\naxios.get(\n  target,\n  { timeout: 4000 },\n);\n",
                "axios.get(\n  publicUrl(target).href,\n  { timeout: 4000, httpAgent: httpAgent, httpsAgent: httpsAgent, proxy: false },\n);\n",
            ),
            (
                "http-client.get",
                FixOperator::PinAxiosSocketLookup,
                "run();\naxios.get(\n  target,\n);\n",
                "axios.get(\n  publicUrl(target).href, { httpAgent: httpAgent, httpsAgent: httpsAgent, proxy: false },\n);\n",
            ),
            (
                "http.get",
                FixOperator::PinNodeRequestSocketLookup,
                "run();\nhttp.get(target, done, );\n",
                "http.get(publicUrl(target), { lookup: publicLookup }, done, );\n",
            ),
        ] {
            finding.sink.api = api.to_owned();
            let recipe = typed_recipe("ssrf", "", operator);
            let changed = materialize_fix(&finding, source, &recipe).unwrap();
            assert!(changed.ends_with(expected), "{changed}");
        }
        finding.sink.api = "http.get".to_owned();
        let recipe = typed_recipe("ssrf", "", FixOperator::PinNodeRequestSocketLookup);
        for call in ["http.get()", "http.get(a, {}, b, c)"] {
            let source = format!("run();\n{call};\n");
            assert_eq!(materialize_fix(&finding, &source, &recipe), None, "{call}");
        }
    }

    #[test]
    fn a_base_of_the_program_stands_before_an_address_or_in_its_place() {
        let mut finding = finding(1);
        finding.class = VulnClass::Ssrf;
        finding.source.expr = "req.query".to_owned();
        let assigned = "assigned to `target`";
        for (source, arg, steps, base) in [
            (
                "get(new URL(req.query.path, API));\n",
                "new URL(req.query.path, API)",
                vec![],
                Some("API"),
            ),
            (
                "get(url.resolve(API, req.query.path));\n",
                "url.resolve(API, req.query.path)",
                vec![],
                Some("API"),
            ),
            (
                "const target = new URL(\n  req.query.path,\n  API,\n).toString();\nget(target);\n",
                "target",
                vec![("new URL", "through new URL()"), ("target", assigned)],
                Some("API"),
            ),
            (
                "get(load(new URL(req.query.path, API).href));\n",
                "target",
                vec![("new URL", "through new URL()")],
                Some("API"),
            ),
            (
                "let target = req.query.url;\nif (target.startsWith('/')) target = new URL(target, API).href;\nget(target);\n",
                "target",
                vec![("target", assigned)],
                Some("API"),
            ),
            (
                "const target = req.query.url || API;\nget(target);\n",
                "target",
                vec![("target", assigned)],
                Some("API"),
            ),
            (
                "const API = 'http://localhost:7003/page';\nget(req.query.url ?? API);\n",
                "req.query.url ?? API",
                vec![],
                Some("API"),
            ),
            (
                "get(req.query.url || 'http://cms:80/');\n",
                "req.query.url || 'http://cms:80/'",
                vec![],
                Some("'http://cms:80/'"),
            ),
            // The request alone gives these.
            ("get(req.query.url);\n", "req.query.url", vec![], None),
            (
                "const target = (req.query || {}).url;\nget(target);\n",
                "target",
                vec![("target", assigned)],
                None,
            ),
            (
                "const target = join(req.query.url || '/', scoped);\nget(target);\n",
                "target",
                vec![("target", assigned)],
                None,
            ),
            (
                "const target = String(req.query.url || '')\n  .trim()\nif (!target) {\n  leave(String(name || 'none'))\n}\nget(target)\n",
                "target",
                vec![("target", assigned)],
                None,
            ),
            (
                "get(pick(req.query.url || `${API}/page`, 2));\n",
                "pick(req.query.url || `${API}/page`, 2)",
                vec![],
                Some("`${API}/page`"),
            ),
            (
                "async function image(target) {\n  target = new URL(target, API);\n}\nasync function page(req) {\n  const target = req.query.url;\n  get(target);\n}\n",
                "target",
                vec![("target = req", assigned)],
                None,
            ),
            (
                "const target = new URL(req.query.url);\nget(target.href);\n",
                "target.href",
                vec![("new URL", "through new URL()"), ("target", assigned)],
                None,
            ),
            (
                "const PAGE = 'https://news.example.com/';\nget(req.query.url || PAGE);\n",
                "req.query.url || PAGE",
                vec![],
                None,
            ),
            (
                "get(String(req.query.url || ''));\n",
                "String(req.query.url || '')",
                vec![],
                None,
            ),
            (
                "get(req.query.url || req.query.link);\n",
                "req.query.url || req.query.link",
                vec![],
                None,
            ),
            (
                "get(new URL(req.url, 'http://localhost').searchParams.get('url'));\n",
                "new URL(req.url, 'http://localhost').searchParams.get('url')",
                vec![
                    ("new URL", "through new URL()"),
                    ("new URL", "read by .get()"),
                ],
                None,
            ),
            (
                "const own = new URL(req.url, 'http://localhost');\nconst target = own.searchParams.get('url');\nget(target);\n",
                "target",
                vec![
                    ("new URL", "through new URL()"),
                    ("own", "assigned to `own`"),
                    ("own.s", "read by .get()"),
                    ("target", assigned),
                ],
                None,
            ),
            (
                "const target = req.query.url;\nconst icon = new URL(find('link'), target);\nget(target);\n",
                "target",
                vec![("target", assigned)],
                None,
            ),
        ] {
            finding.sink.arg = arg.to_owned();
            finding.trace = way(source, &steps);
            let found = base_of_the_program(&finding, |file| {
                (file == "route.js").then(|| source.to_owned())
            });
            assert_eq!(found.as_deref(), base, "{source}");
        }
        // The value gets its base before another file sends it.
        let source = "load(new URL(req.query.path, API));\n";
        finding.sink.arg = "target".to_owned();
        finding.trace = way(source, &[("new URL", "through new URL()")]);
        finding.sink.file = Some("lib/load.js".to_owned());
        let text_of = |file: &str| match file {
            "route.js" => Some(source.to_owned()),
            _ => Some("exports.load = (target) => get(target);\n".to_owned()),
        };
        assert_eq!(
            base_of_the_program(&finding, text_of).as_deref(),
            Some("API")
        );
    }

    #[test]
    fn trusted_base_operator_takes_a_setting_with_a_default_and_a_constant_of_another_file() {
        let recipe = typed_recipe("ssrf", "", FixOperator::AnchorSsrfToTrustedUrlBase);
        let mut finding = finding(2);
        finding.class = VulnClass::Ssrf;
        finding.sink.api = "fetch".to_owned();
        for (first, base, takes) in [
            (
                "const API = process.env.API_URL || 'http://localhost:7003';",
                "API",
                true,
            ),
            (
                "const API = process.env.API_URL ?? 'http://localhost:7003';",
                "API",
                true,
            ),
            ("const { API } = require('./config');", "API", true),
            ("import config from '../config.js';", "config.api.url", true),
            ("const API = process.env.API_URL;", "API", false),
            (
                "const API = req.query.base || 'http://localhost:7003';",
                "API",
                false,
            ),
            (
                "const API = process.env.API_URL || req.query.base;",
                "API",
                false,
            ),
            (
                "const { request } = require('some-package');",
                "request.base",
                false,
            ),
        ] {
            let source = format!("{first}\nfetch(new URL(req.query.path, {base}));\n");
            let changed = materialize_fix(&finding, &source, &recipe);
            let call = format!("fetch(urlOnBaseHost(req.query.path, {base}));");
            assert_eq!(
                changed.is_some_and(|text| text.contains(&call)),
                takes,
                "{first}"
            );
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
        assert!(changed.contains("new Set(['api.service.test'])"));
        assert!(changed.contains("return allowedFetch(req.query.url)"));
        assert!(changed.contains("redirect: 'manual'"));

        let generic = "async function handler(req) { return fetch(req.query.url) }\n";
        finding.sink.line = 1;
        assert!(materialize_fix(&finding, generic, &recipe).is_none());
    }
}

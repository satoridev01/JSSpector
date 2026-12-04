//! Runtime for public deterministic recipes.
//!
//! Recipes select operators compiled into JSSpector. They never provide source to execute. Each
//! operator is deliberately conservative: an ambiguous structural match produces no candidate,
//! and every candidate is still untrusted until the ordinary dynamic fix proof accepts it.

use std::ops::Range;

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
    let (path_namespace, binding) = path_namespace_for_operator(source)?;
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

/// Reuse an existing `path` namespace or introduce an operator-owned one without colliding with
/// application identifiers. The source syntax selects ESM versus CommonJS; the subsequent parse,
/// build and dynamic proof reject a wrong inference before the candidate can be accepted.
fn path_namespace_for_operator(source: &str) -> Option<(&'static str, Option<&'static str>)> {
    if has_path_namespace(source) {
        return Some(("path", None));
    }
    if find_word(source, "__jssPath").is_some() {
        return None;
    }
    let esm = source.lines().any(|line| {
        let line = line.trim_start();
        line.starts_with("import ") || line.starts_with("export ")
    });
    Some((
        "__jssPath",
        Some(if esm {
            "import * as __jssPath from 'node:path';\n"
        } else {
            "const __jssPath = require('node:path');\n"
        }),
    ))
}

fn fs_namespace_for_operator(source: &str) -> Option<(&'static str, Option<&'static str>)> {
    if has_fs_namespace(source) {
        return Some(("fs", None));
    }
    if find_word(source, "__jssFs").is_some() {
        return None;
    }
    let esm = source.lines().any(|line| {
        let line = line.trim_start();
        line.starts_with("import ") || line.starts_with("export ")
    });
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
    if !simple_member_expression(expression) {
        return None;
    }
    let at = line_range(source, finding.source.line as usize)?;
    let line = source.get(at.clone())?;
    let (call, root) = path_call_with_request(line, expression)
        .or_else(|| literal_path_template_with_request(line, expression))?;
    let (path_namespace, path_binding) = path_namespace_for_operator(source)?;
    let (fs_namespace, fs_binding) = fs_namespace_for_operator(source)?;
    let replacement = format!(
        "(() => {{ const __jssRoot = {fs_namespace}.realpathSync({path_namespace}.resolve({root})); const __jssTarget = {fs_namespace}.realpathSync({path_namespace}.resolve(__jssRoot, String({expression}).replace(/^[\\\\/]+/, ''))); const __jssRelative = {path_namespace}.relative(__jssRoot, __jssTarget); if (__jssRelative === '..' || __jssRelative.startsWith('..' + {path_namespace}.sep) || {path_namespace}.isAbsolute(__jssRelative)) throw new Error('invalid path'); return __jssTarget; }})()"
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
    if finding.class != VulnClass::Xss
        || !matches!(
            sink_callee(finding).as_str(),
            "innerHTML" | "outerHTML" | "insertAdjacentHTML" | "send" | "end" | "write" | "html"
        )
    {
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
    if !unambiguous_html_text_context(line, target.clone()) {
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
        "String({expression}).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#39;')"
    );
    let mut changed_line = line.to_owned();
    changed_line.replace_range(target.clone(), &replacement);
    let mut changed = source.to_owned();
    changed.replace_range(at, &changed_line);
    (changed != source).then_some(changed)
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
    (expression_matches(line.get(expression.clone())?, identifier).len() == 1)
        .then_some((at, expression))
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

fn unambiguous_html_text_context(line: &str, target: Range<usize>) -> bool {
    let Some(before) = line.get(..target.start) else {
        return false;
    };
    let Some(after) = line.get(target.end..) else {
        return false;
    };
    let lower = before.to_ascii_lowercase();
    let open = |tag: &str| lower.rfind(&format!("<{tag}"));
    let close = |tag: &str| lower.rfind(&format!("</{tag}"));
    if ["script", "style"]
        .into_iter()
        .any(|tag| open(tag).is_some_and(|start| close(tag).is_none_or(|end| start > end)))
        || lower
            .rfind("<!--")
            .is_some_and(|start| lower.rfind("-->").is_none_or(|end| start > end))
    {
        return false;
    }
    let last_open = before.rfind('<');
    let last_close = before.rfind('>');
    if last_open.is_some_and(|start| last_close.is_none_or(|end| start > end)) {
        return false;
    }
    let nearby = format!(
        "{}{}",
        before.to_ascii_lowercase(),
        after.to_ascii_lowercase()
    );
    !nearby.contains("javascript:")
        && !nearby.contains("data:text/html")
        && !nearby.contains("srcdoc")
        && !nearby.contains("onerror=")
        && !nearby.contains("onclick=")
}

/// Replace a raw global fetch with a socket-pinned HTTP(S) implementation. The emitted helper is
/// compiled code owned by JSSpector, not recipe text. It validates literal and DNS addresses,
/// normalizes IPv4-mapped IPv6, reuses the checked lookup for the actual socket, and revalidates
/// every redirect while returning a native Response-compatible value.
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
    let imports = if source
        .lines()
        .any(|line| line.trim_start().starts_with("import "))
    {
        "import * as __jssHttp from 'node:http';\nimport * as __jssHttps from 'node:https';\nimport * as __jssDns from 'node:dns';\nimport * as __jssNet from 'node:net';\n"
    } else {
        "const __jssHttp = require('node:http');\nconst __jssHttps = require('node:https');\nconst __jssDns = require('node:dns');\nconst __jssNet = require('node:net');\n"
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
for (const [address, prefix] of [['::',128],['::1',128],['64:ff9b::',96],['100::',64],['2001:db8::',32],['fc00::',7],['fe80::',10],['ff00::',8]]) __jssBlocked.addSubnet(address, prefix, 'ipv6');
function __jssAddress(address) { const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address); return mapped ? [mapped[1], 'ipv4'] : [address, __jssNet.isIP(address) === 6 ? 'ipv6' : 'ipv4']; }
function __jssIsPublic(address) { const [normalized, family] = __jssAddress(address); return __jssNet.isIP(normalized) !== 0 && !__jssBlocked.check(normalized, family); }
function __jssLookup(hostname, options, callback) {
  const lookupOptions = typeof options === 'object' ? options : {};
  __jssDns.lookup(hostname, { ...lookupOptions, all: true, verbatim: true }, (error, addresses) => {
    if (error) return callback(error);
    if (!addresses.length || addresses.some(({ address }) => !__jssIsPublic(address))) return callback(new Error('blocked address'));
    if (lookupOptions.all) return callback(null, addresses);
    const selected = addresses.find(({ family }) => family === 4) || addresses[0];
    callback(null, selected.address, selected.family);
  });
}
async function __jssSafeFetch(raw, init = {}, redirects = 0) {
  if (redirects > 5) throw new Error('too many redirects');
  const target = new URL(String(raw));
  if (!['http:', 'https:'].includes(target.protocol) || target.username || target.password) throw new Error('blocked URL');
  const literal = target.hostname.replace(/^\[|\]$/g, '');
  if (__jssNet.isIP(literal) && !__jssIsPublic(literal)) throw new Error('blocked address');
  const transport = target.protocol === 'https:' ? __jssHttps : __jssHttp;
  return new Promise((resolve, reject) => {
    const request = transport.request(target, { method: init.method || 'GET', headers: init.headers, lookup: __jssLookup }, (upstream) => {
      if (upstream.statusCode >= 300 && upstream.statusCode < 400 && upstream.headers.location) { upstream.resume(); __jssSafeFetch(new URL(upstream.headers.location, target), init, redirects + 1).then(resolve, reject); return; }
      const chunks = [];
      upstream.on('data', (chunk) => chunks.push(chunk));
      upstream.on('end', () => resolve(new Response(Buffer.concat(chunks), { status: upstream.statusCode, headers: upstream.headers })));
    });
    request.on('error', reject);
    if (init.body != null) request.write(init.body);
    request.end();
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
    source.contains("require('path')")
        || source.contains("require(\"path\")")
        || source.contains("require('node:path')")
        || source.contains("require(\"node:path\")")
        || source.contains("import path from 'path'")
        || source.contains("import path from \"path\"")
        || source.contains("import path from 'node:path'")
        || source.contains("import path from \"node:path\"")
        || source.contains("import * as path from 'path'")
        || source.contains("import * as path from \"path\"")
        || source.contains("import * as path from 'node:path'")
        || source.contains("import * as path from \"node:path\"")
}

fn has_fs_namespace(source: &str) -> bool {
    source.contains("require('fs')")
        || source.contains("require(\"fs\")")
        || source.contains("require('node:fs')")
        || source.contains("require(\"node:fs\")")
        || source.contains("import fs from 'fs'")
        || source.contains("import fs from \"fs\"")
        || source.contains("import fs from 'node:fs'")
        || source.contains("import fs from \"node:fs\"")
        || source.contains("import * as fs from 'fs'")
        || source.contains("import * as fs from \"fs\"")
        || source.contains("import * as fs from 'node:fs'")
        || source.contains("import * as fs from \"node:fs\"")
}

fn path_call_with_request(line: &str, expression: &str) -> Option<(Range<usize>, String)> {
    for callee in ["path.join", "path.resolve"] {
        for (start, _) in line.match_indices(callee) {
            let open = start + callee.len() + line.get(start + callee.len()..)?.find('(')?;
            let close = matching_paren(line, open)?;
            let arguments = split_top_level(line.get(open + 1..close)?, ',')?;
            if let [root, candidate] = arguments.as_slice()
                && candidate.trim() == expression
            {
                let root = root.trim();
                if !root.is_empty() && !root.contains([';', '\n', '\r']) {
                    return Some((start..close + 1, root.to_owned()));
                }
            }
        }
    }
    None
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
        let source = "const fs = require('node:fs')\nconst path = require('node:path')\nconst file = path.join(PUBLIC, req.params.name)\nfs.readFile(file, done)\n";
        let mut finding = finding(3);
        finding.class = VulnClass::PathTraversal;
        finding.source.expr = "req.params.name".to_owned();
        finding.source.line = 3;
        finding.sink.api = "fs.readFile".to_owned();
        let recipe = typed_recipe(
            "path-traversal",
            "readFile",
            FixOperator::ConstrainPathToCanonicalRoot,
        );
        let changed = materialize_fix(&finding, source, &recipe).unwrap();
        assert!(changed.contains("fs.realpathSync(path.resolve(PUBLIC))"));
        assert!(changed.contains("path.relative(__jssRoot, __jssTarget)"));

        finding.sink.api = "fs.writeFile".to_owned();
        assert!(materialize_fix(&finding, source, &recipe).is_none());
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
        assert!(changed.contains("<h1>Hello ${String(req.query.name)"));
        assert!(changed.contains("replace(/&/g, '&amp;')"));
        assert!(changed.contains("replace(/'/g, '&#39;')"));
        assert!(changed.contains("</h1>"));
    }

    #[test]
    fn html_text_operator_follows_one_trace_and_preserves_a_fallback_expression() {
        let source = "const errorDescription = c.req.query(\"error_description\")\nreturn c.html(`\n  <p>${errorDescription || error || \"No authorization code returned.\"}</p>\n`)\n";
        let mut finding = finding(2);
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
                line: 3,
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
            "${String(errorDescription || error || \"No authorization code returned.\").replace(/&/g, '&amp;')"
        ));
        assert!(!changed.contains("${String(errorDescription).replace"));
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
        assert!(changed.contains("new Response(Buffer.concat(chunks)"));
        assert!(!changed.contains("['::ffff:0:0',"));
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

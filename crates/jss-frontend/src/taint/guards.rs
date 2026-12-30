//! Guards: conditions that, once they hold, make a value safe (for some classes).
//!
//! `if (!isValid(x)) return;` cleans `x` after the `if`; `if (isValid(x)) { ... }` cleans it inside
//! the block. Which calls validate comes from the packs (`sanitizers.validators`); the shapes
//! (negation, `||` after an exit, `&&` inside a block, `typeof`, equality with a literal) are
//! language-level. Values are named by access path (`x`, `req.query.id`).
//!
//! A clean fact says for which vulnerability classes the value is safe: a numeric or allowlist
//! check is safe everywhere, `!p.includes('..')` only for paths, an anchored regex for the
//! classes whose dangerous characters it excludes, a format check such as `isURL` for none.

use jss_core::VulnClass;
use oxc_ast::ast::{
    Argument, BinaryOperator, Expression, LogicalOperator, Statement, UnaryOperator,
};

use super::models::{has, model};
use super::{ClassMask, class_bit};

/// Every class.
pub const ALL: ClassMask = ClassMask::MAX;

/// What a guard established about a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fact {
    /// Validated: no longer attacker-controlled in a useful way for these classes
    /// (bits of [`class_bit`]; [`ALL`] for every class).
    Clean(ClassMask),
    /// Inside a base (`p.startsWith(base + sep)`): clean for these classes, unless one of
    /// these access paths of the base holds attacker data (a base the attacker chose
    /// confines nothing).
    Contained(ClassMask, Vec<String>),
    /// Known to be a string (or number/boolean), never an object.
    Scalar,
    /// Known not to start with `-` (`if (p.startsWith('-')) throw`): no argument injection.
    NoLeadingDash,
    /// A relative path known not to climb (`rel.startsWith('..')` was false): the walker
    /// turns it into containment of what `rel` was computed from (`path.relative(base, file)`).
    /// Also the parts of a path (`file.split('/')`), none of which is `..`.
    NoUpward,
    /// Not `..` itself (`rel === '..'` was false), and not something below it
    /// (`rel.startsWith('../')` was false): each says little, both together [`Fact::NoUpward`].
    NotParent,
    NotBelowParent,
    /// Equal to a value the server holds: a constant (`x === 'a'`) or a member of a set it
    /// holds (`HOSTS.has(x)`). Clean for every class; for a URL's host, the URL goes there.
    Allowed,
    /// An address that passed a check which other hosts pass too: where the test stands, and
    /// what it asks ([`jss_core::LooseCheck::note`]).
    Loose(u32, String),
}

thread_local! {
    /// Functions whose bodies proved a check (a predicate summary; this file's or our other
    /// files'): what they check comes from those summaries, not from their names
    /// (`isWithin(base, p)` confines `p` to the caller's `base`, not to anything).
    static ANALYZED: std::cell::RefCell<std::collections::BTreeSet<String>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}

/// The functions whose checks come from their summaries, for the file being walked.
pub fn set_analyzed(names: impl IntoIterator<Item = String>) {
    ANALYZED.with(|a| {
        let mut a = a.borrow_mut();
        a.clear();
        a.extend(names);
    });
}

/// Whether a call names an analyzed function directly (`isInside(f, base)`).
fn analyzed_callee(call: &oxc_ast::ast::CallExpression<'_>) -> bool {
    matches!(call.callee.get_inner_expression(), Expression::Identifier(id)
        if ANALYZED.with(|a| a.borrow().contains(id.name.as_str())))
}

/// Longest access path a key is built for: no guard or pack name has more segments, and a
/// longer chain (`x.a.a.a...`) would cost its length squared at every level.
const MAX_KEY_SEGMENTS: usize = 32;

/// The access path of an identifier or a chain of static members: `req.query.id`.
pub fn path_key(expr: &Expression<'_>) -> Option<String> {
    path_key_within(expr, MAX_KEY_SEGMENTS)
}

fn path_key_within(expr: &Expression<'_>, budget: usize) -> Option<String> {
    let budget = budget.checked_sub(1)?;
    match expr.get_inner_expression() {
        Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
        Expression::StaticMemberExpression(m) => Some(format!(
            "{}.{}",
            path_key_within(&m.object, budget)?,
            m.property.name.as_str()
        )),
        Expression::ComputedMemberExpression(m) => match m.expression.get_inner_expression() {
            Expression::StringLiteral(lit) => Some(format!(
                "{}.{}",
                path_key_within(&m.object, budget)?,
                lit.value.as_str()?
            )),
            _ => None,
        },
        Expression::ChainExpression(chain) => {
            chain
                .expression
                .as_member_expression()
                .and_then(|m| match m {
                    oxc_ast::ast::MemberExpression::StaticMemberExpression(s) => Some(format!(
                        "{}.{}",
                        path_key_within(&s.object, budget)?,
                        s.property.name.as_str()
                    )),
                    _ => None,
                })
        }
        _ => None,
    }
}

/// [`path_key`] of a member expression.
pub fn member_key(member: &oxc_ast::ast::MemberExpression<'_>) -> Option<String> {
    use oxc_ast::ast::MemberExpression as M;
    let property = match member {
        M::StaticMemberExpression(s) => s.property.name.as_str().to_owned(),
        M::ComputedMemberExpression(c) => match c.expression.get_inner_expression() {
            Expression::StringLiteral(lit) => lit.value.as_str()?.to_owned(),
            _ => return None,
        },
        M::PrivateFieldExpression(_) => return None,
    };
    Some(format!("{}.{property}", path_key(member.object())?))
}

/// The facts that hold when `test` evaluates to `truth`.
pub fn facts(test: &Expression<'_>, truth: bool, out: &mut Vec<(String, Fact)>) {
    match test.get_inner_expression() {
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
            facts(&u.argument, !truth, out);
        }
        Expression::LogicalExpression(l) => match (l.operator, truth) {
            // `!(a || b)`: neither holds; `a && b`: both hold.
            (LogicalOperator::Or, false) | (LogicalOperator::And, true) => {
                facts(&l.left, truth, out);
                facts(&l.right, truth, out);
            }
            // `a || b` held (or `a && b` failed): only what both sides establish.
            (LogicalOperator::Or, true) | (LogicalOperator::And, false) => {
                let (mut left, mut right) = (Vec::new(), Vec::new());
                facts(&l.left, truth, &mut left);
                facts(&l.right, truth, &mut right);
                // `p === base || p.startsWith(base + sep)`: equal to the base is as confined as
                // under it, so an equality with another value takes the other side's fact
                // about `p` (it establishes nothing alone).
                for key in equal_operands(&l.left, truth) {
                    left.extend(right.iter().filter(|(k, _)| *k == key).cloned());
                }
                for key in equal_operands(&l.right, truth) {
                    right.extend(left.iter().filter(|(k, _)| *k == key).cloned());
                }
                // What both sides establish about a path, the weaker of the two: falsy (clean)
                // or a string is never an object (`!x || typeof x === 'string'`). Each fact once:
                // a chain of `||` would otherwise multiply them at every level.
                dedup(&mut left);
                dedup(&mut right);
                for (key, fact) in &left {
                    let other = right.iter().filter(|(k, _)| k == key).map(|(_, f)| f);
                    for theirs in other {
                        if let Some(met) = meet(fact, theirs)
                            && !out.iter().any(|(k, f)| k == key && *f == met)
                        {
                            out.push((key.clone(), met));
                        }
                    }
                }
            }
            _ => {}
        },
        // `if (!x) ...`: a falsy value (`undefined`, `''`, `0`, `null`) carries nothing.
        Expression::Identifier(_) | Expression::StaticMemberExpression(_) if !truth => {
            if let Some(key) = path_key(test) {
                out.push((key, Fact::Clean(ALL)));
            }
        }
        Expression::CallExpression(call) if truth => validator_call(call, out),
        // `if (isPathTraversal(x)) throw ...`: a check that is true for bad input, false here.
        Expression::CallExpression(call) => rejecter_call(call, out),
        Expression::BinaryExpression(b) => {
            let equal = matches!(
                b.operator,
                BinaryOperator::StrictEquality | BinaryOperator::Equality
            );
            let unequal = matches!(
                b.operator,
                BinaryOperator::StrictInequality | BinaryOperator::Inequality
            );
            if !(equal && truth || unequal && !truth) {
                for (a, other) in [(&b.left, &b.right), (&b.right, &b.left)] {
                    if parent_marker(other)
                        && (equal || unequal)
                        && let Some(key) = path_key(a)
                    {
                        out.push((key, Fact::NotParent));
                    }
                }
                return;
            }
            // `p.indexOf(base + path.sep) === 0` is `p.startsWith(base + path.sep)`. Without a
            // separator a sibling of the base passes, and it is left to be reported.
            for (a, other) in [(&b.left, &b.right), (&b.right, &b.left)] {
                if let Expression::CallExpression(call) = a.get_inner_expression()
                    && let Expression::NumericLiteral(zero) = other.get_inner_expression()
                    && zero.value == 0.0
                    && call.arguments.len() == 1
                    && let Some(member) = call.callee.get_inner_expression().as_member_expression()
                    && member
                        .static_property_name()
                        .is_some_and(|n| n.as_str() == Some("indexOf"))
                    && let Some(key) = path_key(member.object())
                    && let Some(base) = call.arguments.first().and_then(Argument::as_expression)
                    && separator_end(base).is_some()
                {
                    begins_with(key, Some(base.get_inner_expression()), out);
                    return;
                }
            }
            // `typeof x === 'string'`
            for (a, other) in [(&b.left, &b.right), (&b.right, &b.left)] {
                if let Expression::UnaryExpression(u) = a.get_inner_expression()
                    && u.operator == UnaryOperator::Typeof
                    && let Expression::StringLiteral(kind) = other.get_inner_expression()
                    && matches!(kind.value.as_str(), Some("string" | "number" | "boolean"))
                    && let Some(key) = path_key(&u.argument)
                {
                    out.push((key, Fact::Scalar));
                    return;
                }
            }
            // `path.basename(name) === name`: the call would have changed anything else.
            for (a, other) in [(&b.left, &b.right), (&b.right, &b.left)] {
                if let Expression::CallExpression(call) = a.get_inner_expression()
                    && let Some(key) = path_key(other)
                    && first_key(call).as_ref() == Some(&key)
                    && let Some((name, qualified)) = callee_names(call)
                    && (has(&model().clearing, &name)
                        || qualified.is_some_and(|q| has(&model().clearing, &q)))
                {
                    out.push((key, Fact::Clean(named_mask(&name, None))));
                    return;
                }
            }
            // `x === 'admin'`: the value is a constant from here on.
            for (a, other) in [(&b.left, &b.right), (&b.right, &b.left)] {
                if matches!(
                    other.get_inner_expression(),
                    Expression::StringLiteral(_) | Expression::NumericLiteral(_)
                ) && let Some(key) = path_key(a)
                {
                    out.push((key, Fact::Allowed));
                }
            }
        }
        _ => {}
    }
}

/// `facts` without repeats, first occurrence kept.
pub fn dedup(facts: &mut Vec<(String, Fact)>) {
    let mut seen: Vec<(String, Fact)> = Vec::with_capacity(facts.len());
    facts.retain(|fact| {
        if seen.contains(fact) {
            false
        } else {
            seen.push(fact.clone());
            true
        }
    });
}

/// The fact that holds when either of two facts about a path holds: the same fact, the classes
/// both clean, or never an object when either one is a scalar and the other clean.
fn meet(a: &Fact, b: &Fact) -> Option<Fact> {
    match (a, b) {
        _ if a == b => Some(a.clone()),
        (Fact::Allowed, other) | (other, Fact::Allowed) => meet(&Fact::Clean(ALL), other),
        (Fact::Clean(x), Fact::Clean(y)) => (x & y != 0).then_some(Fact::Clean(x & y)),
        (Fact::Clean(_), Fact::Scalar) | (Fact::Scalar, Fact::Clean(_)) => Some(Fact::Scalar),
        _ => None,
    }
}

/// The access paths of both sides of `test` when it establishes, evaluated to `truth`, that two
/// non-literal values are equal: `p === base`, `!(p !== base)`.
fn equal_operands(test: &Expression<'_>, truth: bool) -> Vec<String> {
    match test.get_inner_expression() {
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
            equal_operands(&u.argument, !truth)
        }
        Expression::BinaryExpression(b) => {
            let equal = matches!(
                b.operator,
                BinaryOperator::StrictEquality | BinaryOperator::Equality
            );
            let unequal = matches!(
                b.operator,
                BinaryOperator::StrictInequality | BinaryOperator::Inequality
            );
            if !(equal && truth || unequal && !truth) {
                return Vec::new();
            }
            [&b.left, &b.right]
                .into_iter()
                .filter_map(|side| path_key(side))
                .collect()
        }
        _ => Vec::new(),
    }
}

/// The callee's name (last segment) and, for a member call, its qualified form (`validator.isURL`).
fn callee_names(call: &oxc_ast::ast::CallExpression<'_>) -> Option<(String, Option<String>)> {
    let callee = call.callee.get_inner_expression();
    let name = match callee {
        Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
        other => other
            .as_member_expression()
            .and_then(|m| m.static_property_name())
            .and_then(|n| n.as_str().map(str::to_owned)),
    }?;
    let qualified = callee
        .as_member_expression()
        .and_then(|m| Some(format!("{}.{name}", path_key(m.object())?)));
    Some((name, qualified))
}

/// The classes of the pack's `sanitizers.scoped` lists that `matches` selects, if any:
/// `isPathInside` is a path check, `isPrivateIp` an SSRF one, `isURL` (under `none`) a format
/// check that covers no class.
fn scoped_mask(matches: impl Fn(&[String]) -> bool) -> Option<ClassMask> {
    let mut found = None;
    for (class, names) in &model().scoped_sanitizers {
        if matches(names) {
            let bit = class_from_name(class).map_or(0, class_bit);
            found = Some(found.unwrap_or(0) | bit);
        }
    }
    found
}

fn class_from_name(name: &str) -> Option<VulnClass> {
    VulnClass::ALL
        .into_iter()
        .find(|class| class.name() == name)
}

/// The classes a listed check or clearing call covers: its scoped lists, else every class.
pub fn named_mask(name: &str, qualified: Option<&str>) -> ClassMask {
    scoped_mask(|list| has(list, name) || qualified.is_some_and(|q| has(list, q))).unwrap_or(ALL)
}

/// The classes a name-word check covers: the scoped lists of the words in its name
/// (`isWithinRoot` -> paths), else every class.
fn word_mask(lower: &str) -> ClassMask {
    scoped_mask(|list| list.iter().any(|w| lower.contains(w.as_str()))).unwrap_or(ALL)
}

/// The access path of a call's first argument, also as a text: `RE.test(String(name || ''))`.
fn first_key(call: &oxc_ast::ast::CallExpression<'_>) -> Option<String> {
    text_key(call.arguments.first()?.as_expression()?)
}

/// The access path of a value or of its text: `name` for `String(name || '')`.
pub fn text_key(value: &Expression<'_>) -> Option<String> {
    let mut argument = value;
    for _ in 0..4 {
        argument = match argument.get_inner_expression() {
            Expression::CallExpression(text)
                if text.arguments.len() == 1
                    && matches!(&text.callee, Expression::Identifier(id) if id.name == "String") =>
            {
                text.arguments.first()?.as_expression()?
            }
            Expression::LogicalExpression(or)
                if or.operator != LogicalOperator::And
                    && matches!(
                        or.right.get_inner_expression(),
                        Expression::StringLiteral(_)
                    ) =>
            {
                &or.left
            }
            _ => break,
        };
    }
    path_key(argument)
}

/// A validator call that returned true: `isValid(x)`, `/^\w+$/.test(x)`, `ALLOWED.includes(x)`,
/// `p.startsWith(base)`.
fn validator_call(call: &oxc_ast::ast::CallExpression<'_>, out: &mut Vec<(String, Fact)>) {
    let model = model();
    let Some((name, qualified)) = callee_names(call) else {
        return;
    };
    let callee = call.callee.get_inner_expression();
    let lower = name.to_ascii_lowercase();
    // `/^[\w-]+$/.test(x)`: what the pattern admits decides the classes.
    if let Some(member) = callee.as_member_expression()
        && let Expression::RegExpLiteral(regex) = member.object().get_inner_expression()
    {
        let pattern = regex.regex.pattern.text.as_str();
        let classes = match anchored_allowlist(pattern, &regex.regex.flags.to_string()) {
            Some(set) => mask(&set),
            None if fixed_origin_regex(pattern) => {
                class_bit(VulnClass::Ssrf) | class_bit(VulnClass::OpenRedirect)
            }
            None if local_path_regex(pattern) => class_bit(VulnClass::OpenRedirect),
            None => 0,
        };
        if classes != 0
            && let Some(key) = first_key(call)
        {
            out.push((key, Fact::Clean(classes)));
        }
        return;
    }
    // `parts.every((part) => part !== '..')`
    if name == "every" && no_part_climbs(call, true, out) {
        return;
    }
    // A function of ours is judged by its body (its predicate summary), not its name.
    let ours = analyzed_callee(call);
    let listed = !ours
        && (has(&model.validators, &name)
            || qualified
                .as_deref()
                .is_some_and(|q| has(&model.validators, q)));
    // `isValidName(x)`, `isSafePath(x)`: a validator word right after the yes/no prefix, never
    // negated (`isNotAllowed`), and only for the first argument (`isValidPassword(user, pass)`).
    let worded = !ours && !listed && predicate_word(&lower).is_some();
    if listed || worded {
        let classes = if listed {
            named_mask(&name, qualified.as_deref())
        } else {
            word_mask(&lower)
        };
        // A containment check (`isInsideDir(base, p)`) relates its arguments: all of them.
        let count = if listed || classes != ALL {
            call.arguments.len()
        } else {
            1
        };
        // `HOSTS.has(x)` (a `Set` or `Map`), `['a', 'b'].includes(x)`: a member of what the
        // server holds. Not `list.includes(x)` on a string (a substring).
        let member = classes == ALL
            && callee.as_member_expression().is_some_and(|m| {
                has(&model.set_members, &name)
                    || (has(&model.list_members, &name)
                        && matches!(
                            m.object().get_inner_expression(),
                            Expression::ArrayExpression(_)
                        ))
            });
        for argument in call.arguments.iter().take(count) {
            let Some(key) = argument.as_expression().and_then(text_key) else {
                continue;
            };
            if classes == 0 {
                // A format check (`isEmail`): a string, nothing more.
                out.push((key, Fact::Scalar));
            } else if member {
                out.push((key, Fact::Allowed));
            } else {
                out.push((key, Fact::Clean(classes)));
            }
        }
    }
    // Checks on the value itself: `p.startsWith(base)`, `v.match(/^\d+$/)`.
    if has(&model.receiver_validators, &name)
        && let Some(member) = callee.as_member_expression()
        && let Some(key) = path_key(member.object())
    {
        let argument = call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .map(Expression::get_inner_expression);
        begins_with(key, argument, out);
    }
}

/// What holds of `key` once it begins with (or matches) `argument`.
fn begins_with(key: String, argument: Option<&Expression<'_>>, out: &mut Vec<(String, Fact)>) {
    let classes = match argument {
        // `v.match(/^\d+$/)`
        Some(Expression::RegExpLiteral(regex)) => anchored_allowlist(
            regex.regex.pattern.text.as_str(),
            &regex.regex.flags.to_string(),
        )
        .map(|set| mask(&set)),
        // `url.startsWith('https://api.example.com/')`: the origin is fixed; a bare scheme
        // or a relative prefix (`'uploads/'` on raw input) proves nothing.
        Some(Expression::StringLiteral(literal)) => literal
            .value
            .as_str()
            .filter(|text| fixed_origin(text))
            .map(|_| class_bit(VulnClass::Ssrf) | class_bit(VulnClass::OpenRedirect)),
        // `resolved.startsWith(base + path.sep)`: contained in a base directory, if the base
        // is not the attacker's (checked where the fact is learned). Without a separator a
        // sibling sharing the base's name passes too (`/srv/data` is a prefix of
        // `/srv/data-old/x`): accepted for paths, where the base's own name limits it. An
        // origin must end with its `/` (`https://api.example.com` is a prefix of
        // `https://api.example.com.evil.net/`).
        Some(base) => {
            let mut classes = class_bit(VulnClass::PathTraversal);
            if separator_end(base) == Some('/') {
                classes |= class_bit(VulnClass::Ssrf) | class_bit(VulnClass::OpenRedirect);
            }
            out.push((key, Fact::Contained(classes, base_keys(base))));
            return;
        }
        None => None,
    };
    if let Some(classes) = classes.filter(|c| *c != 0) {
        out.push((key, Fact::Clean(classes)));
    }
}

/// How a base expression ends, when it ends with a path separator: `'/'` for `` `${base}/` ``
/// and `base + '/'`, `'\\'` for a backslash, `'s'` for `base + path.sep` (either).
fn separator_end(expr: &Expression<'_>) -> Option<char> {
    match expr.get_inner_expression() {
        Expression::StringLiteral(s) => s
            .value
            .as_str()?
            .chars()
            .last()
            .filter(|c| matches!(c, '/' | '\\')),
        Expression::TemplateLiteral(t) => {
            let last = t.quasis.last()?.value.cooked.as_ref()?.as_str()?;
            match last.chars().last() {
                Some(c @ ('/' | '\\')) => Some(c),
                Some(_) => None,
                None => t.expressions.last().and_then(separator_end),
            }
        }
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
            separator_end(&b.right)
        }
        other => path_key(other)
            .filter(|key| key == "sep" || key.ends_with(".sep"))
            .map(|_| 's'),
    }
}

/// The access paths a base expression is built from: `base` and `path.sep` in
/// `` `${base}${path.sep}` `` or `base + path.sep`, `root` in `path.resolve(root)`.
pub fn base_keys(expr: &Expression<'_>) -> Vec<String> {
    let mut keys = Vec::new();
    collect_base_keys(expr, &mut keys, 0);
    keys
}

fn collect_base_keys(expr: &Expression<'_>, keys: &mut Vec<String>, depth: usize) {
    if depth > 8 || keys.len() > 8 {
        return;
    }
    match expr.get_inner_expression() {
        Expression::TemplateLiteral(t) => {
            for e in &t.expressions {
                collect_base_keys(e, keys, depth + 1);
            }
        }
        Expression::BinaryExpression(b) => {
            collect_base_keys(&b.left, keys, depth + 1);
            collect_base_keys(&b.right, keys, depth + 1);
        }
        Expression::CallExpression(call) => {
            // `req.query.base.trim()`: what the method runs on too; `os.homedir()`: `os`.
            if let Some(member) = call.callee.get_inner_expression().as_member_expression() {
                collect_base_keys(member.object(), keys, depth + 1);
            }
            for argument in call.arguments.iter().filter_map(Argument::as_expression) {
                collect_base_keys(argument, keys, depth + 1);
            }
        }
        other => {
            if let Some(key) = path_key(other)
                && !keys.contains(&key)
            {
                keys.push(key);
            }
        }
    }
}

/// `https://host/...`: a scheme and a fixed host, closed by its `/`.
pub fn fixed_origin(text: &str) -> bool {
    // Up to the `/` after the host: `https://api.example.com` is also the start of
    // `https://api.example.com.evil.net/` and `https://api.example.com@evil.net/`.
    text.split_once("://").is_some_and(|(scheme, rest)| {
        rest.split_once('/')
            .is_some_and(|(host, _)| !scheme.is_empty() && !host.is_empty() && !host.contains('@'))
    })
}

/// A regex anchored at the start with a literal scheme and host, then a path:
/// `^https?:\/\/(?:www\.)?(?:twitter|x)\.com\/`. A value it matches goes to those hosts only.
/// A pattern that admits only a path on this site: a leading `/` the next character of which can be
/// neither `/` nor `\` (`/^\/(?![/\\])/`, `/^\/[^/\\]/`), so the value can never start another
/// host's address (`//host`, `/\host`).
fn local_path_regex(pattern: &str) -> bool {
    let Some(rest) = pattern
        .strip_prefix("^\\/")
        .or_else(|| pattern.strip_prefix("^/"))
    else {
        return false;
    };
    let excluded = if let Some(look) = rest.strip_prefix("(?!") {
        look.split_once(')').map(|(inside, _)| inside)
    } else if let Some(class) = rest.strip_prefix("[^") {
        class.split_once(']').map(|(inside, _)| inside)
    } else {
        None
    };
    excluded.is_some_and(|inside| {
        let slash = inside.contains('/');
        let backslash = inside.contains("\\\\");
        slash && backslash
    })
}

fn fixed_origin_regex(pattern: &str) -> bool {
    let Some(rest) = pattern.strip_prefix('^') else {
        return false;
    };
    let Some((_, after_scheme)) = rest.split_once(r":\/\/") else {
        return false;
    };
    let scheme = rest.len() - after_scheme.len() - r":\/\/".len();
    if !rest
        .get(..scheme)
        .is_some_and(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphabetic() || c == '?'))
    {
        return false;
    }
    // The host: literal labels, escaped dots, groups of literal alternatives; up to a `\/`.
    let Some((host, _)) = after_scheme.split_once(r"\/") else {
        return false;
    };
    !host.is_empty()
        && host.contains(r"\.")
        && host.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '\\' | '.' | '-' | '(' | ')' | '?' | ':' | '|')
        })
        && !host.contains(".*")
        && !host.contains(".+")
        && !any_dot_inside(host)
}

/// Whether a dot that admits any character stands before the last dot of a host: `www.good\.example`
/// matches `wwwxgood.example`. In place of the last one there is no host that somebody can have.
fn any_dot_inside(host: &str) -> bool {
    let mut open = false;
    let mut escaped = false;
    for c in host.chars() {
        if c == '.' && open {
            return true;
        }
        open |= c == '.' && !escaped;
        escaped = c == '\\' && !escaped;
    }
    false
}

/// `isX`, `hasX`, `canX`, `checkX`...: a name that reads as a yes/no question.
pub fn is_predicate(lower: &str) -> bool {
    predicate_prefix(lower).is_some()
}

fn predicate_prefix(lower: &str) -> Option<&'static str> {
    model()
        .predicate_prefixes
        .iter()
        .find(|p| lower.starts_with(p.as_str()))
        .map(String::as_str)
}

/// The validator word a predicate name starts with after its prefix: `isvalidname` -> `valid`.
/// A negated name (`isnotvalid`, `isunsafe`, `isinvalid`) has none.
fn predicate_word(lower: &str) -> Option<&'static str> {
    let prefix = predicate_prefix(lower)?;
    let rest = lower.get(prefix.len()..)?;
    if model()
        .negations
        .iter()
        .any(|n| rest.starts_with(n.as_str()))
    {
        return None;
    }
    if model()
        .rejecter_words
        .iter()
        .any(|w| lower.contains(w.as_str()))
    {
        return None;
    }
    // Right after the prefix (`isValidName`), or a long word anywhere in the rest
    // (`isRegularContainedFile`, `isPathInside`): short words such as `valid` or `safe` only
    // count first.
    model()
        .validator_words
        .iter()
        .find(|w| rest.starts_with(w.as_str()) || (w.len() >= 6 && rest.contains(w.as_str())))
        .map(String::as_str)
}

/// A rejecting check that returned false: `isPathTraversal(x)`, `x.includes('..')`,
/// `/\.\./.test(x)`.
fn rejecter_call(call: &oxc_ast::ast::CallExpression<'_>, out: &mut Vec<(String, Fact)>) {
    let Some((name, _)) = callee_names(call) else {
        return;
    };
    let callee = call.callee.get_inner_expression();
    let lower = name.to_ascii_lowercase();
    // `/\.\./.test(p)` or `/[;&|`$]/.test(cmd)` was false: the value has none of that.
    if let Some(member) = callee.as_member_expression()
        && let Expression::RegExpLiteral(regex) = member.object().get_inner_expression()
    {
        let classes = denylist_mask(regex.regex.pattern.text.as_str());
        if classes != 0
            && let Some(key) = first_key(call)
        {
            out.push((key, Fact::Clean(classes)));
        }
        return;
    }
    if is_predicate(&lower)
        && !analyzed_callee(call)
        && model()
            .rejecter_words
            .iter()
            .any(|w| lower.contains(w.as_str()))
    {
        // `isPathTraversal(p)` covers paths, `isPrivateIp(host)` SSRF (pack scopes).
        let classes = word_mask(&lower);
        if classes != 0
            && let Some(key) = first_key(call)
        {
            out.push((key, Fact::Clean(classes)));
        }
        return;
    }
    // `parts.some((part) => part === '..')` was false.
    if name == "some" && no_part_climbs(call, false, out) {
        return;
    }
    // `rel.startsWith('..' + path.sep)` was false, `part.startsWith('.')` was.
    if has(&model().upward_checks, &name)
        && let Some(start) = call.arguments.first().and_then(Argument::as_expression)
        && let Some(member) = callee.as_member_expression()
        && let Some(key) = path_key(member.object())
    {
        if below_parent_marker(start) {
            out.push((key, Fact::NotBelowParent));
            return;
        }
        if matches!(start, Expression::StringLiteral(dot) if dot.value.as_str() == Some(".")) {
            out.push((key, Fact::NotParent));
            return;
        }
    }
    // `rel.startsWith('..')` was false: `rel` does not climb. Computed in place
    // (`path.relative(base, file).startsWith('..')`): `file` is inside `base`.
    if has(&model().upward_checks, &name)
        && upward_marker(call.arguments.first())
        && let Some(member) = callee.as_member_expression()
    {
        match member.object().get_inner_expression() {
            Expression::CallExpression(relative) if is_relative_call(relative) => {
                let bases = relative
                    .arguments
                    .first()
                    .and_then(Argument::as_expression)
                    .map(relative_base_keys)
                    .unwrap_or_default();
                if let Some(target) = relative
                    .arguments
                    .get(1)
                    .and_then(Argument::as_expression)
                    .and_then(path_key)
                    && !bases.is_empty()
                {
                    out.push((
                        target,
                        Fact::Contained(class_bit(VulnClass::PathTraversal), bases),
                    ));
                }
            }
            other => {
                if let Some(key) = path_key(other) {
                    out.push((key, Fact::NoUpward));
                }
            }
        }
        return;
    }
    // `p.startsWith('-')` was false: no option can be smuggled in as an argument.
    if has(&model().leading_dash_checks, &name)
        && matches!(call.arguments.first(), Some(Argument::StringLiteral(dash)) if dash.value.as_str() == Some("-"))
        && let Some(member) = callee.as_member_expression()
        && let Some(key) = path_key(member.object())
    {
        out.push((key, Fact::NoLeadingDash));
        return;
    }
    // `p.includes('..')` was false: the receiver has no traversal. Exactly the marker: no
    // `'../'` (which `..` alone passes), no `'\0'` (which `../` passes).
    if has(&model().receiver_rejecters, &name)
        && let Some(Argument::StringLiteral(marker)) = call.arguments.first()
        && marker
            .value
            .as_str()
            .is_some_and(|m| model().rejected_markers.iter().any(|r| m == r.as_str()))
        && let Some(member) = callee.as_member_expression()
        && let Some((key, parts)) = path_or_parts(member.object())
    {
        out.push((
            key.clone(),
            Fact::Clean(class_bit(VulnClass::PathTraversal)),
        ));
        // `parts.includes('..')`: nor does the path that they were cut from.
        if !parts && marker.value.as_str() == Some("..") {
            out.push((key, Fact::NoUpward));
        }
        return;
    }
    // `name.includes('/')` was false: one name, which reaches no other folder. (On
    // Windows a `\` would divide it too.)
    if has(&model().receiver_rejecters, &name)
        && let Some(Argument::StringLiteral(marker)) = call.arguments.first()
        && marker.value.as_str() == Some("/")
        && let Some(member) = callee.as_member_expression()
        && let Some(key) = path_key(member.object())
    {
        out.push((key, Fact::Clean(class_bit(VulnClass::PathTraversal))));
        return;
    }
    // `xml.includes('<!DOCTYPE')` was false: no document type declaration, so no external entity.
    if has(&model().receiver_rejecters, &name)
        && let Some(Argument::StringLiteral(marker)) = call.arguments.first()
        && marker.value.as_str().is_some_and(xml_declaration_marker)
        && let Some(member) = callee.as_member_expression()
        && let Some(key) = path_key(member.object())
    {
        out.push((key, Fact::Clean(class_bit(VulnClass::Xxe))));
    }
}

/// `'..'`: the first argument of an upward check. Not `'../'` or `` `..${sep}` ``, which
/// `..` itself (the base's parent) passes.
fn upward_marker(argument: Option<&Argument<'_>>) -> bool {
    matches!(argument, Some(Argument::StringLiteral(s)) if s.value.as_str() == Some(".."))
}

/// `'..'`: the parent of a directory, compared with as a whole.
fn parent_marker(value: &Expression<'_>) -> bool {
    matches!(value.get_inner_expression(), Expression::StringLiteral(s) if s.value.as_str() == Some(".."))
}

/// `'../'`, `'..' + path.sep`, `` `..${sep}` ``: the start of a path below the parent.
fn below_parent_marker(value: &Expression<'_>) -> bool {
    let ends = separator_end(value).is_some();
    ends && match value.get_inner_expression() {
        Expression::StringLiteral(s) => matches!(s.value.as_str(), Some("../" | "..\\")),
        Expression::BinaryExpression(b) => parent_marker(&b.left),
        Expression::TemplateLiteral(t) => {
            let first = t.quasis.first().and_then(|q| q.value.cooked.as_ref());
            first.and_then(|text| text.as_str()) == Some("..") && t.expressions.len() == 1
        }
        _ => false,
    }
}

/// `file.split('/')`, by a separator of paths: what is cut into parts.
fn cut_path<'a>(value: &'a Expression<'_>) -> Option<&'a Expression<'a>> {
    let Expression::CallExpression(call) = value.get_inner_expression() else {
        return None;
    };
    let member = call.callee.get_inner_expression().as_member_expression()?;
    if member.static_property_name()?.as_str() != Some("split") {
        return None;
    }
    let by_separator = match call
        .arguments
        .first()?
        .as_expression()?
        .get_inner_expression()
    {
        Expression::RegExpLiteral(regex) => regex.regex.pattern.text.contains('/'),
        Expression::StringLiteral(s) => matches!(s.value.as_str(), Some("/" | "\\")),
        other => separator_end(other) == Some('s'),
    };
    by_separator.then(|| member.object())
}

/// The access path of `file` or `parts`, or, for `file.split('/')`, that of what was cut (`true`).
fn path_or_parts(value: &Expression<'_>) -> Option<(String, bool)> {
    match cut_path(value) {
        Some(whole) => text_key(whole).map(|key| (key, true)),
        None => path_key(value).map(|key| (key, false)),
    }
}

/// For `parts.some((part) => ...)` that was false, or `parts.every(...)` that was true: whether
/// that says of each part of a path that it is not `..`, and so of the path that it stays below. A
/// pattern for names says less: `[\w.-]+` admits `..`.
fn no_part_climbs(
    call: &oxc_ast::ast::CallExpression<'_>,
    truth: bool,
    out: &mut Vec<(String, Fact)>,
) -> bool {
    let Some(Argument::ArrowFunctionExpression(check)) = call.arguments.first() else {
        return false;
    };
    let part = check.params.items.first();
    let (Some(test), Some(part)) = (
        check.get_expression(),
        part.and_then(|part| part.pattern.get_identifier_name()),
    ) else {
        return false;
    };
    let mut each = Vec::new();
    facts(test, truth, &mut each);
    let below = each.iter().any(|(key, fact)| {
        key == part.as_str()
            && matches!(
                fact,
                Fact::NotParent | Fact::NoUpward | Fact::Allowed | Fact::Clean(ALL)
            )
    });
    let list = call.callee.get_inner_expression().as_member_expression();
    match list.and_then(|list| path_or_parts(list.object())) {
        Some((path, true)) if below => {
            out.push((path, Fact::Clean(class_bit(VulnClass::PathTraversal))));
        }
        // The walker knows whether this list is the parts of a path.
        Some((parts, false)) if below => out.push((parts, Fact::NoUpward)),
        _ => return false,
    }
    true
}

/// For a value that shows whether a path climbs (`const rel = path.relative(base, file)`, its
/// `normalize`d form, its parts): the access paths of the base, if any, and that path. `of_path`
/// tells whether a callee is a function of the `path` module.
pub fn climb_shown_by(
    value: &Expression<'_>,
    of_path: impl Fn(&Expression<'_>) -> bool,
) -> Option<(Vec<String>, String)> {
    if let Some(whole) = cut_path(value) {
        return Some((Vec::new(), text_key(whole)?));
    }
    let Expression::CallExpression(call) = value.get_inner_expression() else {
        return None;
    };
    // A climb is left at its start only.
    let normalizes = callee_names(call).is_some_and(|(name, qualified)| {
        let system = |q: String| q.ends_with("posix.normalize") || q.ends_with("win32.normalize");
        name == "normalize" && (of_path(&call.callee) || qualified.is_some_and(system))
    });
    if normalizes {
        return Some((Vec::new(), first_key(call)?));
    }
    if !is_relative_call(call) {
        return None;
    }
    let argument = |at: usize| call.arguments.get(at).and_then(Argument::as_expression);
    let bases = argument(0).map(relative_base_keys).unwrap_or_default();
    (!bases.is_empty()).then_some((bases, path_key(argument(1)?)?))
}

/// `path.relative(base, file)` (a pack's `relative_calls`, also imported bare).
pub fn is_relative_call(call: &oxc_ast::ast::CallExpression<'_>) -> bool {
    let Some((name, qualified)) = callee_names(call) else {
        return false;
    };
    call.arguments.len() == 2
        && model().relative_calls.iter().any(|r| {
            qualified.as_deref() == Some(r.as_str()) || r.rsplit('.').next() == Some(name.as_str())
        })
}

/// The access paths a base expression can be: `root`, either branch of
/// `scene ? root : publicRoot`, the argument of `path.resolve(root)`. Empty when unknown.
pub fn relative_base_keys(expr: &Expression<'_>) -> Vec<String> {
    match expr.get_inner_expression() {
        Expression::ConditionalExpression(c) => {
            let (a, b) = (
                relative_base_keys(&c.consequent),
                relative_base_keys(&c.alternate),
            );
            if a.is_empty() || b.is_empty() {
                Vec::new()
            } else {
                a.into_iter().chain(b).collect()
            }
        }
        Expression::CallExpression(c) => {
            // `path.join(root, 'still')`: a literal part is the code's.
            let keys: Vec<Vec<String>> = c
                .arguments
                .iter()
                .filter(|a| !matches!(a, Argument::StringLiteral(_) | Argument::NumericLiteral(_)))
                .filter_map(Argument::as_expression)
                .map(relative_base_keys)
                .collect();
            if keys.is_empty() || keys.iter().any(Vec::is_empty) {
                Vec::new()
            } else {
                keys.concat()
            }
        }
        other => path_key(other).into_iter().collect(),
    }
}

/// `check(x, String)`-style statements: assertions that throw unless `x` has a type; and
/// `assertSafe(x)`-style calls that throw on bad input.
pub fn assertion(statement: &Statement<'_>, out: &mut Vec<(String, Fact)>) {
    let Statement::ExpressionStatement(s) = statement else {
        return;
    };
    let Expression::CallExpression(call) = s.expression.get_inner_expression() else {
        return;
    };
    let Expression::Identifier(callee) = call.callee.get_inner_expression() else {
        return;
    };
    let name = callee.name.as_str();
    if has(&model().type_assertions, name) {
        // `check(x, String)` or `check(x, [Number])`; `check(x, Object)` or `Match.Any` still
        // admit an operator object.
        let scalar = call
            .arguments
            .get(1)
            .and_then(Argument::as_expression)
            .is_some_and(scalar_pattern);
        if scalar && let Some(Argument::Identifier(id)) = call.arguments.first() {
            out.push((id.name.as_str().to_owned(), Fact::Scalar));
        }
        return;
    }
    // An assertion throws (`assertSafe(x)`, `ensureValid(x)`); a boolean whose result is
    // dropped (`validate(x);`, `isSafe(x);`) proves nothing.
    let lower = name.to_ascii_lowercase();
    if model()
        .assertion_prefixes
        .iter()
        .any(|p| lower.starts_with(p.as_str()))
        && (has(&model().validators, name) || predicate_word(&lower).is_some())
    {
        validator_call(call, out);
    }
}

/// Whether a type pattern rules out operator objects: anything but a pattern that admits an
/// object (`Object`, `Match.Any`, `Match.ObjectIncluding(...)`), a wrapper of one
/// (`Match.Optional(Object)`), or a shape or array with one inside.
fn scalar_pattern(pattern: &Expression<'_>) -> bool {
    let admits_object = |name: &str| has(&model().object_patterns, name);
    match pattern.get_inner_expression() {
        Expression::ArrayExpression(array) => array
            .elements
            .iter()
            .all(|e| e.as_expression().is_none_or(scalar_pattern)),
        Expression::ObjectExpression(object) => object.properties.iter().all(|p| match p {
            oxc_ast::ast::ObjectPropertyKind::ObjectProperty(p) => scalar_pattern(&p.value),
            oxc_ast::ast::ObjectPropertyKind::SpreadProperty(_) => false,
        }),
        Expression::CallExpression(call) => {
            !path_key(&call.callee).is_some_and(|name| admits_object(&name))
                && call
                    .arguments
                    .iter()
                    .filter_map(Argument::as_expression)
                    .all(scalar_pattern)
        }
        other => !path_key(other).is_some_and(|name| admits_object(&name)),
    }
}

/// Whether `statement` always leaves the enclosing block: return, throw, break, continue.
pub fn exits(statement: &Statement<'_>) -> bool {
    match statement {
        Statement::ReturnStatement(_)
        | Statement::ThrowStatement(_)
        | Statement::BreakStatement(_)
        | Statement::ContinueStatement(_) => true,
        Statement::BlockStatement(b) => b.body.last().is_some_and(exits),
        Statement::IfStatement(i) => {
            exits(&i.consequent) && i.alternate.as_ref().is_some_and(exits)
        }
        _ => false,
    }
}

/// The ASCII characters a pattern can match (plus whether it can match others).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CharSet {
    ascii: u128,
    /// Some non-ASCII character that is punctuation, a symbol or a full-width form (`／`, `．`,
    /// `∕`), or any non-ASCII character we cannot place.
    other: bool,
    /// Some non-ASCII letter (an accented Latin letter, a CJK ideograph): never a path
    /// separator or a dot.
    letters: bool,
}

/// Non-ASCII blocks of punctuation, symbols and look-alike forms: Latin-1 punctuation, general
/// punctuation through miscellaneous symbols, CJK punctuation, and half- and full-width forms.
fn punctuation_block(code: u32) -> bool {
    matches!(code, 0x80..=0xBF | 0x2000..=0x2BFF | 0x3000..=0x303F | 0xFE00..=0xFFFF)
        || code > 0xFFFF
}

impl CharSet {
    fn add(&mut self, c: char) {
        match u32::from(c) {
            n @ 0..=127 => self.ascii |= 1u128 << n,
            n if punctuation_block(n) => self.other = true,
            _ => self.letters = true,
        }
    }

    fn add_range(&mut self, from: char, to: char) {
        for code in u32::from(from)..=u32::from(to).min(0x11_0000) {
            match char::from_u32(code) {
                Some(c) => self.add(c),
                None => self.other = true,
            }
        }
    }

    fn add_word(&mut self) {
        self.add_range('a', 'z');
        self.add_range('A', 'Z');
        self.add_range('0', '9');
        self.add('_');
    }

    fn contains(&self, c: char) -> bool {
        let n = u32::from(c);
        n < 128 && self.ascii & (1u128 << n) != 0
    }

    fn any(&self, chars: &str) -> bool {
        chars.chars().any(|c| self.contains(c))
    }

    fn has_letters(&self) -> bool {
        ('a'..='z').chain('A'..='Z').any(|c| self.contains(c))
    }

    /// With the `i` flag: both cases of every letter.
    fn fold_case(&mut self) {
        for c in ('a'..='z').chain('A'..='Z') {
            if self.contains(c) {
                self.add(c.to_ascii_uppercase());
                self.add(c.to_ascii_lowercase());
            }
        }
    }
}

/// The characters an allowlist regex admits: an anchored `^...$` pattern, without the `m` flag
/// (which anchors lines, not the value), made of character classes, escapes and literals with
/// groups and quantifiers. `None` when it can match anything (`.`, `\S`, a negated class) or
/// is not anchored at both ends.
pub fn anchored_allowlist(pattern: &str, flags: &str) -> Option<CharSet> {
    if flags.contains('m') {
        return None;
    }
    let body = pattern.strip_prefix('^')?;
    let body = body.strip_suffix('$')?;
    if body.ends_with('\\') {
        // `\$` at the end: a literal dollar, not an anchor.
        return None;
    }
    let mut set = sequence(body)?;
    if flags.contains('i') {
        set.fold_case();
    }
    Some(set)
}

/// The characters a match of `pattern` can hold, anchored or not: `s.match(/\.([a-z0-9]+)$/)`
/// gives a dot and alphanumerics whatever `s` held. (Anchors matter to a `test()` that
/// validates all of `s`, not to what a match returns.)
pub fn match_charset(pattern: &str, flags: &str) -> Option<CharSet> {
    let body = pattern.strip_prefix('^').unwrap_or(pattern);
    let body = match body.strip_suffix('$') {
        Some(inner) if !inner.ends_with('\\') => inner,
        _ => body,
    };
    let mut set = sequence(body)?;
    if flags.contains('i') {
        set.fold_case();
    }
    Some(set)
}

/// `set` with both cases of its letters (the `i` flag).
pub fn with_both_cases(mut set: CharSet) -> CharSet {
    set.fold_case();
    set
}

/// The characters a strip keeps: `s.replace(/[^a-z0-9]/g, '')` keeps `a-z0-9`.
pub fn negated_class(pattern: &str) -> Option<CharSet> {
    let class = pattern
        .strip_suffix('+')
        .or_else(|| pattern.strip_suffix('*'))
        .unwrap_or(pattern);
    let inner = class.strip_prefix("[^")?.strip_suffix(']')?;
    class_body(inner)
}

/// Whether a strip takes out both separators of a path: `s.replace(/[/\\:*?]/g, '_')`.
pub fn separator_class(pattern: &str) -> bool {
    let class = pattern.strip_suffix('+').unwrap_or(pattern);
    class
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .filter(|inner| !inner.starts_with('^'))
        .and_then(class_body)
        .is_some_and(|set| set.contains('/') && set.contains('\\'))
}

/// The characters a regex body (between anchors) can match.
fn sequence(body: &str) -> Option<CharSet> {
    let mut set = CharSet::default();
    let mut chars = body.chars().peekable();
    let mut depth = 0usize;
    while let Some(c) = chars.next() {
        match c {
            '\\' => escape(chars.next()?, &mut set)?,
            '[' => {
                let mut inner = String::new();
                let mut escaped = false;
                loop {
                    let next = chars.next()?;
                    if escaped {
                        inner.push('\\');
                        inner.push(next);
                        escaped = false;
                    } else if next == '\\' {
                        escaped = true;
                    } else if next == ']' {
                        break;
                    } else {
                        inner.push(next);
                    }
                }
                if inner.starts_with('^') {
                    return None;
                }
                let class = class_body(&inner)?;
                set.ascii |= class.ascii;
                set.other |= class.other;
                set.letters |= class.letters;
            }
            '.' => return None,
            '(' => {
                if chars.peek() == Some(&'?') {
                    let mut look = chars.clone();
                    look.next();
                    match look.next() {
                        // `(?:...)`: a plain group.
                        Some(':') => {
                            chars.next();
                            chars.next();
                            depth += 1;
                        }
                        // `(?<name>...)`: a named group, which matches what it holds.
                        Some('<') if !matches!(look.next(), Some('=' | '!')) => {
                            for skipped in chars.by_ref() {
                                if skipped == '>' {
                                    break;
                                }
                            }
                            depth += 1;
                        }
                        // `(?=...)`, `(?!...)`, `(?<=...)`, `(?<!...)`: assertions consume
                        // nothing.
                        Some('=' | '!' | '<') => {
                            let mut nesting = 1usize;
                            for skipped in chars.by_ref() {
                                match skipped {
                                    '(' => nesting += 1,
                                    ')' => {
                                        nesting -= 1;
                                        if nesting == 0 {
                                            break;
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => return None,
                    }
                } else {
                    depth += 1;
                }
            }
            ')' => depth = depth.checked_sub(1)?,
            // `^a|b$` anchors each side separately: not an allowlist.
            '|' if depth == 0 => return None,
            '|' | '?' | '*' | '+' | '^' | '$' => {}
            '{' => {
                for skipped in chars.by_ref() {
                    if skipped == '}' {
                        break;
                    }
                }
            }
            literal => set.add(literal),
        }
    }
    Some(set)
}

/// One escape: `\w`, `\d`, `\s` and escaped literals; `\W`, `\D`, `\S`, `\p{...}` match too much.
fn escape(c: char, set: &mut CharSet) -> Option<()> {
    match c {
        'w' => set.add_word(),
        'd' => set.add_range('0', '9'),
        's' => {
            for space in [' ', '\t', '\n', '\r', '\u{b}', '\u{c}'] {
                set.add(space);
            }
            set.other = true;
        }
        'b' | 'B' => {}
        'W' | 'D' | 'S' | 'p' | 'P' | 'x' | 'u' => return None,
        'n' => set.add('\n'),
        't' => set.add('\t'),
        'r' => set.add('\r'),
        other => set.add(other),
    }
    Some(())
}

/// The characters of a character class body (`a-z0-9_.\-`).
fn class_body(inner: &str) -> Option<CharSet> {
    let mut set = CharSet::default();
    let mut items: Vec<Option<char>> = Vec::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            let next = chars.next()?;
            match next {
                // `\u4e00`: that character.
                'u' if chars.clone().take(4).all(|h| h.is_ascii_hexdigit()) => {
                    let hex: String = chars.by_ref().take(4).collect();
                    items.push(Some(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?));
                }
                'w' | 'd' | 's' | 'W' | 'D' | 'S' | 'p' | 'P' | 'x' | 'u' => {
                    escape(next, &mut set)?;
                    items.push(None);
                }
                'n' => items.push(Some('\n')),
                't' => items.push(Some('\t')),
                'r' => items.push(Some('\r')),
                other => items.push(Some(other)),
            }
        } else {
            items.push(Some(c));
        }
    }
    let mut index = 0;
    while index < items.len() {
        match (items.get(index), items.get(index + 1), items.get(index + 2)) {
            (Some(Some(from)), Some(Some('-')), Some(Some(to))) if from <= to => {
                set.add_range(*from, *to);
                index += 3;
            }
            (Some(Some(c)), _, _) => {
                set.add(*c);
                index += 1;
            }
            _ => index += 1,
        }
    }
    Some(set)
}

/// The classes a value made only of `set`'s characters is safe for.
pub fn mask(set: &CharSet) -> ClassMask {
    let mut classes = ALL;
    if set.other || set.letters || set.any(";|&$`(){}<>\\\n\r\t \"'!*?~#") {
        classes &= !(class_bit(VulnClass::CommandInjection) | class_bit(VulnClass::CodeInjection));
    }
    if set.other || set.letters || set.any("'\"`\\ \t\n\r;()/*#=") {
        classes &= !class_bit(VulnClass::SqlInjection);
    }
    if set.any("<>\"'`") {
        classes &= !class_bit(VulnClass::Xss);
    }
    // `/` or `\` allow traversal (`../`) and absolute paths.
    if set.other || set.any("/\\") {
        classes &= !class_bit(VulnClass::PathTraversal);
    }
    // A host needs letters or dots; digits alone are no URL start (an IDN host letters too).
    if set.has_letters() || set.letters || set.other || set.any(".:/@\\") {
        classes &= !class_bit(VulnClass::Ssrf);
    }
    // `__proto__`, `constructor`, `prototype` are made of letters.
    if set.has_letters() {
        classes &= !class_bit(VulnClass::PrototypePollution);
    }
    // An external entity needs a document type declaration: `<!DOCTYPE`.
    if set.other || set.any("<") {
        classes &= !class_bit(VulnClass::Xxe);
    }
    // Another site's address needs a host: letters or dots, or a `//` or `scheme:` start.
    if set.has_letters() || set.letters || set.other || set.any(".:/@\\") {
        classes &= !(class_bit(VulnClass::OpenRedirect) | class_bit(VulnClass::CrossOriginAccess));
    }
    // Template code needs its delimiters (`<%`, `{{`, `#{`, `${`) or, in Pug, a code line
    // (`- x`, `p= x`).
    if set.other || set.any("<>%{}#$=-()`'\".\n") {
        classes &= !class_bit(VulnClass::TemplateInjection);
    }
    // A method name, `constructor` or `__proto__` is made of letters.
    if set.has_letters() || set.letters || set.other {
        classes &= !class_bit(VulnClass::UnsafeReflection);
    }
    // Backtracking needs a quantifier, a group or an alternation.
    if set.other || set.any("()*+?{}[]|\\.^$") {
        classes &= !class_bit(VulnClass::Redos);
    }
    // A token is letters, digits and `.`, `-`, `_`.
    if set.has_letters() || set.letters || set.other || set.any(".") {
        classes &= !class_bit(VulnClass::JwtForgery);
    }
    // A file type is chosen by its extension, after a `.`.
    if set.other || set.any(".") {
        classes &= !class_bit(VulnClass::UnrestrictedUpload);
    }
    classes
}

/// The classes a denylist regex protects when it did not match: `/\.\./` for paths, a class of
/// shell metacharacters for commands.
fn denylist_mask(pattern: &str) -> ClassMask {
    let mut classes = 0;
    // `/[/\\]/.test(name)` was false: one name, not a path.
    if pattern.contains("\\.\\.") || separator_class(pattern) {
        classes |= class_bit(VulnClass::PathTraversal);
    }
    if let Some(set) = pattern
        .strip_prefix('[')
        .and_then(|p| p.split_once(']'))
        .and_then(|(inner, _)| class_body(inner))
        && [';', '|', '&', '$', '`'].iter().all(|c| set.contains(*c))
    {
        classes |= class_bit(VulnClass::CommandInjection);
    }
    // `/<!DOCTYPE/.test(xml)` was false: no document type declaration, so no external entity.
    if xml_declaration_marker(&pattern.replace('\\', "")) {
        classes |= class_bit(VulnClass::Xxe);
    }
    classes
}

/// Text only a document type declaration contains: an external entity needs one.
fn xml_declaration_marker(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classes(pattern: &str) -> Option<ClassMask> {
        anchored_allowlist(pattern, "").map(|set| mask(&set))
    }

    #[test]
    fn allowlists_are_read_from_their_characters() {
        let path = class_bit(VulnClass::PathTraversal);
        let command = class_bit(VulnClass::CommandInjection);
        let sql = class_bit(VulnClass::SqlInjection);
        // Digits only: safe everywhere.
        assert_eq!(classes(r"^\d+$"), Some(ALL));
        assert_eq!(classes(r"^[0-9]{1,6}$"), Some(ALL));
        // A slug: safe for shells, SQL and paths, not as a host or an object key.
        let slug = classes(r"^[\w-]+$").unwrap();
        assert_ne!(slug & path, 0);
        assert_ne!(slug & command, 0);
        assert_ne!(slug & sql, 0);
        assert_eq!(slug & class_bit(VulnClass::Ssrf), 0);
        // A file path allowlist admits `../`.
        let file = classes(r"^[\w./-]+$").unwrap();
        assert_eq!(file & path, 0);
        assert_ne!(file & command, 0);
        // Not anchored at both ends, `.`, `m` flag, top-level alternation: no allowlist.
        assert_eq!(classes(r"^ls"), None);
        assert_eq!(classes(r"^.+$"), None);
        assert_eq!(anchored_allowlist(r"^\w+$", "m"), None);
        assert_eq!(classes(r"^a|b$"), None);
        assert!(classes(r"^(png|jpg)$").is_some());
        // Lookaheads consume nothing; a named group matches what it holds.
        assert_eq!(classes(r"^(?!\.)[\w]+$").map(|c| c & path != 0), Some(true));
        assert_eq!(classes(r"^(?<id>.*)$"), None);
        assert_eq!(classes(r"^(?<id>\d+)$"), Some(ALL));
        // What a match holds, anchored or not: `s.match(/\.([a-z0-9]{2,5})$/)`.
        let ext = match_charset(r"\.([a-zA-Z0-9]{2,5})$", "").map(|set| mask(&set));
        assert_ne!(ext.unwrap_or(0) & path, 0);
        assert_eq!(match_charset(r"/(.*)$", ""), None);
    }

    #[test]
    fn strips_keep_their_class() {
        let kept = negated_class(r"[^a-z0-9_-]").map(|set| mask(&set)).unwrap();
        assert_ne!(kept & class_bit(VulnClass::PathTraversal), 0);
        // `[^\x20-\x7E]` strips control characters only: escapes we do not read keep nothing
        // certain, so it is no allowlist.
        assert!(negated_class(r"[^\x20-\x7E]").is_none());
    }

    #[test]
    fn origins_are_fixed_only_with_a_host() {
        assert!(fixed_origin("https://api.example.com/"));
        assert!(fixed_origin("https://fxtwitter.com/"));
        assert!(!fixed_origin("https://fxtwitter.com"));
        assert!(!fixed_origin("http"));
        assert!(!fixed_origin("https://"));
        assert!(!fixed_origin("uploads/"));
        assert!(fixed_origin_regex(
            r"^https?:\/\/(?:(?:www\.|mobile\.)?(?:twitter|x)\.com)\/\w+\/status\/\d+"
        ));
        assert!(!fixed_origin_regex(r"^https?:\/\/"));
        assert!(!fixed_origin_regex(r"^https?:\/\/.*\.example\.com\/"));
        assert!(!fixed_origin_regex(r"https:\/\/api\.example\.com\/"));
        // A dot for any character: `apixexample.com` is somebody else's.
        assert!(!fixed_origin_regex(r"^https:\/\/api.example\.com\/"));
    }
}

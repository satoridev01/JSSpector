//! Checks of an address that do not hold (see [`jss_core::loose_check`]): the address contains a
//! listed text, begins with a host that nothing closes, ends with a host that nothing opens.
//!
//! A function is judged by what lets it answer yes, on every way through its body: a `return` of
//! the check, a loop that collects the answer, a listed entry that passes (`some`, `find`). What
//! is not understood counts as a check that may hold, and then the function's name goes on
//! speaking for it: only a check that is seen to be loose takes that away.

use jss_core::loose_check::{Asks, LooseCheck, Place};
use oxc_ast::ast::ForStatement;

use super::*;

/// Texts of one list that are looked at, and of all combinations of them.
const MAX_TEXTS: usize = 64;

/// What a name of the module or the function stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Written {
    /// A text, or one of these texts.
    Texts(Vec<String>),
    /// A pattern.
    Pattern(String),
}

pub(super) type WrittenNames = BTreeMap<String, Written>;

/// A check that other hosts pass: of which value, and what it asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Loose {
    /// The access path of the address.
    pub subject: String,
    pub check: LooseCheck,
    /// What it does not protect from.
    pub classes: ClassMask,
}

/// What has to hold for a test to come out as asked.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    /// It never does.
    Never,
    /// Nothing about where an address leads.
    Silent,
    /// Something that is not understood, or a check that holds.
    Open,
    Loose(Loose),
}

impl Verdict {
    /// Both hold.
    fn and(self, other: Verdict) -> Verdict {
        match (self, other) {
            (Verdict::Never, _) | (_, Verdict::Never) => Verdict::Never,
            (Verdict::Open, _) | (_, Verdict::Open) => Verdict::Open,
            (Verdict::Silent, other) | (other, Verdict::Silent) => other,
            (Verdict::Loose(a), Verdict::Loose(b)) => {
                if a.subject != b.subject {
                    return Verdict::Open;
                }
                // `startsWith('https://') && includes('good.example')`: the second asks more.
                let classes = a.classes & b.classes;
                let scheme_only = |loose: &Loose| {
                    loose.check.asks == Asks::Begins
                        && loose.check.entries.iter().all(|e| host_of(e).is_none())
                };
                let more = if scheme_only(&a) { b } else { a };
                Verdict::Loose(Loose { classes, ..more })
            }
        }
    }

    /// One of both holds: the attacker takes the one that is loose.
    fn or(self, other: Verdict) -> Verdict {
        match (self, other) {
            (Verdict::Loose(mut a), Verdict::Loose(b)) => {
                if a.subject == b.subject
                    && (a.check.place, a.check.asks) == (b.check.place, b.check.asks)
                {
                    for entry in b.check.entries {
                        if !a.check.entries.contains(&entry) {
                            a.check.entries.push(entry);
                        }
                    }
                    a.classes |= b.classes;
                }
                Verdict::Loose(a)
            }
            (loose @ Verdict::Loose(_), _) | (_, loose @ Verdict::Loose(_)) => loose,
            (Verdict::Open, _) | (_, Verdict::Open) => Verdict::Open,
            (Verdict::Silent, _) | (_, Verdict::Silent) => Verdict::Silent,
            (Verdict::Never, Verdict::Never) => Verdict::Never,
        }
    }
}

/// The host that a text names after its scheme, and whether something closes it.
fn host_of(entry: &str) -> Option<(&str, bool)> {
    let (_, rest) = entry.split_once("://")?;
    let end = rest.find(['/', '?', '#', '\\']);
    let host = &rest[..end.unwrap_or(rest.len())];
    (!host.is_empty()).then_some((host, end.is_some()))
}

/// The classes that an address beginning with `entry` can still be used for.
fn open_after(entry: &str) -> ClassMask {
    let both = class_bit(VulnClass::Ssrf) | class_bit(VulnClass::OpenRedirect);
    if entry == "/" {
        // `//other.example`: another site to a browser, no address to a client of the server.
        return class_bit(VulnClass::OpenRedirect);
    }
    if ["http://", "https://"].iter().any(|s| s.starts_with(entry)) {
        return both;
    }
    match host_of(entry) {
        // `https://good.example.other.example`, `https://good.example@other.example`
        Some((_, false)) => both,
        _ => 0,
    }
}

/// The check, if other hosts pass it, and the classes that it leaves open. `texts` is `None` when
/// the code does not say what is listed.
fn loose(place: Place, asks: Asks, texts: Option<Vec<String>>) -> Option<(LooseCheck, ClassMask)> {
    let mut classes = class_bit(VulnClass::Ssrf) | class_bit(VulnClass::OpenRedirect);
    let entries = match (place, asks, texts) {
        (_, Asks::Contains, texts) | (Place::Address, Asks::Ends, texts) => {
            texts.unwrap_or_default()
        }
        // The list decides from here on: `.good.example` and `https://good.example/` do hold.
        (_, _, None) => return None,
        (Place::Address, Asks::Begins, Some(texts)) => {
            let open: Vec<String> = texts.into_iter().filter(|t| open_after(t) != 0).collect();
            if open.is_empty() {
                return None;
            }
            classes = open.iter().fold(0, |all, entry| all | open_after(entry));
            open
        }
        (Place::Host, Asks::Ends, Some(texts)) => {
            let bare = |t: &String| !t.starts_with('.') && t.contains('.');
            let open: Vec<String> = texts.into_iter().filter(bare).collect();
            if open.is_empty() {
                return None;
            }
            open
        }
        (Place::Host, Asks::Begins, Some(texts)) | (_, Asks::AnyDot, Some(texts)) => texts,
    };
    let check = LooseCheck {
        place,
        asks,
        entries,
    };
    Some((check, classes))
}

/// The texts that the module's constants hold, also those that it exports.
pub(super) fn written_names(body: &[Statement<'_>]) -> WrittenNames {
    let mut names = WrittenNames::new();
    for statement in body {
        let declaration = match statement {
            Statement::VariableDeclaration(d) => Some(&**d),
            Statement::ExportDeclaration(e) => match &e.declaration {
                Declaration::VariableDeclaration(d) => Some(&**d),
                _ => None,
            },
            _ => None,
        };
        for declarator in declaration.iter().flat_map(|d| &d.declarations) {
            if let (BindingPattern::BindingIdentifier(id), Some(init)) =
                (&declarator.id, &declarator.init)
                && let Some(written) = written(init, &names)
            {
                names.insert(id.name.as_str().to_owned(), written);
            }
        }
    }
    names
}

fn written(value: &Expression<'_>, names: &WrittenNames) -> Option<Written> {
    if let Expression::RegExpLiteral(regex) = value.get_inner_expression() {
        // `m` and `x` change what the anchors and the blanks mean.
        let flags = regex.regex.flags.to_string();
        return (!flags.contains('m') && !flags.contains('v'))
            .then(|| Written::Pattern(regex.regex.pattern.text.as_str().to_owned()));
    }
    texts(value, names).map(Written::Texts)
}

/// The texts that a value is one of, or that a list holds.
fn texts(value: &Expression<'_>, names: &WrittenNames) -> Option<Vec<String>> {
    let joined = |a: Vec<String>, b: Vec<String>| -> Option<Vec<String>> {
        if a.len() * b.len() > MAX_TEXTS {
            return None;
        }
        let with = |a: &String| b.iter().map(move |b| format!("{a}{b}")).collect::<Vec<_>>();
        Some(a.iter().flat_map(with).collect())
    };
    let found = match value.get_inner_expression() {
        Expression::StringLiteral(s) => vec![s.value.as_str()?.to_owned()],
        Expression::Identifier(id) => match names.get(id.name.as_str())? {
            Written::Texts(texts) => texts.clone(),
            Written::Pattern(_) => return None,
        },
        Expression::TemplateLiteral(t) => {
            let mut all = vec![String::new()];
            for (at, quasi) in t.quasis.iter().enumerate() {
                let text = quasi.value.cooked.as_ref()?.as_str()?.to_owned();
                all = joined(all, vec![text])?;
                if let Some(part) = t.expressions.get(at) {
                    all = joined(all, texts(part, names)?)?;
                }
            }
            all
        }
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
            joined(texts(&b.left, names)?, texts(&b.right, names)?)?
        }
        // An entry that is not written out is one more, and the others are still listed.
        Expression::ArrayExpression(list) => {
            let mut all = Vec::new();
            for element in &list.elements {
                let value = match element {
                    ArrayExpressionElement::SpreadElement(spread) => Some(&spread.argument),
                    other => other.as_expression(),
                };
                all.extend(value.and_then(|v| texts(v, names)).unwrap_or_default());
            }
            if all.is_empty() {
                return None;
            }
            all
        }
        // `new Set([...])`, `Array.from(LIST)`, `Object.freeze([...])`, `LIST.values()`
        Expression::NewExpression(new) => {
            let set = matches!(new.callee.get_inner_expression(),
                Expression::Identifier(id) if id.name == "Set");
            let list = new.arguments.first().and_then(Argument::as_expression)?;
            texts(list, names).filter(|_| set)?
        }
        Expression::CallExpression(call) => {
            let callee = callee_name(&call.callee)?;
            if matches!(callee.as_str(), "Array.from" | "Object.freeze") {
                texts(call.arguments.first()?.as_expression()?, names)?
            } else {
                let member = call.callee.get_inner_expression().as_member_expression()?;
                match member.static_property_name()?.as_str()? {
                    "values" | "toLowerCase" | "trim" => texts(member.object(), names)?,
                    _ => return None,
                }
            }
        }
        // `LIST[i]`
        Expression::ComputedMemberExpression(m) => texts(&m.object, names)?,
        _ => return None,
    };
    (found.len() <= MAX_TEXTS).then_some(found)
}

impl Walker<'_> {
    /// The facts that hold when `test` comes out as `truth`. A loose check takes back what its name
    /// said, and is written down for whoever reads the finding.
    pub(super) fn facts_of(
        &self,
        test: &Expression<'_>,
        truth: bool,
        env: &Env,
    ) -> Vec<(String, guards::Fact)> {
        let mut facts = Vec::new();
        guards::facts(test, truth, &mut facts);
        self.predicate_facts(test, truth, env, &mut facts);
        let judged = |name: &str| env.attacker_data(name) || env.vars.contains_key(name);
        let asked = |call: &CallExpression<'_>| self.asked(call, env);
        let mut judge = Judge::new(&self.written, &judged, &asked);
        for (url, of) in &env.url_parsed {
            judge.knows(url, of, false);
        }
        for (name, field) in &env.host_alias {
            let of = field
                .rsplit_once('.')
                .and_then(|(url, _)| env.url_parsed.get(url));
            if let Some(of) = of {
                judge.knows(name, of, true);
            }
        }
        let Some(loose) = judge.test(test, truth) else {
            return facts;
        };
        // The address, and what it was parsed into.
        let parsed = env
            .url_parsed
            .iter()
            .filter(|(_, of)| **of == loose.subject);
        let mut names: Vec<String> = parsed.map(|(url, _)| url.clone()).collect();
        names.push(loose.subject.clone());
        for (key, fact) in &mut facts {
            if names.contains(key) {
                *fact = match std::mem::replace(fact, guards::Fact::Scalar) {
                    guards::Fact::Clean(classes) => guards::Fact::Clean(classes & !loose.classes),
                    guards::Fact::Allowed => guards::Fact::Clean(guards::ALL & !loose.classes),
                    guards::Fact::Contained(classes, bases) => {
                        guards::Fact::Contained(classes & !loose.classes, bases)
                    }
                    other => other,
                };
            }
        }
        let note = loose.check.note();
        let at = test.span().start;
        facts.extend(
            names
                .into_iter()
                .map(|name| (name, guards::Fact::Loose(at, note.clone()))),
        );
        facts
    }

    /// What a function of ours asks of its arguments, when `call` reaches one that is loose.
    fn asked(&self, call: &CallExpression<'_>, env: &Env) -> Vec<(usize, LooseCheck)> {
        let summaries = match call.callee.get_inner_expression() {
            Expression::Identifier(id) if !self.relative.contains_key(id.name.as_str()) => {
                self.visible_summaries(id.name.as_str())
            }
            callee => self
                .method_of_imported(callee, env)
                .or_else(|| self.referenced_summaries(callee).map(|(_, list)| list))
                .unwrap_or_default(),
        };
        let loose = summaries.iter().filter(|s| s.api == LOOSE);
        loose
            .filter_map(|s| Some((s.param, LooseCheck::of_note(&s.steps.first()?.1)?)))
            .collect()
    }

    /// `addresses.isAllowed` of `const addresses = new Addresses()`, a class of another file.
    fn method_of_imported(&self, callee: &Expression<'_>, env: &Env) -> Option<Vec<Summary>> {
        let member = callee.as_member_expression()?;
        let Expression::Identifier(object) = member.object().get_inner_expression() else {
            return None;
        };
        let (spec, export) = self
            .relative
            .get(env.instances.get(object.name.as_str())?)?;
        let export = export.as_deref().unwrap_or("default");
        let (file, class) = self.exported_function(spec, export)?;
        let method = format!("{class}.{}", member.static_property_name()?.as_str()?);
        let list = self.external.get(&method)?.iter();
        let list = list.filter(|s| s.defined_in.as_deref() == Some(file.as_str()));
        Some(list.cloned().collect())
    }

    /// Summary pass: a function that answers yes for an address of another host (`let ok = false;
    /// for (const one of LIST) { ok = ok || url.includes(one) } return ok`).
    pub(super) fn record_loose(&mut self, body: LooseBody<'_, '_>, span: Span, env: &Env) {
        if !self.summarize || env.function == "<anonymous>" || env.function == "<module>" {
            return;
        }
        let judged = |name: &str| env.params.iter().any(|p| !p.is_empty() && p == name);
        let asked = |call: &CallExpression<'_>| self.asked(call, env);
        let judge = Judge::new(&self.written, &judged, &asked);
        let found = match body {
            LooseBody::Statements(statements) => judge.body(statements),
            LooseBody::Answer(test) => judge.test(test, true),
        };
        let Some(loose) = found else {
            return;
        };
        let Some(param) = env.params.iter().position(|p| *p == loose.subject) else {
            return;
        };
        let list = self.summaries.entry(env.function.clone()).or_default();
        if list
            .iter()
            .any(|s| s.api == LOOSE && s.param == param && s.scope == env.def_scope)
        {
            return;
        }
        list.push(Summary {
            param,
            class: VulnClass::OpenRedirect,
            severity: Severity::Low,
            api: LOOSE.to_owned(),
            arg: span,
            call: span,
            steps: vec![(span.start, loose.check.note())],
            at_sink: Origin::source("param", span),
            ext: None,
            field: None,
            out_field: None,
            defined_in: None,
            start: false,
            rest: false,
            instance_of: None,
            base_param: None,
            with_param: None,
            scope: env.def_scope,
            on_object: None,
        });
    }
}

/// The body of a function: its statements, or the one value that it answers.
#[derive(Clone, Copy)]
pub(super) enum LooseBody<'b, 'a> {
    Statements(&'b [Statement<'a>]),
    Answer(&'b Expression<'a>),
}

/// What a judge needs to know of the place where a test stands.
pub(super) struct Judge<'a> {
    names: WrittenNames,
    /// Names for the address of another name, or for the host of it.
    same: BTreeMap<String, (String, Place)>,
    /// What a local answers when it is true (`let ok = false; ... ok = ok || test`).
    answers: BTreeMap<String, Verdict>,
    /// Whether the value under this name is one to judge.
    judged: &'a dyn Fn(&str) -> bool,
    /// What a function of ours that is called asks, and of which argument.
    asked: &'a dyn Fn(&CallExpression<'_>) -> Vec<(usize, LooseCheck)>,
    /// What the ways to a `return` say of a true answer.
    returned: Verdict,
    /// Inside a branch or a loop: what is assigned may be.
    branch: u32,
}

impl<'a> Judge<'a> {
    pub(super) fn new(
        names: &WrittenNames,
        judged: &'a dyn Fn(&str) -> bool,
        asked: &'a dyn Fn(&CallExpression<'_>) -> Vec<(usize, LooseCheck)>,
    ) -> Self {
        Judge {
            names: names.clone(),
            same: BTreeMap::new(),
            answers: BTreeMap::new(),
            judged,
            asked,
            returned: Verdict::Never,
            branch: 0,
        }
    }

    /// `name` is the address `of`, or its host.
    pub(super) fn knows(&mut self, name: &str, of: &str, host: bool) {
        let place = if host { Place::Host } else { Place::Address };
        self.same.insert(name.to_owned(), (of.to_owned(), place));
    }

    /// The loose check that has to pass for `test` to come out as `truth`.
    pub(super) fn test(&self, test: &Expression<'_>, truth: bool) -> Option<Loose> {
        match self.verdict(test, truth) {
            Verdict::Loose(loose) => Some(loose),
            _ => None,
        }
    }

    /// The loose check that has to pass for a function to answer yes.
    pub(super) fn body(mut self, statements: &[Statement<'_>]) -> Option<Loose> {
        self.walk(statements, Verdict::Silent);
        match self.returned {
            Verdict::Loose(loose) => Some(loose),
            _ => None,
        }
    }

    /// The address that a value is, or whose host it is.
    fn subject(&self, value: &Expression<'_>) -> Option<(String, Place)> {
        self.subject_within(value, 8)
    }

    fn subject_within(&self, value: &Expression<'_>, budget: usize) -> Option<(String, Place)> {
        let budget = budget.checked_sub(1)?;
        let inner = value.get_inner_expression();
        if let Some(key) = guards::path_key(inner) {
            if let Some(known) = self.same.get(&key) {
                return Some(known.clone());
            }
            if (self.judged)(&key) && !key.contains('.') {
                // `isAllowedHost(host)`: the name says what the caller hands in.
                let lower = key.to_ascii_lowercase();
                let host = lower.contains("host") || lower.contains("domain");
                let place = if host { Place::Host } else { Place::Address };
                return Some((key, place));
            }
        }
        if let Some(member) = inner.as_member_expression() {
            let property = member.static_property_name();
            let property = property.as_ref().and_then(|p| p.as_str());
            if let Some(property) = property {
                let host = has(&m().url_host_fields, property) || property == "origin";
                if (host || property == "href")
                    && let Some(url) = self.parsed(member.object(), budget)
                {
                    let place = if host { Place::Host } else { Place::Address };
                    return Some((url, place));
                }
            }
            let key = guards::path_key(inner)?;
            return (self.judged)(&key).then_some((key, Place::Address));
        }
        match inner {
            Expression::CallExpression(call) => {
                if let Some(member) = call.callee.get_inner_expression().as_member_expression() {
                    let name = member.static_property_name()?;
                    let plain = ["toLowerCase", "toUpperCase", "trim", "toString"];
                    return plain
                        .contains(&name.as_str()?)
                        .then(|| self.subject_within(member.object(), budget))?;
                }
                let name = callee_name(&call.callee)?;
                let same = ["String", "decodeURI", "decodeURIComponent"].contains(&name.as_str());
                let argument = call.arguments.first().and_then(Argument::as_expression)?;
                same.then(|| self.subject_within(argument, budget))?
            }
            Expression::LogicalExpression(l) if l.operator != LogicalOperator::And => {
                self.subject_within(&l.left, budget)
            }
            _ => None,
        }
    }

    /// The address that a parsed one was made of: `new URL(url)`, `url.parse(url)`, a name for it.
    fn parsed(&self, value: &Expression<'_>, budget: usize) -> Option<String> {
        let budget = budget.checked_sub(1)?;
        let argument = match value.get_inner_expression() {
            Expression::NewExpression(new) => {
                let name = callee_name(&new.callee)?;
                // With a base, a path of the site is an address too; with none, `url` alone.
                (name == "URL" || name.ends_with(".URL")).then(|| new.arguments.first())??
            }
            Expression::CallExpression(call) => {
                let name = callee_name(&call.callee)?;
                name.ends_with("url.parse")
                    .then(|| call.arguments.first())??
            }
            // A name for it, or a parameter that is handed a parsed one.
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                return match self.same.get(name) {
                    Some((of, place)) => (*place == Place::Address).then(|| of.clone()),
                    None => (self.judged)(name).then(|| name.to_owned()),
                };
            }
            _ => return None,
        };
        let (of, place) = self.subject_within(argument.as_expression()?, budget)?;
        (place == Place::Address).then_some(of)
    }

    /// The check of `value`, when other hosts pass it.
    fn asks(&self, value: &Expression<'_>, asks: Asks, texts: Option<Vec<String>>) -> Verdict {
        let Some((subject, place)) = self.subject(value) else {
            return Verdict::Open;
        };
        self.checked(subject, place, asks, texts)
    }

    fn checked(
        &self,
        subject: String,
        place: Place,
        asks: Asks,
        texts: Option<Vec<String>>,
    ) -> Verdict {
        match loose(place, asks, texts) {
            Some((check, classes)) => Verdict::Loose(Loose {
                subject,
                check,
                classes,
            }),
            None => Verdict::Open,
        }
    }

    fn matches(&self, value: &Expression<'_>, pattern: &Expression<'_>) -> Verdict {
        let pattern = match pattern.get_inner_expression() {
            Expression::RegExpLiteral(_) => written(pattern, &self.names),
            Expression::Identifier(id) => self.names.get(id.name.as_str()).cloned(),
            _ => None,
        };
        let (Some(Written::Pattern(pattern)), Some((subject, place))) =
            (pattern, self.subject(value))
        else {
            return Verdict::Open;
        };
        match pattern_asks(&pattern, place) {
            Some((asks, text)) => self.checked(subject, place, asks, Some(vec![text])),
            None => Verdict::Open,
        }
    }

    fn verdict(&self, test: &Expression<'_>, truth: bool) -> Verdict {
        match test.get_inner_expression() {
            Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
                self.verdict(&u.argument, !truth)
            }
            Expression::BooleanLiteral(b) => match b.value == truth {
                true => Verdict::Silent,
                false => Verdict::Never,
            },
            Expression::NullLiteral(_) => match truth {
                true => Verdict::Never,
                false => Verdict::Silent,
            },
            Expression::LogicalExpression(l) => {
                let (left, right) = (self.verdict(&l.left, truth), self.verdict(&l.right, truth));
                if (l.operator == LogicalOperator::And) == truth {
                    left.and(right)
                } else {
                    left.or(right)
                }
            }
            Expression::ConditionalExpression(c) => {
                let then = self.verdict(&c.test, true);
                let then = then.and(self.verdict(&c.consequent, truth));
                let other = self.verdict(&c.test, false);
                then.or(other.and(self.verdict(&c.alternate, truth)))
            }
            Expression::Identifier(id) => match self.answers.get(id.name.as_str()) {
                Some(answer) if truth => answer.clone(),
                Some(_) => Verdict::Open,
                None => Verdict::Silent,
            },
            Expression::StaticMemberExpression(_) => Verdict::Silent,
            Expression::BinaryExpression(b) => self.comparison(b, truth),
            Expression::CallExpression(call) => self.call(call, truth),
            Expression::ChainExpression(chain) => match &chain.expression {
                oxc_ast::ast::ChainElement::CallExpression(call) => self.call(call, truth),
                _ => Verdict::Silent,
            },
            _ => Verdict::Open,
        }
    }

    fn comparison(&self, b: &oxc_ast::ast::BinaryExpression<'_>, truth: bool) -> Verdict {
        use BinaryOperator as Op;
        // Its kind, its length, its scheme: nothing about the host.
        let aside = |value: &Expression<'_>| {
            let inner = value.get_inner_expression();
            let property = inner
                .as_member_expression()
                .and_then(|m| m.static_property_name());
            matches!(inner, Expression::UnaryExpression(u) if u.operator == UnaryOperator::Typeof)
                || matches!(inner, Expression::Identifier(id) if id.name == "protocol")
                || property.is_some_and(|p| matches!(p.as_str(), Some("length" | "protocol")))
                    && !matches!(
                        inner
                            .as_member_expression()
                            .map(|m| m.object().get_inner_expression()),
                        Some(Expression::CallExpression(_))
                    )
        };
        if aside(&b.left) || aside(&b.right) {
            return Verdict::Silent;
        }
        let number = match b.right.get_inner_expression() {
            Expression::NumericLiteral(n) => Some(n.value),
            Expression::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
                match u.argument.get_inner_expression() {
                    Expression::NumericLiteral(n) => Some(-n.value),
                    _ => None,
                }
            }
            _ => None,
        };
        // `LIST.filter((one) => ...).length > 0`
        if let Some(member) = b.left.get_inner_expression().as_member_expression()
            && let Expression::CallExpression(call) = member.object().get_inner_expression()
        {
            let any = matches!(
                (b.operator, number),
                (
                    Op::GreaterThan | Op::StrictInequality | Op::Inequality,
                    Some(0.0)
                ) | (Op::GreaterEqualThan, Some(1.0))
            );
            return match any && truth {
                true => self.call(call, true),
                false => Verdict::Open,
            };
        }
        let Expression::CallExpression(call) = b.left.get_inner_expression() else {
            // `url === null`, `one !== undefined`
            return match nothing(&b.right) {
                true => Verdict::Silent,
                false => Verdict::Open,
            };
        };
        let Some(member) = call.callee.get_inner_expression().as_member_expression() else {
            return Verdict::Open;
        };
        let name = member.static_property_name();
        let name = name.as_ref().and_then(|n| n.as_str()).unwrap_or_default();
        let unequal = matches!(b.operator, Op::StrictInequality | Op::Inequality);
        let equal = matches!(b.operator, Op::StrictEquality | Op::Equality);
        if name == "find" && nothing(&b.right) && (unequal && truth || equal && !truth) {
            return self.call(call, true);
        }
        if name != "indexOf" {
            return Verdict::Open;
        }
        let found = match (b.operator, number) {
            (Op::GreaterThan, Some(-1.0)) | (Op::GreaterEqualThan, Some(0.0)) => truth,
            (Op::LessThan, Some(0.0)) => !truth,
            (_, Some(-1.0)) if unequal => truth,
            (_, Some(-1.0)) if equal => !truth,
            (_, Some(0.0)) if equal && truth || unequal && !truth => {
                let text = call.arguments.first().and_then(Argument::as_expression);
                let text = text.and_then(|t| texts(t, &self.names));
                return self.asks(member.object(), Asks::Begins, text);
            }
            _ => return Verdict::Open,
        };
        if !found {
            return Verdict::Open;
        }
        let text = call.arguments.first().and_then(Argument::as_expression);
        let text = text.and_then(|t| texts(t, &self.names));
        self.asks(member.object(), Asks::Contains, text)
    }

    fn call(&self, call: &CallExpression<'_>, truth: bool) -> Verdict {
        let argument = call.arguments.first().and_then(Argument::as_expression);
        if let Expression::Identifier(id) = call.callee.get_inner_expression()
            && id.name == "Boolean"
            && let Some(argument) = argument
        {
            return self.verdict(argument, truth);
        }
        // `['http:', 'https:'].includes(url.protocol)`
        if let Some(member) = argument.and_then(|a| a.get_inner_expression().as_member_expression())
            && let Some(name) = member.static_property_name()
            && name.as_str() == Some("protocol")
        {
            return Verdict::Silent;
        }
        if !truth {
            return Verdict::Open;
        }
        // A function of ours that is loose itself.
        for (index, check) in (self.asked)(call) {
            let given = call.arguments.get(index).and_then(Argument::as_expression);
            if let Some((subject, place)) = given.and_then(|given| self.subject(given)) {
                // What it was given may be the host already.
                let place = match check.place {
                    Place::Host => Place::Host,
                    Place::Address => place,
                };
                let texts = (!check.entries.is_empty()).then_some(check.entries);
                return self.checked(subject, place, check.asks, texts);
            }
        }
        let Some(member) = call.callee.get_inner_expression().as_member_expression() else {
            return Verdict::Open;
        };
        let name = member.static_property_name();
        let name = name.as_ref().and_then(|n| n.as_str()).unwrap_or_default();
        let text = || argument.and_then(|a| texts(a, &self.names));
        match (name, argument) {
            ("includes", Some(_)) => self.asks(member.object(), Asks::Contains, text()),
            ("startsWith", Some(_)) => self.asks(member.object(), Asks::Begins, text()),
            ("endsWith", Some(_)) => self.asks(member.object(), Asks::Ends, text()),
            ("test" | "exec", Some(value)) => self.matches(value, member.object()),
            ("match", Some(pattern)) => self.matches(member.object(), pattern),
            ("some" | "find" | "filter", Some(Expression::ArrowFunctionExpression(each))) => {
                let mut inner = Judge {
                    names: self.names.clone(),
                    same: self.same.clone(),
                    answers: self.answers.clone(),
                    judged: self.judged,
                    asked: self.asked,
                    returned: Verdict::Never,
                    branch: 0,
                };
                inner.binds(
                    each.params.items.first().map(|p| &p.pattern),
                    member.object(),
                );
                match &each.body {
                    ArrowFunctionBody::FunctionBody(body) => {
                        inner.walk(&body.statements, Verdict::Silent);
                        inner.returned
                    }
                    other => other
                        .as_expression()
                        .map_or(Verdict::Open, |test| inner.verdict(test, true)),
                }
            }
            _ => Verdict::Open,
        }
    }

    /// `pattern` stands for one entry of `list`.
    fn binds(&mut self, pattern: Option<&BindingPattern<'_>>, list: &Expression<'_>) {
        let Some(BindingPattern::BindingIdentifier(id)) = pattern else {
            return;
        };
        let name = id.name.as_str().to_owned();
        self.same.remove(&name);
        self.answers.remove(&name);
        match texts(list, &self.names) {
            Some(texts) => self.names.insert(name, Written::Texts(texts)),
            None => self.names.remove(&name),
        };
    }

    /// `name` holds `value` from here on; `held` is what the way to here says.
    fn holds(&mut self, name: &str, value: &Expression<'_>, held: &Verdict) {
        let host_or_address = self.subject(value);
        let parsed = || self.parsed(value, 8).map(|of| (of, Place::Address));
        if let Some(same) = host_or_address.or_else(parsed) {
            self.same.insert(name.to_owned(), same);
            return;
        }
        if let Some(written) = written(value, &self.names) {
            self.names.insert(name.to_owned(), written);
            return;
        }
        let answer = held.clone().and(self.verdict(value, true));
        self.answers(name, answer);
    }

    fn answers(&mut self, name: &str, answer: Verdict) {
        // An address that is written anew is no longer the one that was handed in.
        if self.same.remove(name).is_some() || (self.judged)(name) {
            let host = Place::Host;
            self.same
                .insert(name.to_owned(), ("<another>".to_owned(), host));
        }
        self.names.remove(name);
        let before = self.answers.remove(name).filter(|_| self.branch > 0);
        let answer = before.map_or(answer.clone(), |before| before.or(answer));
        self.answers.insert(name.to_owned(), answer);
    }

    /// Follows the ways through `statements`; what the way behind them says, if there is one.
    fn walk(&mut self, statements: &[Statement<'_>], held: Verdict) -> Option<Verdict> {
        let mut held = held;
        for statement in statements {
            held = self.step(statement, held)?;
        }
        Some(held)
    }

    fn step(&mut self, statement: &Statement<'_>, held: Verdict) -> Option<Verdict> {
        match statement {
            Statement::ReturnStatement(r) => {
                if let Some(value) = &r.argument {
                    let answer = held.and(self.verdict(value, true));
                    self.returned =
                        std::mem::replace(&mut self.returned, Verdict::Never).or(answer);
                }
                None
            }
            Statement::ThrowStatement(_)
            | Statement::BreakStatement(_)
            | Statement::ContinueStatement(_) => None,
            Statement::BlockStatement(b) => self.walk(&b.body, held),
            Statement::VariableDeclaration(d) => {
                for declarator in &d.declarations {
                    let Some(init) = &declarator.init else {
                        continue;
                    };
                    match &declarator.id {
                        BindingPattern::BindingIdentifier(id) => {
                            self.holds(id.name.as_str(), init, &held);
                        }
                        // `const { hostname } = new URL(url)`
                        BindingPattern::ObjectPattern(pattern) => {
                            let Some(of) = self.parsed(init, 8) else {
                                continue;
                            };
                            for property in &pattern.properties {
                                let field = prop_name(&property.key).unwrap_or_default();
                                if let BindingPattern::BindingIdentifier(id) = &property.value
                                    && has(&m().url_host_fields, &field)
                                {
                                    self.knows(id.name.as_str(), &of, true);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Some(held)
            }
            Statement::ExpressionStatement(s) => {
                self.effect(&s.expression, &held);
                Some(held)
            }
            Statement::IfStatement(i) => {
                let (then, other) = (self.verdict(&i.test, true), self.verdict(&i.test, false));
                self.branch += 1;
                let then = self.step(&i.consequent, held.clone().and(then));
                let other = held.clone().and(other);
                let other = match &i.alternate {
                    Some(alternate) => self.step(alternate, other),
                    None => Some(other),
                };
                self.branch -= 1;
                match (then, other) {
                    // Both ways meet again, and the test says nothing any more.
                    (Some(_), Some(_)) => Some(held),
                    (then, other) => then.or(other),
                }
            }
            Statement::ForOfStatement(f) => {
                if let ForStatementLeft::VariableDeclaration(d) = &f.left {
                    self.binds(d.declarations.first().map(|d| &d.id), &f.right);
                }
                self.repeated(&f.body, &held);
                Some(held)
            }
            Statement::ForStatement(f) => {
                let f: &ForStatement<'_> = f;
                self.repeated(&f.body, &held);
                Some(held)
            }
            Statement::ForInStatement(f) => {
                self.repeated(&f.body, &held);
                Some(held)
            }
            Statement::WhileStatement(w) => {
                self.repeated(&w.body, &held);
                Some(held)
            }
            Statement::TryStatement(t) => {
                let after = self.walk(&t.block.body, held.clone());
                let caught = t.handler.as_ref().and_then(|h| {
                    self.branch += 1;
                    // What was thrown says nothing: the handler answers for itself.
                    let after = self.walk(&h.body.body, held);
                    self.branch -= 1;
                    after
                });
                match (after, caught) {
                    (Some(_), Some(_)) => Some(Verdict::Open),
                    (after, caught) => after.or(caught),
                }
            }
            // Not followed: a check that may hold.
            Statement::SwitchStatement(_)
            | Statement::LabeledStatement(_)
            | Statement::DoWhileStatement(_) => Some(Verdict::Open),
            _ => Some(held),
        }
    }

    /// The body of a loop, once: it may run or not.
    fn repeated(&mut self, body: &Statement<'_>, held: &Verdict) {
        self.branch += 1;
        self.step(body, held.clone());
        self.branch -= 1;
    }

    fn effect(&mut self, expression: &Expression<'_>, held: &Verdict) {
        match expression.get_inner_expression() {
            Expression::AssignmentExpression(a) => {
                let AssignmentTarget::AssignmentTargetIdentifier(id) = &a.left else {
                    return;
                };
                let name = id.name.as_str();
                let before = || self.answers.get(name).cloned().unwrap_or(Verdict::Open);
                match a.operator {
                    AssignmentOperator::Assign => self.holds(name, &a.right, held),
                    AssignmentOperator::LogicalOr | AssignmentOperator::BitwiseOR => {
                        let answer = held.clone().and(self.verdict(&a.right, true));
                        let answer = before().or(answer);
                        self.answers(name, answer);
                    }
                    AssignmentOperator::LogicalAnd | AssignmentOperator::BitwiseAnd => {
                        let answer = before().and(self.verdict(&a.right, true));
                        self.answers(name, answer);
                    }
                    _ => self.answers(name, Verdict::Open),
                }
            }
            // `LIST.forEach((one) => { if (url.includes(one)) ok = true })`
            Expression::CallExpression(call) => {
                let Some(member) = call.callee.get_inner_expression().as_member_expression() else {
                    return;
                };
                let name = member.static_property_name();
                if name.as_ref().and_then(|n| n.as_str()) != Some("forEach") {
                    return;
                }
                if let Some(Argument::ArrowFunctionExpression(each)) = call.arguments.first() {
                    self.binds(
                        each.params.items.first().map(|p| &p.pattern),
                        member.object(),
                    );
                    self.branch += 1;
                    match &each.body {
                        ArrowFunctionBody::FunctionBody(body) => {
                            // Its `return` answers nobody.
                            let returned = self.returned.clone();
                            self.walk(&body.statements, held.clone());
                            self.returned = returned;
                        }
                        other => {
                            if let Some(expression) = other.as_expression() {
                                self.effect(expression, held);
                            }
                        }
                    }
                    self.branch -= 1;
                }
            }
            _ => {}
        }
    }
}

/// `null`, `undefined`
fn nothing(value: &Expression<'_>) -> bool {
    match value.get_inner_expression() {
        Expression::NullLiteral(_) => true,
        Expression::Identifier(id) => id.name == "undefined",
        _ => false,
    }
}

/// Stands in a sample for a dot that admits any character, and for any text.
const ANY: char = '\u{1}';
const ANYTHING: char = '\u{2}';

/// What a pattern asks of an address, when other hosts match it too: where the listed text stands,
/// and a text that matches there.
fn pattern_asks(pattern: &str, place: Place) -> Option<(Asks, String)> {
    let (begins, body) = match pattern.strip_prefix('^') {
        Some(rest) => (true, rest),
        None => (false, pattern),
    };
    let (ends, body) = match body.strip_suffix('$') {
        Some(rest) if !rest.ends_with('\\') => (true, rest),
        _ => (false, body),
    };
    let mut chars = body.chars().peekable();
    let sample = sample(&mut chars, 0)?;
    let dots = |text: &str| text.replace(ANY, ".");
    // A host, or an address with one: `/^[a-z]+/` or `/[<>]/` is about something else.
    let names_host = |text: &str| {
        let text = text.rsplit("://").next().unwrap_or(text);
        let host = text.split(['/', '?', '#']).next().unwrap_or(text);
        let labels: Vec<&str> = host.trim_start_matches('.').split('.').collect();
        labels.len() > 1
            && labels.iter().all(|label| !label.is_empty())
            && labels
                .last()
                .is_some_and(|last| last.len() > 1 && last.chars().all(|c| c.is_ascii_alphabetic()))
    };
    // What stands behind the last part that admits anything.
    if let Some((before, after)) = sample.rsplit_once(ANYTHING) {
        let before = dots(&before.replace(ANYTHING, ""));
        let free =
            !begins || before.is_empty() || open_after(&before) != 0 && host_of(&before).is_none();
        let asks = if ends { Asks::Ends } else { Asks::Contains };
        let after = dots(after);
        return (free && names_host(&after)).then_some((asks, after));
    }
    let text = dots(&sample);
    if !begins {
        let asks = if ends { Asks::Ends } else { Asks::Contains };
        return names_host(&text).then_some((asks, text));
    }
    let admits = match place {
        Place::Address => open_after(&text) != 0,
        Place::Host => true,
    };
    if !ends && admits && (names_host(&text) || place == Place::Address) {
        return Some((Asks::Begins, text));
    }
    // `^https:\/\/www.good\.example\/` admits `https://wwwxgood.example/`: a dot before the last one
    // of the host. In place of the last it would be no host that somebody can have.
    let from = match place {
        Place::Address => sample.find("://")? + 3,
        Place::Host => 0,
    };
    let host = sample.get(from..)?;
    let host = &host[..host.find(['/', ':', '?', '#']).unwrap_or(host.len())];
    let (first, last) = host.rsplit_once(['.', ANY])?;
    if !first.contains(ANY) || !names_host(&dots(host)) {
        return None;
    }
    let other = format!("{}.{last}", first.replace(ANY, "x"));
    Some((Asks::AnyDot, text.replacen(&dots(host), &other, 1)))
}

/// A text that a simple pattern matches: literals, classes, groups and how often each may come.
/// `None` for anything else.
fn sample(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, depth: usize) -> Option<String> {
    if depth > 8 {
        return None;
    }
    let mut out = String::new();
    loop {
        let Some(&c) = chars.peek() else {
            return (depth == 0).then_some(out);
        };
        chars.next();
        let atom = match c {
            ')' => return (depth > 0).then_some(out),
            '|' => {
                // The first of them will do; what the others look like must still be read.
                sample_rest(chars, depth)?;
                return Some(out);
            }
            '^' | '$' | '*' | '+' | '?' | '{' => return None,
            '(' => {
                if chars.peek() == Some(&'?') {
                    chars.next();
                    if chars.next()? != ':' {
                        return None;
                    }
                }
                sample(chars, depth + 1)?
            }
            '[' => class_sample(chars)?.to_string(),
            '.' => ANY.to_string(),
            '\\' => match chars.next()? {
                'd' => "1".to_owned(),
                'w' => "a".to_owned(),
                'b' => String::new(),
                other if !other.is_ascii_alphanumeric() => other.to_string(),
                _ => return None,
            },
            other => other.to_string(),
        };
        let any = atom == ANY.to_string() || c == '[' && atom == ANYTHING.to_string();
        let anything = ANYTHING.to_string();
        match chars.peek() {
            Some('*' | '+') => {
                let star = chars.next() == Some('*');
                match (any, star) {
                    (true, _) => out.push_str(&anything),
                    (false, true) => {}
                    (false, false) => out.push_str(&atom),
                }
            }
            Some('?') => {
                chars.next();
            }
            Some('{') => {
                chars.next();
                let count: String = chars.by_ref().take_while(|c| *c != '}').collect();
                let least: usize = count.split(',').next()?.parse().ok()?;
                match any {
                    true => out.push_str(&anything),
                    false => out.push_str(&atom.repeat(least.min(16))),
                }
            }
            _ if c == '[' && any => out.push('a'),
            _ => out.push_str(&atom),
        }
        // `+?`, `*?`: as few as will do.
        if chars.peek() == Some(&'?') {
            chars.next();
        }
    }
}

/// Reads the other alternatives of a group; a pattern with alternatives of its own is not judged.
fn sample_rest(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, depth: usize) -> Option<()> {
    (depth > 0)
        .then(|| sample(chars, depth))
        .flatten()
        .map(|_| ())
}

/// A character of a class; [`ANYTHING`] for one that names what it does not admit. One without a
/// `/` keeps the text inside of the host: not judged.
fn class_sample(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<char> {
    let mut first = None;
    let mut slash = false;
    let negated = chars.peek() == Some(&'^');
    loop {
        match chars.next()? {
            ']' => break,
            '\\' => {
                let c = match chars.next()? {
                    'd' => '1',
                    'w' => 'a',
                    other => other,
                };
                slash |= c == '/';
                first = first.or(Some(c));
            }
            c => {
                slash |= c == '/';
                first = first.or(Some(c));
            }
        }
    }
    match negated {
        true => (!slash).then_some(ANYTHING),
        false => first,
    }
}

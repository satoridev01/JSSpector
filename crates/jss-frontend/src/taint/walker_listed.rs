//! Functions that answer only with values the server listed (see [`LISTED`]). Everything here
//! fails closed: a form that is not followed leaves the value the caller's.

use super::*;

/// What a `const` of the module holds, written out in full and only ever read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Collection {
    /// `['png']`, `new Set(['png'])`
    List,
    /// `{ 'image/png': 'png' }`
    Table,
    /// `{ image: ['png'] }`
    Lists,
}

fn literal_array(expr: &Expression<'_>) -> bool {
    matches!(
        expr.get_inner_expression(),
        Expression::ArrayExpression(array)
            if array.elements.iter().all(|e| e.as_expression().is_some_and(constant_literal))
    )
}

fn collection_of(init: &Expression<'_>) -> Option<Collection> {
    match init.get_inner_expression() {
        array @ Expression::ArrayExpression(_) => literal_array(array).then_some(Collection::List),
        Expression::NewExpression(new) => (matches!(
            new.callee.get_inner_expression(),
            Expression::Identifier(id) if id.name == "Set"
        ) && new.arguments.len() == 1
            && new
                .arguments
                .first()
                .and_then(Argument::as_expression)
                .is_some_and(literal_array))
        .then_some(Collection::List),
        Expression::ObjectExpression(object) => {
            let every = |is: fn(&Expression<'_>) -> bool| {
                object.properties.iter().all(|property| {
                    matches!(property, ObjectPropertyKind::ObjectProperty(p) if is(&p.value))
                })
            };
            if every(constant_literal) {
                Some(Collection::Table)
            } else {
                every(literal_array).then_some(Collection::Lists)
            }
        }
        _ => None,
    }
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// The module's constant lists and tables that the file does nothing with but read: one that is
/// written to, passed on, exported by name or declared again may hold what a caller sent.
pub(super) fn constant_collections(
    body: &[Statement<'_>],
    source: &str,
) -> BTreeMap<String, Collection> {
    let mut declared = BTreeMap::new();
    for statement in body {
        let Statement::VariableDeclaration(d) = statement else {
            continue;
        };
        if d.kind != VariableDeclarationKind::Const {
            continue;
        }
        for declarator in &d.declarations {
            if let BindingPattern::BindingIdentifier(id) = &declarator.id
                && let Some(kind) = declarator.init.as_ref().and_then(collection_of)
            {
                declared.insert(id.name.as_str().to_owned(), (kind, id.span.start as usize));
            }
        }
    }
    let mut at = 0;
    for piece in source.split_inclusive(|c| !is_word(c)) {
        let start = at;
        at += piece.len();
        let word = piece.trim_end_matches(|c| !is_word(c));
        let Some(&(kind, declaration)) = declared.get(word) else {
            continue;
        };
        // `other.NAME` is a property of something else; `...NAME` is the collection.
        let before = &source[..start];
        let property = before.ends_with('.') && !before.ends_with("..");
        if start != declaration
            && !property
            && !only_reads(before, &source[start + word.len()..], kind)
        {
            declared.remove(word);
        }
    }
    declared
        .into_iter()
        .map(|(name, (kind, _))| (name, kind))
        .collect()
}

/// Whether a collection's name stands where it is only read: an entry of a table used as a
/// value, or a question to a list (`KINDS[type]?.includes(x)`).
fn only_reads(before: &str, after: &str, kind: Collection) -> bool {
    let mut rest = after.trim_start();
    let mut members = Vec::new();
    loop {
        if let Some(index) = rest.strip_prefix("?.[").or_else(|| rest.strip_prefix('[')) {
            let Some((key, tail)) = index.split_once(']') else {
                return false;
            };
            if !key.chars().all(|c| is_word(c) || ".'\"/+-".contains(c)) {
                return false;
            }
            members.push("");
            rest = tail.trim_start();
        } else if let Some(member) = rest.strip_prefix("?.").or_else(|| rest.strip_prefix('.')) {
            let end = member.find(|c| !is_word(c)).unwrap_or(member.len());
            members.push(&member[..end]);
            rest = member[end..].trim_start();
        } else {
            break;
        }
    }
    let called = rest.starts_with('(');
    let asked = called
        && members
            .last()
            .is_some_and(|m| ["includes", "has", "indexOf", "join"].contains(m));
    match kind {
        Collection::List => members.len() == 1 && asked,
        Collection::Lists => members.len() == 2 && asked,
        // Its values are primitives: whatever is called on one changes nothing.
        Collection::Table => {
            !members.is_empty() && !(called && members.len() == 1) && stands_as_value(before, rest)
        }
    }
}

/// Whether an entry between `before` and `after` is a value and not a target. A target can be
/// written in many ways (`[T[k], x] = …`, `for (T[k] of …)`), so the places of a value are
/// listed: any other is taken for a write.
fn stands_as_value(before: &str, after: &str) -> bool {
    let before = before.trim_end();
    let after = after.trim_start();
    // `if (T[k])`, `(T[k] || x)`
    let in_parentheses =
        before.ends_with('(') && after.starts_with([')', '|', '&', '?', '=', '!', '+']);
    let after_operator = (before.ends_with(['=', '|', '&', '?', '!', '>', '+', '-', '*', '<'])
        && !before.ends_with("++")
        && !before.ends_with("--"))
        || before.ends_with("return")
        || before.ends_with("${");
    let next = after.trim_start_matches(|c: char| c.is_whitespace() || c == ')');
    let operator: String = next
        .chars()
        .take_while(|c| "=+-*/%<>&|^?!".contains(*c))
        .collect();
    let written = operator.starts_with("++")
        || operator.starts_with("--")
        || (operator.ends_with('=')
            && !["==", "===", "!=", "!==", "<=", ">="].contains(&operator.as_str()));
    // `((T[k]), x) = …`
    let listed = in_parentheses && next.starts_with([',', ']']);
    (in_parentheses || after_operator) && !written && !listed
}

/// Whether working out `expr` does nothing but give a value: no write, no `await`, and no call
/// but of those that only answer. A callback called or a field set could carry the name off.
fn inert(expr: &Expression<'_>) -> bool {
    match expr.get_inner_expression() {
        e if constant_literal(e) => true,
        Expression::RegExpLiteral(_) | Expression::Identifier(_) => true,
        Expression::StaticMemberExpression(member) => inert(&member.object),
        Expression::ComputedMemberExpression(member) => {
            inert(&member.object) && inert(&member.expression)
        }
        Expression::ChainExpression(chain) => match &chain.expression {
            oxc_ast::ast::ChainElement::CallExpression(call) => inert_call(call),
            other => other.as_member_expression().is_some_and(|m| {
                inert(m.object())
                    && match m {
                        oxc_ast::ast::MemberExpression::ComputedMemberExpression(m) => {
                            inert(&m.expression)
                        }
                        _ => true,
                    }
            }),
        },
        Expression::CallExpression(call) => inert_call(call),
        Expression::TemplateLiteral(t) => t.expressions.iter().all(inert),
        Expression::ArrayExpression(array) => array
            .elements
            .iter()
            .all(|e| e.as_expression().is_some_and(inert)),
        Expression::BinaryExpression(b) => inert(&b.left) && inert(&b.right),
        Expression::LogicalExpression(l) => inert(&l.left) && inert(&l.right),
        Expression::ConditionalExpression(c) => {
            inert(&c.test) && inert(&c.consequent) && inert(&c.alternate)
        }
        Expression::UnaryExpression(u) => u.operator != UnaryOperator::Delete && inert(&u.argument),
        _ => false,
    }
}

fn inert_call(call: &CallExpression<'_>) -> bool {
    let mut arguments = call.arguments.iter().map(Argument::as_expression);
    match call.callee.get_inner_expression() {
        Expression::Identifier(id) => {
            matches!(id.name.as_str(), "String" | "Number" | "Boolean")
                && arguments.all(|a| a.is_some_and(inert))
        }
        callee => callee.as_member_expression().is_some_and(|member| {
            let Some(name) = member.static_property_name().and_then(|n| n.as_str()) else {
                return false;
            };
            // What replaces a match may be a function: only one written out is not.
            let replaces = matches!(name, "replace" | "replaceAll");
            let answers = has(&m().pass_methods, name)
                || has(&m().string_only_methods, name)
                || [
                    "extname",
                    "basename",
                    "dirname",
                    "includes",
                    "has",
                    "indexOf",
                    "lastIndexOf",
                    "test",
                    "pop",
                    "shift",
                ]
                .contains(&name);
            answers
                && inert(member.object())
                && arguments.all(|a| {
                    a.is_some_and(|a| {
                        inert(a)
                            && (!replaces
                                || constant_literal(a)
                                || matches!(a, Expression::RegExpLiteral(_)))
                    })
                })
        }),
    }
}

/// The bodies of the functions the module itself declares: only a call by name of one of these
/// is known to reach it, not a method that shares the name. A parameter that runs something
/// when it is bound keeps a function out.
pub(super) fn module_functions(body: &[Statement<'_>]) -> BTreeSet<u32> {
    fn quiet(params: &FormalParameters<'_>) -> bool {
        params.items.iter().all(|p| {
            matches!(p.pattern, BindingPattern::BindingIdentifier(_))
                && p.initializer.as_ref().is_none_or(|d| inert(d))
        })
    }
    fn function(f: &Function<'_>, out: &mut BTreeSet<u32>) {
        if let Some(body) = &f.body
            && quiet(&f.params)
        {
            out.insert(body.span.start);
        }
    }
    fn variables(d: &VariableDeclaration<'_>, out: &mut BTreeSet<u32>) {
        // A `let` may hold another function by the time it is called.
        if d.kind != VariableDeclarationKind::Const {
            return;
        }
        for init in d.declarations.iter().filter_map(|d| d.init.as_ref()) {
            match init.get_inner_expression() {
                Expression::ArrowFunctionExpression(f) if quiet(&f.params) => {
                    out.insert(f.body.span().start);
                }
                Expression::FunctionExpression(f) => function(f, out),
                _ => {}
            }
        }
    }
    let mut out = BTreeSet::new();
    for statement in body {
        match statement {
            Statement::FunctionDeclaration(f) => function(f, &mut out),
            Statement::VariableDeclaration(d) => variables(d, &mut out),
            Statement::ExportDeclaration(export) => match &export.declaration {
                Declaration::FunctionDeclaration(f) => function(f, &mut out),
                Declaration::VariableDeclaration(d) => variables(d, &mut out),
                _ => {}
            },
            Statement::ExportDefaultDeclaration(export) => {
                if let ExportDefaultDeclarationKind::FunctionDeclaration(f) = &export.declaration {
                    function(f, &mut out);
                }
            }
            _ => {}
        }
    }
    out
}

/// What stands at a point of a function being judged: its `const`s, which nothing reassigns,
/// and those of them that a list holds there.
#[derive(Clone, Default)]
pub(super) struct Scope {
    consts: Vec<String>,
    held: Vec<String>,
}

/// The arguments of the calls of `names` in a naming function's body: what such a function is
/// given does not reach the name it answers with. A form not followed keeps its text.
fn given(expr: &Expression<'_>, names: &[String], out: &mut Vec<Span>) {
    match expr.get_inner_expression() {
        Expression::CallExpression(call) => {
            let listed = matches!(
                call.callee.get_inner_expression(),
                Expression::Identifier(id) if names.iter().any(|n| id.name == n.as_str())
            );
            for argument in call.arguments.iter().filter_map(Argument::as_expression) {
                // `helper(cb(null, name))` hands the name on before the helper is asked.
                if listed && inert(argument) {
                    out.push(argument.span());
                } else {
                    given(argument, names, out);
                }
            }
        }
        Expression::TemplateLiteral(t) => {
            t.expressions.iter().for_each(|e| given(e, names, out));
        }
        Expression::BinaryExpression(b) => {
            given(&b.left, names, out);
            given(&b.right, names, out);
        }
        Expression::LogicalExpression(l) => {
            given(&l.left, names, out);
            given(&l.right, names, out);
        }
        Expression::ConditionalExpression(c) => {
            given(&c.test, names, out);
            given(&c.consequent, names, out);
            given(&c.alternate, names, out);
        }
        Expression::ArrowFunctionExpression(f) => match &f.body {
            ArrowFunctionBody::FunctionBody(body) => {
                body.statements.iter().for_each(|s| given_in(s, names, out));
            }
            other => {
                if let Some(expr) = other.as_expression() {
                    given(expr, names, out);
                }
            }
        },
        Expression::FunctionExpression(f) => {
            if let Some(body) = &f.body {
                body.statements.iter().for_each(|s| given_in(s, names, out));
            }
        }
        _ => {}
    }
}

fn given_in(statement: &Statement<'_>, names: &[String], out: &mut Vec<Span>) {
    match statement {
        Statement::ExpressionStatement(e) => given(&e.expression, names, out),
        Statement::ReturnStatement(r) => {
            if let Some(value) = &r.argument {
                given(value, names, out);
            }
        }
        Statement::VariableDeclaration(d) => d
            .declarations
            .iter()
            .filter_map(|declarator| declarator.init.as_ref())
            .for_each(|init| given(init, names, out)),
        Statement::IfStatement(i) => {
            given_in(&i.consequent, names, out);
            if let Some(alternate) = &i.alternate {
                given_in(alternate, names, out);
            }
        }
        Statement::BlockStatement(b) => b.body.iter().for_each(|s| given_in(s, names, out)),
        _ => {}
    }
}

impl Walker<'_> {
    /// The text of `naming` without what it gives to functions that answer only with listed
    /// values: `safeExtension(file.originalname)` gives back nothing of an unlisted name.
    pub(super) fn unlisted_text(&self, naming: &Expression<'_>) -> String {
        let mut spans = Vec::new();
        given(naming, &self.listed_names(), &mut spans);
        spans.sort_by_key(|span| span.start);
        let mut text = String::new();
        let mut from = naming.span().start;
        for span in spans {
            text.push_str(Span::new(from, span.start).source_text(self.source));
            from = span.end;
        }
        text.push_str(Span::new(from, naming.span().end).source_text(self.source));
        text
    }

    /// The functions that answer only with listed values, by the name this file calls them.
    fn listed_names(&self) -> Vec<String> {
        let own = self
            .summaries
            .iter()
            .filter(|(name, list)| {
                !self.relative.contains_key(*name) && list.iter().any(|s| s.api == LISTED)
            })
            .map(|(name, _)| name.clone());
        let imported = self.relative.iter().filter_map(|(local, (spec, export))| {
            let export = export.as_deref().unwrap_or("default");
            let (file, name) = self.exported_function(spec, export)?;
            self.external
                .get(&name)?
                .iter()
                .any(|s| s.api == LISTED && s.defined_in.as_deref() == Some(file.as_str()))
                .then(|| local.clone())
        });
        // A function declared inside another may be the one a call there means.
        own.chain(imported)
            .filter(|name| !self.nested_fns.contains_key(name))
            .collect()
    }

    /// A body that ends in a `return` of a value and returns only listed ones. One that can
    /// end without a value hands what it has to a callback or a store.
    pub(super) fn body_listed(&self, statements: &[Statement<'_>]) -> bool {
        matches!(
            statements.last(),
            Some(Statement::ReturnStatement(r)) if r.argument.is_some()
        ) && self.returns_listed(statements, &Scope::default())
    }

    /// Summary pass: a function of the module that answers only with listed values.
    pub(super) fn record_listed(&mut self, listed: bool, body: Span, env: &Env) {
        if !listed || !self.summarize || !self.module_functions.contains(&body.start) {
            return;
        }
        let list = self.summaries.entry(env.function.clone()).or_default();
        if list.iter().any(|s| s.api == LISTED) {
            return;
        }
        list.push(Summary {
            param: 0,
            class: VulnClass::CodeInjection,
            severity: Severity::Low,
            api: LISTED.to_owned(),
            arg: body,
            call: body,
            steps: Vec::new(),
            at_sink: Origin::source("param", body),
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

    fn returns_listed(&self, statements: &[Statement<'_>], outer: &Scope) -> bool {
        let mut scope = outer.clone();
        statements
            .iter()
            .all(|s| self.statement_listed(s, &mut scope))
    }

    fn statement_listed(&self, statement: &Statement<'_>, scope: &mut Scope) -> bool {
        match statement {
            Statement::ReturnStatement(r) => r
                .argument
                .as_ref()
                .is_some_and(|value| self.listed_value(value, scope)),
            Statement::BlockStatement(b) => self.returns_listed(&b.body, scope),
            // A pattern may hide any name and run a default: it is not followed.
            Statement::VariableDeclaration(d) => d.declarations.iter().all(|declarator| {
                let BindingPattern::BindingIdentifier(id) = &declarator.id else {
                    return false;
                };
                let name = id.name.as_str();
                scope.held.retain(|held| held != name);
                scope.consts.retain(|held| held != name);
                if d.kind == VariableDeclarationKind::Const {
                    scope.consts.push(name.to_owned());
                }
                declarator.init.as_ref().is_none_or(|init| inert(init))
            }),
            Statement::ThrowStatement(t) => match t.argument.get_inner_expression() {
                Expression::NewExpression(new) => {
                    matches!(
                        new.callee.get_inner_expression(),
                        Expression::Identifier(id) if id.name.ends_with("Error")
                    ) && new
                        .arguments
                        .iter()
                        .all(|a| a.as_expression().is_some_and(inert))
                }
                other => inert(other),
            },
            Statement::EmptyStatement(_) => true,
            Statement::IfStatement(i) => {
                let mut holds = scope.clone();
                self.held_by(&i.test, true, &mut holds);
                let consequent = self.statement_listed(&i.consequent, &mut holds);
                let alternate = i
                    .alternate
                    .as_ref()
                    .is_none_or(|a| self.statement_listed(a, &mut scope.clone()));
                // `if (!LIST.includes(x)) return '';`: held past here.
                if guards::exits(&i.consequent) {
                    self.held_by(&i.test, false, scope);
                }
                inert(&i.test) && consequent && alternate
            }
            // Anything else may return, or do something with what it was given.
            _ => false,
        }
    }

    /// Adds the `const`s that a constant list holds when `test` evaluates to `truth`:
    /// `KINDS[type]?.includes(ext)` holds `ext`.
    fn held_by(&self, test: &Expression<'_>, truth: bool, scope: &mut Scope) {
        let call = match test.get_inner_expression() {
            Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
                return self.held_by(&u.argument, !truth, scope);
            }
            Expression::LogicalExpression(l)
                if (l.operator == LogicalOperator::And && truth)
                    || (l.operator == LogicalOperator::Or && !truth) =>
            {
                self.held_by(&l.left, truth, scope);
                return self.held_by(&l.right, truth, scope);
            }
            Expression::CallExpression(call) if truth => call,
            Expression::ChainExpression(chain) if truth => match &chain.expression {
                oxc_ast::ast::ChainElement::CallExpression(call) => call,
                _ => return,
            },
            _ => return,
        };
        let Some(member) = call.callee.get_inner_expression().as_member_expression() else {
            return;
        };
        let asks = member
            .static_property_name()
            .and_then(|n| n.as_str())
            .is_some_and(|n| matches!(n, "includes" | "has"));
        let list = member.object().get_inner_expression();
        let constant = match list {
            Expression::Identifier(id) => self.is_collection(&id.name, Collection::List),
            other => {
                literal_array(other)
                    || other.as_member_expression().is_some_and(|m| {
                        matches!(
                            m.object().get_inner_expression(),
                            Expression::Identifier(id)
                                if self.is_collection(&id.name, Collection::Lists)
                        )
                    })
            }
        };
        if asks
            && constant
            && let Some(Expression::Identifier(value)) = call
                .arguments
                .first()
                .and_then(Argument::as_expression)
                .map(Expression::get_inner_expression)
            && scope.consts.iter().any(|c| value.name == c.as_str())
        {
            scope.held.push(value.name.as_str().to_owned());
        }
    }

    fn is_collection(&self, name: &str, kind: Collection) -> bool {
        self.collections.get(name) == Some(&kind)
    }

    /// A literal, an entry of a constant table, a `const` a list holds, or text built of these.
    pub(super) fn listed_value(&self, value: &Expression<'_>, scope: &Scope) -> bool {
        inert(value) && self.chosen_value(value, scope)
    }

    fn chosen_value(&self, value: &Expression<'_>, scope: &Scope) -> bool {
        match value.get_inner_expression() {
            e if constant_literal(e) => true,
            Expression::Identifier(id) => scope.held.iter().any(|h| id.name == h.as_str()),
            Expression::TemplateLiteral(t) => {
                t.expressions.iter().all(|e| self.listed_value(e, scope))
            }
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
                self.listed_value(&b.left, scope) && self.listed_value(&b.right, scope)
            }
            Expression::LogicalExpression(l) if l.operator != LogicalOperator::And => {
                self.listed_value(&l.left, scope) && self.listed_value(&l.right, scope)
            }
            Expression::ConditionalExpression(c) => [(&c.consequent, true), (&c.alternate, false)]
                .into_iter()
                .all(|(branch, truth)| {
                    let mut scope = scope.clone();
                    self.held_by(&c.test, truth, &mut scope);
                    self.listed_value(branch, &scope)
                }),
            e => e.as_member_expression().is_some_and(|m| {
                matches!(
                    m.object().get_inner_expression(),
                    Expression::Identifier(id)
                        if self.is_collection(&id.name, Collection::Table)
                )
            }),
        }
    }
}

//! Writes at the end of a walk along keys: `for (const k of path.split('.')) at = at[k]; at[last] = v`
//! writes to `Object.prototype` when a key is `__proto__`, as does `delete at[last]`. Judged by
//! the shape of the function alone, as a utility is: whoever calls it chooses the keys.

use super::*;

/// What the function being walked says about keys and the objects it walked along them. Saved
/// and restored around each named function; a callback shares its function's.
#[derive(Debug, Clone, Default)]
pub(super) struct Walks {
    /// The function names a check of the keys: `__proto__`, `hasOwn`, `constructor`, ...
    guarded: bool,
    /// The function looks for the inherited key itself: `__proto__`, `hasOwn`.
    inherited_checked: bool,
    /// The parameters of the named function.
    params: BTreeSet<String>,
    /// Lists of keys that come from outside: `path.split('.')`, `Object.keys(x)`, `node.key`.
    lists: BTreeSet<String>,
    /// Names that hold one key, and the list it was taken from: `const k = keys[i]`.
    keys: BTreeMap<String, String>,
    /// Names that hold a property name of data: of `Object.keys`, `for in`, `split`.
    property_names: BTreeSet<String>,
    /// Counters of `for (let i = 0; ...)`: numbers, no keys of an object's chain.
    counters: BTreeSet<String>,
    /// `const next = at[k]`: next -> (at, list).
    next: BTreeMap<String, (String, String)>,
    /// Names that walked along keys of a list: name -> list.
    walked: BTreeMap<String, String>,
    /// Writes written before the step of their walk (`if (last) at[k] = v; else at = at[k]`).
    pending: Vec<(String, String, Span, Span)>,
    /// The writes reported.
    reported: BTreeSet<u32>,
}

/// Words with which code guards the keys it follows.
const KEY_GUARDS: [&str; 8] = [
    "proto",
    "hasown",
    "constructor",
    "unsafe",
    "forbidden",
    "reserved",
    "denylist",
    "create(null)",
];

impl Walks {
    pub(super) fn of(body: &str, params: &FormalParameters<'_>) -> Self {
        let body = body.to_ascii_lowercase();
        Walks {
            guarded: KEY_GUARDS.iter().any(|word| body.contains(word)),
            inherited_checked: ["__proto__", "hasown"]
                .iter()
                .any(|word| body.contains(word)),
            params: params
                .items
                .iter()
                .filter_map(|p| p.pattern.get_identifier_name())
                .map(|name| name.to_string())
                .collect(),
            ..Walks::default()
        }
    }

    /// Whether the function guards a dictionary against its inherited keys.
    pub(super) fn checks_inherited(&self) -> bool {
        self.inherited_checked
    }

    /// Whether `name` holds a list of keys that the caller, or an input, chose.
    fn foreign(&self, name: &str) -> bool {
        self.lists.contains(name) || self.params.contains(name)
    }

    /// The list `key` was taken from: `keys[i]`, `keys.pop()`, a name that holds one of them.
    fn list_of(&self, key: &Expression<'_>) -> Option<String> {
        match key.get_inner_expression() {
            Expression::Identifier(id) => self.keys.get(id.name.as_str()).cloned(),
            Expression::ComputedMemberExpression(member) => {
                match member.object.get_inner_expression() {
                    Expression::Identifier(list) if self.foreign(list.name.as_str()) => {
                        Some(list.name.as_str().to_owned())
                    }
                    _ => None,
                }
            }
            Expression::CallExpression(call) => {
                let member = call.callee.get_inner_expression().as_member_expression()?;
                let method = member.static_property_name()?;
                let Expression::Identifier(list) = member.object().get_inner_expression() else {
                    return None;
                };
                (["pop", "shift", "at"].contains(&method.as_str().unwrap_or(""))
                    && self.foreign(list.name.as_str()))
                .then(|| list.name.as_str().to_owned())
            }
            _ => None,
        }
    }

    /// The key of the step, when the value of `expr` is `name[key]`: `at[k]`, `at[k] || {}`,
    /// `at[k] = at[k] || {}`, `at[k] ??= {}`, `at[k] || (at[k] = {})`.
    fn step<'e, 'a>(expr: &'e Expression<'a>, name: &str) -> Option<&'e Expression<'a>> {
        let read = |object: &Expression<'a>| matches!(object.get_inner_expression(), Expression::Identifier(id) if id.name == name);
        match expr.get_inner_expression() {
            Expression::ComputedMemberExpression(member) if read(&member.object) => {
                Some(&member.expression)
            }
            Expression::AssignmentExpression(assign) => match &assign.left {
                AssignmentTarget::ComputedMemberExpression(member) if read(&member.object) => {
                    Some(&member.expression)
                }
                _ => None,
            },
            Expression::LogicalExpression(l) => {
                Walks::step(&l.left, name).or_else(|| Walks::step(&l.right, name))
            }
            Expression::ConditionalExpression(c) => {
                Walks::step(&c.consequent, name).or_else(|| Walks::step(&c.alternate, name))
            }
            _ => None,
        }
    }

    /// Whether `value` only makes the next step: `{}`, `[]`, `new Map()`, `at[k] || {}`.
    fn makes_a_node(value: &Expression<'_>, object: &str) -> bool {
        match value.get_inner_expression() {
            Expression::ObjectExpression(o) => o.properties.is_empty(),
            Expression::ArrayExpression(a) => a.elements.is_empty(),
            Expression::NewExpression(_) => true,
            Expression::ConditionalExpression(c) => {
                Walks::makes_a_node(&c.consequent, object)
                    && Walks::makes_a_node(&c.alternate, object)
            }
            other => Walks::step(other, object).is_some(),
        }
    }
}

/// The list of keys an expression makes: `text.split('.').filter(Boolean)`, `Object.keys(o)`.
fn makes_a_list(expr: &Expression<'_>) -> bool {
    let Expression::CallExpression(call) = expr.get_inner_expression() else {
        return false;
    };
    let Some(member) = call.callee.get_inner_expression().as_member_expression() else {
        return false;
    };
    let object = member.object().get_inner_expression();
    match member
        .static_property_name()
        .and_then(|n| n.as_str().map(str::to_owned))
    {
        // `'a.b'.split('.')` is written in the program.
        Some(method) if method == "split" => !matches!(object, Expression::StringLiteral(_)),
        Some(method) if method == "match" => true,
        Some(method) if ["filter", "map", "slice", "reverse"].contains(&method.as_str()) => {
            makes_a_list(object)
        }
        Some(method) if ["keys", "getOwnPropertyNames"].contains(&method.as_str()) => {
            matches!(object, Expression::Identifier(id) if id.name == "Object" || id.name == "Reflect")
        }
        _ => false,
    }
}

/// `Object.keys(x)`, `Object.entries(x)`, `text.split(',')`: what names properties of data.
fn names_properties(expr: &Expression<'_>) -> bool {
    let Expression::CallExpression(call) = expr.get_inner_expression() else {
        return false;
    };
    let Some(member) = call.callee.get_inner_expression().as_member_expression() else {
        return false;
    };
    let object = member.object().get_inner_expression();
    match member.static_property_name().and_then(|n| n.as_str()) {
        Some("split") => !matches!(object, Expression::StringLiteral(_)),
        Some("keys" | "entries" | "getOwnPropertyNames" | "ownKeys") => {
            matches!(object, Expression::Identifier(id) if id.name == "Object" || id.name == "Reflect")
        }
        Some("filter" | "slice" | "sort" | "reverse") => names_properties(object),
        _ => false,
    }
}

/// The name a binding gives the key: `key`, or the first of a `[key, value]` pair.
fn key_name(pattern: &BindingPattern<'_>) -> Option<String> {
    let pattern = match pattern {
        BindingPattern::ArrayPattern(array) => array.elements.first()?.as_ref()?,
        other => other,
    };
    pattern.get_identifier_name().map(|name| name.to_string())
}

impl Walker<'_> {
    /// Whether `key` names a property of data here, as far as its binding says.
    pub(super) fn names_data_property(&self, key: &str) -> bool {
        self.walks.property_names.contains(key)
    }

    /// Whether `expr` makes a list of keys that somebody else may have chosen: not one split
    /// from a text of this file's own (`const PATH = 'a.b'; PATH.split('.')`).
    fn lists_keys(&self, expr: &Expression<'_>) -> bool {
        makes_a_list(expr) && !self.splits_own_text(expr)
    }

    fn splits_own_text(&self, expr: &Expression<'_>) -> bool {
        let Expression::CallExpression(call) = expr.get_inner_expression() else {
            return false;
        };
        let Some(member) = call.callee.get_inner_expression().as_member_expression() else {
            return false;
        };
        match member.object().get_inner_expression() {
            Expression::Identifier(text) => {
                !self.walks.params.contains(text.name.as_str())
                    && self.constants.contains_key(text.name.as_str())
            }
            // `PATH.split('.').filter(Boolean)`
            object => self.splits_own_text(object),
        }
    }

    /// `const name = init`, or `name = init`: a list of keys, one key, a step of a walk.
    pub(super) fn walk_bind(&mut self, name: &str, init: &Expression<'_>, env: &Env) {
        if self.walks.guarded {
            return;
        }
        // `var keys = node.key` of a parameter, `keys = path.split('.')`.
        let from_parameter = matches!(init.get_inner_expression(), Expression::StaticMemberExpression(m)
            if matches!(m.object.get_inner_expression(), Expression::Identifier(root)
                if self.walks.params.contains(root.name.as_str())));
        if self.lists_keys(init) || from_parameter {
            self.walks.lists.insert(name.to_owned());
        }
        if let Some(list) = self.walks.list_of(init) {
            self.walks.keys.insert(name.to_owned(), list);
        }
        // `const parent = keys.slice(0, -1).reduce((at, k) => at[k], target)`.
        if let Expression::CallExpression(call) = init.get_inner_expression()
            && let Some(list) = self.reduced_walk(call)
        {
            self.walks.walked.insert(name.to_owned(), list);
        }
        if let Expression::ComputedMemberExpression(read) = init.get_inner_expression()
            && let Expression::Identifier(object) = read.object.get_inner_expression()
            && let Some(list) = self.walks.list_of(&read.expression)
        {
            self.walks
                .next
                .insert(name.to_owned(), (object.name.as_str().to_owned(), list));
        }
        // `at = at[k]`, or `at = next` with `const next = at[k]`.
        let list = match Walks::step(init, name) {
            Some(key) => self.walks.list_of(key),
            None => match init.get_inner_expression() {
                Expression::Identifier(next) => self
                    .walks
                    .next
                    .get(next.name.as_str())
                    .filter(|(from, _)| from == name)
                    .map(|(_, list)| list.clone()),
                _ => None,
            },
        };
        if let Some(list) = list {
            self.walks.walked.insert(name.to_owned(), list.clone());
            let ready: Vec<(Span, Span)> = self
                .walks
                .pending
                .iter()
                .filter(|(object, of, _, _)| object == name && *of == list)
                .map(|(_, _, write, key)| (*write, *key))
                .collect();
            for (write, key) in ready {
                self.walk_report(name, write, key, false, env);
            }
        }
    }

    /// `keys.reduce((at, k) => at[k] = at[k] || {}, root)`, also over `keys.slice(..)`: what it
    /// gives back walked along `keys`.
    fn reduced_walk(&self, call: &CallExpression<'_>) -> Option<String> {
        let member = call.callee.get_inner_expression().as_member_expression()?;
        if member.static_property_name()?.as_str() != Some("reduce") {
            return None;
        }
        let list = self.iterated_list(member.object())?;
        let Some(Expression::ArrowFunctionExpression(callback)) = call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .map(Expression::get_inner_expression)
        else {
            return None;
        };
        let walked = callback
            .params
            .items
            .first()
            .and_then(|p| p.pattern.get_identifier_name())?;
        let returned = match &callback.body {
            ArrowFunctionBody::FunctionBody(body) => match body.statements.last()? {
                Statement::ReturnStatement(r) => r.argument.as_ref()?,
                _ => return None,
            },
            other => other.as_expression()?,
        };
        Walks::step(returned, walked.as_str()).map(|_| list)
    }

    /// The list a loop or `forEach` goes over: `keys`, `keys.slice(0, -1)`, `text.split('.')`.
    fn iterated_list(&self, expr: &Expression<'_>) -> Option<String> {
        match expr.get_inner_expression() {
            Expression::Identifier(id) if self.walks.foreign(id.name.as_str()) => {
                Some(id.name.as_str().to_owned())
            }
            Expression::CallExpression(call) => {
                if self.lists_keys(expr) {
                    // Its own list: the writes must take their key from it too.
                    return Some(format!("\u{1}{}", call.span.start));
                }
                let member = call.callee.get_inner_expression().as_member_expression()?;
                ["slice", "filter", "map", "reverse"]
                    .contains(&member.static_property_name()?.as_str().unwrap_or(""))
                    .then(|| self.iterated_list(member.object()))?
            }
            _ => None,
        }
    }

    /// `for (const k of keys)` / `for (const k in source)`: `k` is a key of that list.
    pub(super) fn walk_loop(
        &mut self,
        left: &ForStatementLeft<'_>,
        right: &Expression<'_>,
        keys_of_object: bool,
    ) {
        let ForStatementLeft::VariableDeclaration(d) = left else {
            return;
        };
        if (keys_of_object || names_properties(right))
            && let Some(key) = d
                .declarations
                .first()
                .and_then(|declarator| key_name(&declarator.id))
        {
            self.walks.property_names.insert(key);
        }
        let name = d
            .declarations
            .first()
            .and_then(|declarator| declarator.id.get_identifier_name());
        if let (Some(name), Some(list)) = (name, self.iterated_list(right)) {
            self.walks.keys.insert(name.to_string(), list);
        }
    }

    /// `for (let i = 0; ...)`.
    pub(super) fn walk_counters(&mut self, declaration: &VariableDeclaration<'_>) {
        for declarator in &declaration.declarations {
            if let Some(name) = declarator.id.get_identifier_name()
                && matches!(&declarator.init, Some(Expression::NumericLiteral(_)))
            {
                self.walks.counters.insert(name.to_string());
            }
        }
    }

    /// Whether `key` is a counter of a loop.
    pub(super) fn counts(&self, key: &str) -> bool {
        self.walks.counters.contains(key)
    }

    /// `keys.forEach((k) => ...)`, `keys.reduce((at, k) => ...)`: the callback's `k` is a key of
    /// `keys`, and a reduce that gives back `at[k]` walks `at`.
    pub(super) fn walk_callback(&mut self, call: &CallExpression<'_>) {
        let Some(member) = call.callee.get_inner_expression().as_member_expression() else {
            return;
        };
        if names_properties(member.object()) {
            let reduces = member
                .static_property_name()
                .and_then(|n| n.as_str())
                .is_some_and(|n| n == "reduce");
            let callback = call
                .arguments
                .first()
                .and_then(Argument::as_expression)
                .map(Expression::get_inner_expression);
            let params = match callback {
                Some(Expression::ArrowFunctionExpression(f)) => Some(&f.params),
                Some(Expression::FunctionExpression(f)) => Some(&f.params),
                _ => None,
            };
            if let Some(key) = params
                .and_then(|p| p.items.get(usize::from(reduces)))
                .and_then(|p| key_name(&p.pattern))
            {
                self.walks.property_names.insert(key);
            }
        }
        // `ALLOWED.has(key)`, `allowed.includes(keys[i])`: the keys are held against a list.
        if matches!(
            member.static_property_name().and_then(|n| n.as_str()),
            Some("has" | "includes")
        ) && call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .is_some_and(|key| self.walks.list_of(key).is_some())
        {
            self.walks.guarded = true;
        }
        if self.walks.guarded {
            return;
        }
        let key_at = match member
            .static_property_name()
            .and_then(|n| n.as_str().map(str::to_owned))
            .as_deref()
        {
            Some("forEach" | "every" | "some") => 0,
            Some("reduce") => 1,
            _ => return,
        };
        let Some(list) = self.iterated_list(member.object()) else {
            return;
        };
        let params = match call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .map(Expression::get_inner_expression)
        {
            Some(Expression::ArrowFunctionExpression(f)) => &f.params,
            Some(Expression::FunctionExpression(f)) => &f.params,
            _ => return,
        };
        let name = |index: usize| {
            params
                .items
                .get(index)
                .and_then(|p| p.pattern.get_identifier_name())
                .map(|n| n.to_string())
        };
        if let Some(key) = name(key_at) {
            self.walks.keys.insert(key, list.clone());
        }
        if key_at == 1
            && let Some(at) = name(0)
            && self.reduced_walk(call).is_some()
        {
            self.walks.walked.insert(at, list);
        }
    }

    /// `at[key] = value` or `delete at[key]` after `at` walked along the list `key` is from.
    pub(super) fn walk_write(
        &mut self,
        member: &oxc_ast::ast::MemberExpression<'_>,
        value: Option<&Expression<'_>>,
        env: &Env,
    ) {
        if self.walks.guarded {
            return;
        }
        let oxc_ast::ast::MemberExpression::ComputedMemberExpression(write) = member else {
            return;
        };
        let Expression::Identifier(object) = write.object.get_inner_expression() else {
            return;
        };
        let object = object.name.as_str();
        if value.is_some_and(|v| Walks::makes_a_node(v, object)) {
            return;
        }
        let Some(list) = self.walks.list_of(&write.expression) else {
            return;
        };
        let key = write.expression.span();
        match self.walks.walked.get(object) {
            Some(of) if *of == list => {
                self.walk_report(object, write.span, key, value.is_none(), env);
            }
            _ => {
                // The value that is to be set, written where the walk ends inside its loop.
                if matches!(value.map(Expression::get_inner_expression),
                    Some(Expression::Identifier(id)) if self.walks.params.contains(id.name.as_str()))
                {
                    self.walks
                        .pending
                        .push((object.to_owned(), list, write.span, key));
                }
            }
        }
    }

    fn walk_report(&mut self, object: &str, write: Span, key: Span, deletes: bool, env: &Env) {
        if self.summarize || self.record_only || !self.walks.reported.insert(write.start) {
            return;
        }
        let api = if deletes {
            format!("delete {object}[key]")
        } else {
            format!("{object}[key] =")
        };
        self.emit(
            RawFinding {
                class: VulnClass::PrototypePollution,
                severity: Severity::Medium,
                api,
                arg: key,
                call: write,
                function: env.owner.clone(),
                origin: Origin::source("dynamic-key", key).step(
                    write.start,
                    "written where a walk along keys ends".to_owned(),
                ),
                ext: None,
                auth: Auth::NoneDetected,
                start: false,
            },
            env,
        );
    }
}

use super::*;

impl Walker<'_> {
    // ----- expressions ------------------------------------------------------------------

    /// Walk a long string concatenation without recursing through every left operand.
    /// Generated data modules can contain thousands of `a + b + c` terms, while each
    /// individual operand may still contain executable code or a taint source.
    fn addition(&mut self, root: &Expression<'_>, env: &mut Env) -> Option<Origin> {
        let mut pending = vec![(root, false)];
        let mut values: Vec<(Option<Origin>, bool, bool)> = Vec::new();
        while let Some((expr, visited)) = pending.pop() {
            if let Expression::BinaryExpression(binary) = expr.get_inner_expression()
                && binary.operator == BinaryOperator::Addition
            {
                if !visited {
                    pending.push((expr, true));
                    pending.push((&binary.right, false));
                    pending.push((&binary.left, false));
                    continue;
                }
                let (Some((right, right_sql, right_html)), Some((left, left_sql, left_html))) =
                    (values.pop(), values.pop())
                else {
                    return None;
                };
                let sqlish = left_sql || right_sql;
                let htmlish = left_html || right_html;
                let left = left.map(|mut origin| {
                    origin.built = true;
                    origin.sqlish |= sqlish;
                    origin.htmlish |= htmlish;
                    origin
                });
                let right = right.map(|mut origin| {
                    origin.built = true;
                    origin.sqlish |= sqlish;
                    origin.htmlish |= htmlish;
                    origin.prefix = false;
                    origin.step(binary.span.start, "concatenated".to_owned())
                });
                let sum = union(left, right).map(Origin::into_text);
                values.push((sum, sqlish, htmlish));
            } else {
                let mut parts = Vec::new();
                literal_parts(expr, &mut parts);
                let sqlish = parts.iter().any(|part| m().looks_like_sql(part));
                let htmlish = parts.iter().any(|part| looks_like_markup(part));
                values.push((self.expr(expr, env), sqlish, htmlish));
            }
        }
        values.pop().and_then(|value| value.0)
    }

    pub(super) fn expr_named(
        &mut self,
        expr: &Expression<'_>,
        env: &mut Env,
        name: Option<String>,
    ) -> Option<Origin> {
        // `export const POST = async (request) => ...` (Next.js route handlers)
        let role = if name.as_deref().is_some_and(|n| has(&m().route_exports, n)) {
            Role::Route
        } else {
            Role::Plain
        };
        // `const Card = memo((props) => ...)`, `forwardRef(...)`, `observer(...)`: the wrapped
        // function is the component `Card`.
        if let (Some(name), Expression::CallExpression(call)) = (&name, expr.get_inner_expression())
            && callee_name(&call.callee).is_some_and(|c| has(&m().component_wrappers, &c))
            && let Some(wrapped) = call.arguments.first().and_then(Argument::as_expression)
        {
            for argument in call.arguments.iter().skip(1) {
                self.argument(argument, env, Role::Plain);
            }
            return self.expr_named(wrapped, env, Some(name.clone()));
        }
        // `exports.show = asyncHandler(async (req, res) => ...)`: the function is `show`, behind
        // the login that its wrapper asks for.
        if let Some(name) = &name
            && let Some((function, auth)) = named_by_wrapper(expr)
        {
            let outer = self.pending_wrapped.replace(Wrapped {
                span: function.span(),
                name: Some(name.clone()),
                role,
                auth,
                by_constant: true,
            });
            let value = self.expr(expr, env);
            self.pending_wrapped = outer;
            return value;
        }
        // `exports.all = factory.getAll('notes')`: a handler, if that is what `getAll` makes.
        if let (Some(name), Expression::CallExpression(call)) = (&name, expr.get_inner_expression())
            && !self.summarize
            && env.function == "<module>"
            && let Some(maker) = callee_name(&call.callee)
            && let head = maker.split('.').next().unwrap_or(&maker)
            && (self.relative.contains_key(head) || self.function_names.contains(&maker))
        {
            self.facts.made.insert(name.clone(), maker);
        }
        if self.maybe_function(expr, env, name, role) {
            return None;
        }
        self.expr(expr, env)
    }

    pub(super) fn expr(&mut self, expr: &Expression<'_>, env: &mut Env) -> Option<Origin> {
        if !self.enter() {
            return None;
        }
        let taint = self.expr_inner(expr, env);
        self.leave();
        taint
    }

    pub(super) fn expr_inner(&mut self, expr: &Expression<'_>, env: &mut Env) -> Option<Origin> {
        match expr {
            Expression::Identifier(id) => env.vars.get(id.name.as_str()).cloned().map(|mut o| {
                if env.scalars.contains(id.name.as_str()) {
                    o.object = false;
                }
                o
            }),
            Expression::StaticMemberExpression(_)
            | Expression::ComputedMemberExpression(_)
            | Expression::PrivateFieldExpression(_) => self.member(expr, env),
            Expression::TemplateLiteral(template) => {
                let mut taint = None;
                for (index, expression) in template.expressions.iter().enumerate() {
                    if let Some(mut origin) = self.expr(expression, env) {
                        origin.built = true;
                        origin.sqlish |= template
                            .quasis
                            .iter()
                            .any(|q| m().looks_like_sql(q.value.raw.as_str()));
                        origin.htmlish |= template
                            .quasis
                            .iter()
                            .any(|q| looks_like_markup(q.value.raw.as_str()));
                        let leading = index == 0
                            && template.quasis.first().is_some_and(|q| {
                                q.value
                                    .cooked
                                    .and_then(|c| c.as_str())
                                    .unwrap_or("x")
                                    .trim()
                                    .is_empty()
                            });
                        origin.prefix = origin.prefix && leading;
                        let origin = origin.into_text().step(
                            expression.span().start,
                            "interpolated into a template".to_owned(),
                        );
                        taint = union(taint, Some(origin));
                    }
                }
                taint
            }
            Expression::TaggedTemplateExpression(tagged) => {
                self.expr(&tagged.tag, env);
                for expression in &tagged.quasi.expressions {
                    self.expr(expression, env);
                }
                None
            }
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Addition => {
                self.addition(expr, env)
            }
            Expression::BinaryExpression(binary) => {
                self.expr(&binary.left, env);
                self.expr(&binary.right, env);
                None
            }
            Expression::LogicalExpression(logical) => {
                let left = self.expr(&logical.left, env);
                // `flag && (x = 'ls')`, `remember && rememberEmail(res, email)`: the right side
                // runs on one path only; what it assigns or proves joins the path that skipped it.
                let skipped =
                    (may_assign(&logical.right) || has_call(&logical.right)).then(|| env.save());
                let right = self.expr(&logical.right, env);
                if let Some(skipped) = skipped {
                    env.join_with(&skipped);
                }
                // `options.path || path`: a module object, not data.
                if self.module_fallback(expr).is_some() {
                    return None;
                }
                // `match && table[match[1]]`: the left side is the value only when it is falsy
                // (`null`, `''`, `0`, `false`), which carries nothing an attacker chose.
                if logical.operator == LogicalOperator::And {
                    return right;
                }
                union(left, right)
            }
            Expression::ConditionalExpression(c) => self.conditional(c, env),
            Expression::AwaitExpression(a) => {
                if let Expression::CallExpression(awaited) = a.argument.get_inner_expression() {
                    self.promised.insert((awaited.span.start, awaited.span.end));
                }
                self.expr(&a.argument, env)
            }
            Expression::ParenthesizedExpression(p) => self.expr(&p.expression, env),
            Expression::TSAsExpression(e) => self.expr(&e.expression, env),
            Expression::TSSatisfiesExpression(e) => self.expr(&e.expression, env),
            Expression::TSNonNullExpression(e) => self.expr(&e.expression, env),
            Expression::TSTypeAssertion(e) => self.expr(&e.expression, env),
            Expression::TSInstantiationExpression(e) => self.expr(&e.expression, env),
            Expression::SequenceExpression(s) => {
                let mut last = None;
                for expression in &s.expressions {
                    last = self.expr(expression, env);
                }
                last
            }
            Expression::UnaryExpression(u) => {
                self.expr(&u.argument, env);
                if u.operator == UnaryOperator::Delete
                    && let Some(member) = u.argument.get_inner_expression().as_member_expression()
                {
                    self.walk_write(member, None, env);
                }
                // `+x`, `-x`, `!x`, `typeof x`, `void x`, `~x`: none carries the string.
                None
            }
            Expression::UpdateExpression(_) => None,
            Expression::AssignmentExpression(assign) => {
                if assign.operator == AssignmentOperator::Assign
                    && let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
                {
                    note_url_parts(id.name.as_str(), &assign.right, env);
                    self.note_record(id.name.as_str(), &assign.right, env);
                    // `var server = null; ... server = http.createServer()`: a server as well.
                    let made = match assign.right.get_inner_expression() {
                        Expression::CallExpression(c) => callee_name(&c.callee),
                        _ => None,
                    };
                    if made.is_some_and(|f| {
                        has(&m().server_factories, f.rsplit('.').next().unwrap_or(&f))
                    }) {
                        self.servers.insert(id.name.as_str().to_owned());
                    }
                }
                let name = match (&assign.left, assign.right.get_inner_expression()) {
                    // `module.exports = function runCommand() {}`: its own name, as exported.
                    (_, Expression::FunctionExpression(f)) if f.id.is_some() => {
                        f.id.as_ref().map(|id| id.name.as_str().to_owned())
                    }
                    (AssignmentTarget::AssignmentTargetIdentifier(id), _) => {
                        Some(id.name.as_str().to_owned())
                    }
                    (target, _) => target
                        .as_simple_assignment_target()
                        .and_then(|t| t.as_member_expression())
                        .and_then(|m| m.static_property_name())
                        .and_then(|n| n.as_str().map(str::to_owned)),
                };
                // `exports.r = Router().get('/a', h)`: the routes of the chain are on `r`.
                let mut chain_local: Option<String> = None;
                // CommonJS exports: `module.exports = router`, `exports.list = list`.
                if let Some(target) = assign
                    .left
                    .as_simple_assignment_target()
                    .and_then(SimpleAssignmentTarget::as_member_expression)
                    && let Some(key) = guards::member_key(target)
                {
                    // A function is exported under the name the walker gives it: its own, or the
                    // property it is assigned to (`module.exports = function () {}` is `exports`).
                    let property = target
                        .static_property_name()
                        .and_then(|n| n.as_str().map(str::to_owned));
                    let local = match assign.right.get_inner_expression() {
                        Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
                        // `exports.getRegistry = Registry.getInstance`
                        value @ Expression::StaticMemberExpression(_) => self.member_export(value),
                        Expression::FunctionExpression(f) => {
                            f.id.as_ref()
                                .map(|id| id.name.as_str().to_owned())
                                .or_else(|| property.clone())
                        }
                        Expression::ArrowFunctionExpression(_) => property.clone(),
                        // CommonJS equivalent of `export default new Controller()`. Name the
                        // exported instance by its class so `const controller = require('./x');
                        // router.get('/a', controller.read)` resolves to `Controller.read`.
                        Expression::NewExpression(new) => {
                            if let Expression::Identifier(id) = new.callee.get_inner_expression() {
                                Some(id.name.as_str().to_owned())
                            } else {
                                None
                            }
                        }
                        // `module.exports = router.all('/cors', h)`: exports `router`;
                        // `exports.show = asyncHandler(async (req, res) => ...)`: the function.
                        right @ Expression::CallExpression(_) => self
                            .registration_receiver(right)
                            .or_else(|| named_by_wrapper(right).and_then(|_| property.clone())),
                        _ => None,
                    };
                    let (head, rest) = key.split_once('.').unwrap_or((key.as_str(), ""));
                    let export = match key.as_str() {
                        "module.exports" => Some("default".to_owned()),
                        // `const helpers = module.exports; helpers.setup = ...`
                        _ if self.export_aliases.contains(head) && !rest.contains('.') => {
                            Some(rest.to_owned())
                        }
                        k => k
                            .strip_prefix("module.exports.")
                            .or_else(|| k.strip_prefix("exports."))
                            .map(str::to_owned),
                    };
                    if export.is_some()
                        && local.is_none()
                        && let Expression::CallExpression(c) = assign.right.get_inner_expression()
                        && self.chain_base(&c.callee, env).is_some()
                    {
                        chain_local = property.clone();
                    }
                    // `module.exports = require('./impl')`: a re-export; `exports.users =
                    // require('./users')`: a namespace.
                    if let Some(file) =
                        require_spec(&assign.right).and_then(|spec| self.linking.resolve(&spec))
                    {
                        match export.as_deref() {
                            Some("default") => self.facts.reexports.push(file),
                            Some(name) => {
                                self.facts
                                    .exports
                                    .insert(name.to_owned(), format!("{NAMESPACE}{file}"));
                            }
                            None => {}
                        }
                    }
                    if let Some(name) = &export {
                        self.note_key_constant(name, &assign.right);
                    }
                    let local = local.or_else(|| chain_local.clone());
                    if let (Some(export), Some(local)) = (export, local) {
                        self.facts.exports.insert(export, local);
                    }
                    // `module.exports = { list, create, users: require('./users') }`
                    if key == "module.exports"
                        && let Expression::ObjectExpression(object) =
                            assign.right.get_inner_expression()
                    {
                        self.note_constants("default", object);
                        for property in &object.properties {
                            let ObjectPropertyKind::ObjectProperty(p) = property else {
                                continue;
                            };
                            let Some(k) = prop_name(&p.key) else {
                                continue;
                            };
                            match p.value.get_inner_expression() {
                                Expression::Identifier(v) => {
                                    self.facts.exports.insert(k, v.name.as_str().to_owned());
                                }
                                // `getRegistry: Registry.getInstance`
                                value if self.member_export(value).is_some() => {
                                    if let Some(local) = self.member_export(value) {
                                        self.facts.exports.insert(k, local);
                                    }
                                }
                                value => {
                                    self.note_exported(&k, value, env);
                                    if let Some(file) = require_spec(value)
                                        .and_then(|spec| self.linking.resolve(&spec))
                                    {
                                        self.facts.exports.insert(k, format!("{NAMESPACE}{file}"));
                                    }
                                }
                            }
                        }
                    }
                }
                // `this.svc = new Svc()`: the field holds a `Svc` in every method.
                if let Some(member) = assign
                    .left
                    .as_simple_assignment_target()
                    .and_then(SimpleAssignmentTarget::as_member_expression)
                    && matches!(member.object(), Expression::ThisExpression(_))
                    && let Some(field) = member.static_property_name().and_then(|n| n.as_str())
                    && let Some(class) = self.current_class.clone()
                    && let Some(typed) = self.instance_class(&assign.right, None, env)
                {
                    self.field_types.insert((class, field.to_owned()), typed);
                }
                // `C.prototype.run = function () {}` and `C.prototype = { run() {} }`: methods
                // of the ES5 class `C`, walked as `C.run` with `this` an instance of `C`.
                if let Some(class) = assign
                    .left
                    .as_simple_assignment_target()
                    .and_then(SimpleAssignmentTarget::as_member_expression)
                    .and_then(prototype_owner)
                {
                    self.declared_classes.insert(class.0.clone());
                    let saved_class = self.current_class.replace(class.0.clone());
                    match (&class.1, assign.right.get_inner_expression()) {
                        (Some(method), right) => {
                            let name = Some(format!("{}.{method}", class.0));
                            if !self.maybe_function(right, env, name, Role::Plain) {
                                self.expr(right, env);
                            }
                        }
                        (None, Expression::ObjectExpression(object)) => {
                            for property in &object.properties {
                                let ObjectPropertyKind::ObjectProperty(p) = property else {
                                    continue;
                                };
                                let name = prop_name(&p.key).map(|k| format!("{}.{k}", class.0));
                                if !self.maybe_function(&p.value, env, name, Role::Plain) {
                                    self.expr(&p.value, env);
                                }
                            }
                        }
                        (None, right) => {
                            self.expr(right, env);
                        }
                    }
                    self.current_class = saved_class;
                    return None;
                }
                let saved_receiver = match chain_local {
                    Some(local) => {
                        self.routers.insert(local.clone());
                        self.chain_receiver.replace(local)
                    }
                    None => self.chain_receiver.take(),
                };
                let taint = self.expr_named(&assign.right, env, name);
                self.chain_receiver = saved_receiver;
                // `x += tainted` keeps x's own taint too.
                let taint = if assign.operator.is_assign() {
                    taint
                } else {
                    let own = match &assign.left {
                        AssignmentTarget::AssignmentTargetIdentifier(id) => {
                            env.vars.get(id.name.as_str()).cloned()
                        }
                        _ => None,
                    };
                    union(own, taint).map(|mut o| {
                        o.built = true;
                        o
                    })
                };
                // `a.href = value` on `document.createElement('a')`
                if let Some(origin) = &taint
                    && let Some(member) = assign
                        .left
                        .as_simple_assignment_target()
                        .and_then(SimpleAssignmentTarget::as_member_expression)
                    && let Expression::Identifier(object) = member.object().get_inner_expression()
                    && let Some(tag) = env.node_tags.get(object.name.as_str())
                    && let Some(property) = member.static_property_name().and_then(|n| n.as_str())
                    && let Some(sink) = m().url_attribute(tag, property)
                {
                    let api = format!("{}.{property} =", object.name.as_str());
                    self.url_sink(
                        sink,
                        api,
                        assign.right.span(),
                        assign.span,
                        origin.clone(),
                        env,
                    );
                }
                // `location.href = value`
                if let Some(origin) = &taint
                    && let Some(target) =
                        assign
                            .left
                            .as_simple_assignment_target()
                            .and_then(|t| match t {
                                SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                                    Some(id.name.as_str().to_owned())
                                }
                                other => other.as_member_expression().and_then(guards::member_key),
                            })
                    // A local `let location` is not the page's `location`.
                    && !env
                        .locals
                        .contains(target.split('.').next().unwrap_or(&target))
                    && let Some(sink) = m().assign_sink(&target)
                {
                    let url_rule = sink.args.iter().any(|r| matches!(r, ArgRule::UrlPrefix(_)));
                    if !url_rule || origin.prefix {
                        self.emit(
                            RawFinding {
                                class: sink.class,
                                severity: m().cap(origin.kind, sink.severity),
                                api: format!("{target} ="),
                                arg: assign.right.span(),
                                call: assign.span,
                                function: env.owner.clone(),
                                origin: origin.clone(),
                                ext: None,
                                auth: Auth::NoneDetected,
                                start: url_rule,
                            },
                            env,
                        );
                    }
                }
                // `db = getDBClient(cfg)`, `this.registry = getRegistry()`, `Registry.instance =
                // new Registry()`: what the target now holds an instance of.
                if assign.operator.is_assign() {
                    self.type_assignment(&assign.left, &assign.right, env);
                }
                // `video = doc.createElement('video')` on a `let video` declared earlier: a node;
                // `re = new RegExp(input)`: no longer the regex it was declared with.
                if assign.operator.is_assign()
                    && let Some(SimpleAssignmentTarget::AssignmentTargetIdentifier(id)) =
                        assign.left.as_simple_assignment_target()
                {
                    let name = id.name.as_str().to_owned();
                    if creates_node(&assign.right) {
                        env.nodes.insert(name.clone());
                    } else {
                        env.nodes.remove(&name);
                    }
                    if is_regex(&assign.right) {
                        self.regexes.insert(name, capture_mask(&assign.right));
                    } else {
                        self.regexes.remove(&name);
                    }
                }
                // `_mounts.main = (app) => { ... }`: one more function of the table.
                if assign.operator.is_assign()
                    && let Some(member) = assign
                        .left
                        .as_simple_assignment_target()
                        .and_then(SimpleAssignmentTarget::as_member_expression)
                    && let Expression::Identifier(table) = member.object().get_inner_expression()
                    && let Some(key) = member.static_property_name().and_then(|n| n.as_str())
                    && let Some(entry) = table_entry(key.to_owned(), &assign.right)
                    && let Some(entries) = self.fn_tables.get_mut(table.name.as_str())
                    && !entries.contains(&entry)
                {
                    entries.push(entry);
                }
                // `mstream = express()` on a `let mstream;` declared earlier: a router, for the
                // routes registered on it here and in the helpers it is handed to.
                if assign.operator.is_assign() {
                    let factory = match chain_root(&assign.right) {
                        Expression::CallExpression(c) => callee_name(&c.callee),
                        Expression::NewExpression(n) => callee_name(&n.callee),
                        _ => None,
                    };
                    // ... or a field: `FastifyWorker.fastify = Fastify()`, `this.app = express()`.
                    let target = match &assign.left {
                        AssignmentTarget::AssignmentTargetIdentifier(id) => {
                            Some(id.name.as_str().to_owned())
                        }
                        other => other
                            .as_simple_assignment_target()
                            .and_then(SimpleAssignmentTarget::as_member_expression)
                            .and_then(|m| match m {
                                oxc_ast::ast::MemberExpression::StaticMemberExpression(s) => {
                                    Some(format!(
                                        "{}.{}",
                                        member_path(&s.object)?,
                                        s.property.name.as_str()
                                    ))
                                }
                                _ => None,
                            }),
                    };
                    if factory.as_deref().is_some_and(is_router_factory)
                        && let Some(target) = target
                    {
                        self.routers.insert(target);
                    }
                }
                // `data = req.body`, and `data = { name: data.name }` after it.
                if assign.operator.is_assign()
                    && let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
                {
                    if self.whole_request(&assign.right, env) {
                        env.whole.insert(id.name.as_str().to_owned());
                    } else {
                        env.whole.remove(id.name.as_str());
                    }
                }
                if assign.operator.is_assign() {
                    self.keep_request(&assign.left, &assign.right, env);
                }
                self.assign_target(&assign.left, taint.clone(), env);
                match &assign.left {
                    // `at = at[k]`: a step of a walk along keys.
                    AssignmentTarget::AssignmentTargetIdentifier(id)
                        if assign.operator.is_assign() =>
                    {
                        self.walk_bind(id.name.as_str(), &assign.right, env);
                    }
                    left => {
                        if let Some(member) = left
                            .as_simple_assignment_target()
                            .and_then(SimpleAssignmentTarget::as_member_expression)
                        {
                            self.walk_write(member, Some(&assign.right), env);
                        }
                    }
                }
                if assign.operator.is_assign()
                    && let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left
                    && matches!(assign.right.get_inner_expression(), Expression::ObjectExpression(object)
                        if object.properties.is_empty())
                {
                    env.plain_maps.insert(id.name.as_str().to_owned());
                }
                taint
            }
            Expression::ArrayExpression(array) => {
                let mut taint = None;
                // `['--json', '--', pattern]`: after `--`, arguments are positional.
                let mut ended = false;
                for element in &array.elements {
                    if ends_options(element.as_expression()) {
                        ended = true;
                        continue;
                    }
                    let t = match element {
                        ArrayExpressionElement::SpreadElement(s) => self.expr(&s.argument, env),
                        ArrayExpressionElement::Elision(_) => None,
                        other => other.as_expression().and_then(|e| self.expr(e, env)),
                    };
                    let spread = matches!(element, ArrayExpressionElement::SpreadElement(_));
                    let t = t.map(|mut o| {
                        o.dash_free |= ended;
                        if spread { o } else { o.boxed() }
                    });
                    taint = union(taint, t);
                }
                taint
            }
            Expression::ObjectExpression(object) => {
                self.note_page(object);
                let mut taint = None;
                // Convention routers can declare middleware beside their handler rather than pass
                // it positionally: `{ useMiddlewares: ["withAuthentication"], fn(req) { ... } }`.
                // Ground the handler's auth in those declared names just as route arguments are.
                let configured_auth = object
                    .properties
                    .iter()
                    .filter_map(|property| {
                        let ObjectPropertyKind::ObjectProperty(property) = property else {
                            return None;
                        };
                        matches!(
                            prop_name(&property.key).as_deref(),
                            Some("middleware" | "middlewares" | "useMiddlewares")
                        )
                        .then(|| declared_middleware_auth(&property.value))
                        .flatten()
                    })
                    .max()
                    .unwrap_or_default();
                // `{ parameters, handler: async (args) => ... }`: a tool.
                if !self.linking.serving.is_empty() {
                    for property in &object.properties {
                        if let ObjectPropertyKind::ObjectProperty(p) = property
                            && let Expression::ObjectExpression(inner) =
                                p.value.get_inner_expression()
                            && let Some(key) = prop_name(&p.key)
                        {
                            self.object_keys.insert(inner.span.start, key);
                        }
                    }
                }
                let mut tool = tool_object(
                    object,
                    self.linking,
                    self.object_keys.get(&object.span.start).map(String::as_str),
                    self.source,
                );
                if let Some(tool) = &mut tool
                    && tool.name.is_none()
                {
                    // `name: TOOL_NAME`
                    tool.name = object.properties.iter().find_map(|property| {
                        let ObjectPropertyKind::ObjectProperty(p) = property else {
                            return None;
                        };
                        match p.value.get_inner_expression() {
                            Expression::Identifier(id)
                                if prop_name(&p.key)
                                    .is_some_and(|k| has(&tool.spec.name_keys, &k)) =>
                            {
                                self.constant(id.name.as_str())
                            }
                            _ => None,
                        }
                    });
                }
                // `{ name: 'run-sql', parameters, handler }`: an entry named by the tool, and its
                // handler by the entry.
                let tool_entry = tool.as_ref().and_then(|tool| {
                    let tool_name = tool.name.clone()?;
                    let spec = tool.spec;
                    let entry = format!("{} {tool_name}", spec.kind.to_ascii_uppercase());
                    if !self.summarize && !self.record_only {
                        self.facts.routes.push(RouteFact {
                            at: None,
                            receiver: None,
                            receiver_file: None,
                            method: spec.kind.to_ascii_uppercase(),
                            path: tool_name,
                            handler: tool
                                .reference
                                .and_then(callee_name)
                                .unwrap_or_else(|| entry.clone()),
                            span: object.span,
                            auth: Auth::NoneDetected,
                            kind: spec.kind.as_str(),
                        });
                    }
                    Some(entry)
                });
                let route = match &tool {
                    Some(_) => None,
                    None => self.route_object(object, env),
                };
                if let Some(route) = &route
                    && !self.summarize
                    && !self.record_only
                {
                    self.record_route_object(route, object.span, configured_auth);
                }
                for property in &object.properties {
                    let t = match property {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            if let Some(key) = p.key.as_expression()
                                && p.computed
                            {
                                self.expr(key, env);
                            }
                            let name = prop_name(&p.key);
                            if let Some(route) = &route
                                && route.written.is_some()
                                && name == route.written
                            {
                                self.route_handler(&p.value, &route.handler, configured_auth, env);
                                continue;
                            }
                            if let (Some(tool), Some(key)) = (&tool, name.as_deref())
                                && key == tool.handler
                            {
                                let kind = tool.spec.kind.as_str();
                                let role = Role::Client(kind, tool.params);
                                let named = tool_entry.clone().or_else(|| name.clone());
                                self.pending_scalars.set(tool.scalars);
                                let walked =
                                    self.maybe_function(&p.value, env, named.clone(), role);
                                self.pending_scalars.set(false);
                                if walked {
                                    continue;
                                }
                                // `handler: guard(async (args) => ...)`
                                if let Some(function) = wrapped_handler(&p.value, role) {
                                    self.pending_wrapped = Some(Wrapped {
                                        span: function.span(),
                                        name: named,
                                        role,
                                        auth: Auth::NoneDetected,
                                        by_constant: false,
                                    });
                                    self.expr(&p.value, env);
                                    self.pending_wrapped = None;
                                    continue;
                                }
                                // `handler: readFile`
                                if tool.reference.is_some() {
                                    self.handler_by_name(
                                        &p.value,
                                        kind,
                                        tool.params,
                                        object.span,
                                        env,
                                    );
                                }
                            }
                            // `devServer: { before: [(req, res, next) => ...] }`: middleware a
                            // server runs, listed in its options.
                            if let Some(spec) = name.as_deref().and_then(|key| {
                                m().middleware_options.iter().find(|o| o.object == key)
                            }) && let Expression::ObjectExpression(options) =
                                p.value.get_inner_expression()
                            {
                                self.middleware_options(options, spec, env);
                                continue;
                            }
                            // GraphQL: `{ Query: { user(parent, args) { ... } } }`
                            let resolver = name.as_deref().and_then(|key| {
                                m().client_sources.iter().find(|s| {
                                    s.shape.as_deref() == Some("resolver-map")
                                        && has(&s.methods, key)
                                })
                            });
                            match (resolver, p.value.get_inner_expression()) {
                                (Some(source), Expression::ObjectExpression(map)) => {
                                    let role = Role::Client(
                                        source.kind.as_str(),
                                        Params::parse(&source.params),
                                    );
                                    for field in &map.properties {
                                        if let ObjectPropertyKind::ObjectProperty(f) = field {
                                            let field_name = prop_name(&f.key).map(|n| {
                                                format!("{} {n}", name.as_deref().unwrap_or(""))
                                            });
                                            if !self.summarize
                                                && let Some(field_key) = prop_name(&f.key)
                                            {
                                                self.facts.routes.push(RouteFact {
                                                    at: None,
                                                    receiver: None,
                                                    receiver_file: None,
                                                    method: name
                                                        .as_deref()
                                                        .unwrap_or("")
                                                        .to_ascii_uppercase(),
                                                    path: field_key,
                                                    handler: field_name.clone().unwrap_or_default(),
                                                    span: f.span,
                                                    auth: env.auth,
                                                    kind: source.kind.as_str(),
                                                });
                                            }
                                            self.maybe_function(&f.value, env, field_name, role);
                                        }
                                    }
                                    None
                                }
                                _ => {
                                    // tRPC: `{ getUser: t.procedure.input(...).query(fn) }`: listed (and its
                                    // callback named) by its key.
                                    if let (Some(key), Expression::CallExpression(c)) =
                                        (&name, p.value.get_inner_expression())
                                        && let Some(method) = c
                                            .callee
                                            .get_inner_expression()
                                            .as_member_expression()
                                            .and_then(|m| m.static_property_name())
                                            .and_then(|n| n.as_str().map(str::to_owned))
                                        && let Some(source) = m().client_sources.iter().find(|s| {
                                            s.params == "input"
                                                && has(&s.methods, &method)
                                                && s.arity.is_none_or(|a| a == c.arguments.len())
                                                // On a procedure, not RTK Query's
                                                // `builder.mutation({ query })`.
                                                && (s.object_contains.is_empty()
                                                    || any_contains(
                                                        receiver_chain(&c.callee)
                                                            .iter()
                                                            .map(String::as_str),
                                                        &s.object_contains,
                                                    ))
                                        })
                                    {
                                        let verb = format!(
                                            "{}.{}",
                                            source.kind.to_ascii_uppercase(),
                                            method.to_ascii_uppercase()
                                        );
                                        let entry = format!("{verb} {key}");
                                        self.keyed_entries
                                            .insert((c.span.start, c.span.end), entry.clone());
                                        if !self.summarize {
                                            self.facts.routes.push(RouteFact {
                                                at: None,
                                                receiver: None,
                                                receiver_file: None,
                                                method: verb,
                                                path: key.clone(),
                                                handler: entry,
                                                span: p.span,
                                                auth: env.auth,
                                                kind: source.kind.as_str(),
                                            });
                                        }
                                    }
                                    if configured_auth != Auth::NoneDetected
                                        && name
                                            .as_deref()
                                            .is_some_and(|key| matches!(key, "fn" | "handler"))
                                    {
                                        let pending = self.pending_auth;
                                        self.pending_auth = pending.max(configured_auth);
                                        let value = self.expr_named(&p.value, env, name);
                                        self.pending_auth = pending;
                                        value
                                    } else {
                                        self.expr_named(&p.value, env, name)
                                    }
                                }
                            }
                        }
                        ObjectPropertyKind::SpreadProperty(s) => {
                            taint = union(taint, self.expr(&s.argument, env));
                            continue;
                        }
                    };
                    taint = union(taint, t.map(Origin::boxed));
                }
                taint
            }
            Expression::CallExpression(call) => self.call(call, env),
            Expression::NewExpression(new) => {
                let callee = self.callee(&new.callee);
                // `new StreamableHTTPServerTransport(..)`: lifts a pack's local cap repo-wide.
                if !self.summarize
                    && let Some(name) = callee_name(&new.callee)
                    && (m().local_caps.iter().any(|c| has(&c.unless_new, &name))
                        || m().servers.iter().any(|s| has(&s.new, &name)))
                {
                    self.facts.constructed.insert(name);
                }
                // `new Worker('jobs', async (job) => ...)`: client callbacks as with calls, an
                // entry named by the queue, and the callback by its entry.
                let (role, shape) = self.client_role(&callee, &new.callee, &new.arguments, env);
                let last = new.arguments.len().saturating_sub(1);
                let client_name = match role {
                    Role::Client(kind, _) => self.client_event(&new.arguments, None).map(|event| {
                        let name = format!("{} {event}", kind.to_ascii_uppercase());
                        if !self.summarize && !self.record_only {
                            self.facts.routes.push(RouteFact {
                                at: None,
                                receiver: None,
                                receiver_file: None,
                                method: kind.to_ascii_uppercase(),
                                path: event,
                                handler: name.clone(),
                                span: new.span,
                                auth: Auth::NoneDetected,
                                kind,
                            });
                        }
                        name
                    }),
                    _ => None,
                };
                let mut taints = Vec::new();
                for (index, argument) in new.arguments.iter().enumerate() {
                    let role = match shape {
                        Shape::LastCallback if index != last => Role::Plain,
                        _ => role,
                    };
                    let named = match argument.as_expression() {
                        Some(expr) if index == last && client_name.is_some() => {
                            self.maybe_function(expr, env, client_name.clone(), role)
                        }
                        _ => false,
                    };
                    if named {
                        self.apply_closure_writes(env);
                        taints.push(None);
                    } else {
                        taints.push(self.argument(argument, env, role));
                    }
                }
                let sink = match &callee {
                    Callee::Module { family, export } => {
                        m().module_sink(family, export.as_deref().unwrap_or(""))
                    }
                    Callee::Global(name) => m().global_sink(name),
                    Callee::Method { .. } => None,
                };
                if let Some(sink) = sink {
                    self.check_sink(
                        sink.clone(),
                        &callee,
                        &new.arguments,
                        &taints,
                        new.span,
                        env,
                    );
                }
                if !self.summarize && !self.record_only {
                    self.note_handed(&new.callee, &new.arguments, env);
                }
                // `new Executor(config)`: what the constructor's fields reach in any method;
                // `new this(basic)` in a static factory: the class's own constructor.
                let class = match (&callee, new.callee.get_inner_expression()) {
                    (Callee::Global(class), _) => Some(class.clone()),
                    (_, Expression::ThisExpression(_)) => self.current_class.clone(),
                    _ => None,
                };
                if let Some(class) = class
                    && let Some((name, summaries)) = self.constructor_summaries(&class)
                {
                    self.apply_summaries(
                        &name,
                        &summaries,
                        &taints,
                        Some(&new.arguments),
                        new.span,
                        env,
                    );
                }
                // `new URL(input)` keeps the input; `new URLSearchParams(q)` too, though its
                // text form is percent-encoded (what `.get()` reads back is not).
                match &callee {
                    Callee::Global(name) if has(&m().pass_globals, name) => {
                        // `new URL('/login', request.url)`: of the base only its host is left.
                        if has(&m().url_classes, name)
                            && let Some(Some(base)) = taints.get_mut(1)
                        {
                            base.inputs = base.inputs.below(&Step::Host);
                        }
                        let parts = taints.iter().fold(None, |all, t| union(all, t.clone()));
                        parts.map(|mut o| {
                            if has(&m().encoding_constructors, name) {
                                o.escaped |= ENCODED;
                            }
                            o.into_text()
                                .step(new.span.start, format!("through new {name}()"))
                        })
                    }
                    _ => None,
                }
            }
            Expression::ChainExpression(chain) => {
                use oxc_ast::ast::ChainElement;
                match &chain.expression {
                    ChainElement::CallExpression(call) => self.call(call, env),
                    ChainElement::TSNonNullExpression(e) => self.expr(&e.expression, env),
                    other => other
                        .as_member_expression()
                        .and_then(|m| self.member_of(m, env)),
                }
            }
            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => {
                self.maybe_function(expr, env, None, Role::Plain);
                self.apply_closure_writes(env);
                None
            }
            Expression::ClassExpression(class) => {
                self.class(class, env);
                None
            }
            Expression::YieldExpression(y) => {
                if let Some(argument) = &y.argument {
                    self.expr(argument, env);
                }
                None
            }
            Expression::ImportExpression(import) => {
                let taint = self.expr(&import.source, env);
                // `import(x)`: the module a computed specifier names runs.
                if let Some(origin) = taint
                    && let Some(sink) = m().global_sink("import")
                    && !has(&sink.ignore_kinds, origin.kind)
                    && !cleared(&origin, sink.class, sink)
                {
                    let severity = m().cap(origin.kind, sink.severity);
                    self.emit(
                        RawFinding {
                            class: sink.class,
                            severity,
                            api: "import".to_owned(),
                            arg: import.source.span(),
                            call: import.span,
                            function: env.owner.clone(),
                            origin,
                            ext: None,
                            auth: Auth::NoneDetected,
                            start: false,
                        },
                        env,
                    );
                }
                None
            }
            Expression::JSXElement(element) => {
                self.jsx_element(element, env);
                None
            }
            Expression::JSXFragment(fragment) => {
                self.jsx_children(&fragment.children, env);
                None
            }
            _ => None,
        }
    }

    /// `test ? a : b`. Apart from [`Self::expr_inner`], whose frame every level of nested expressions
    /// holds: it keeps the state of both paths.
    #[inline(never)]
    fn conditional(
        &mut self,
        c: &oxc_ast::ast::ConditionalExpression<'_>,
        env: &mut Env,
    ) -> Option<Origin> {
        self.expr(&c.test, env);
        // `['jpg', 'png'].includes(ext(u)) ? ext(u) : 'jpg'`: the branch that repeats the
        // checked expression is one of the listed values, even when that expression has
        // no access path for a fact to hold on.
        let echoed = self.allowlisted_echo(c);
        let mask = |a: Option<Origin>, b: Option<Origin>| {
            union(
                a.filter(|_| echoed != Some(true)),
                b.filter(|_| echoed != Some(false)),
            )
        };
        // `ALLOWED.includes(x) ? x : 'id'`, `isInsideDir(home, p) ? p : null`: what the
        // test establishes holds in its branch.
        let held = self.facts_of(&c.test, true, env);
        let failed = self.facts_of(&c.test, false, env);
        // `flag ? (x = 'ls') : 0`, `flag ? check(x) : 0`: each branch on its own path,
        // joined after.
        if may_assign(&c.consequent)
            || may_assign(&c.alternate)
            || has_call(&c.consequent)
            || has_call(&c.alternate)
        {
            let before = env.save();
            env.learn(held);
            let a = self.expr(&c.consequent, env);
            let then_path = env.save();
            env.restore(before);
            env.learn(failed);
            let b = self.expr(&c.alternate, env);
            env.join_with(&then_path);
            return mask(a, b);
        }
        let a = if held.is_empty() {
            self.expr(&c.consequent, env)
        } else {
            let mut probe = env.clone();
            probe.learn(held);
            self.expr(&c.consequent, &mut probe)
        };
        let b = if failed.is_empty() {
            self.expr(&c.alternate, env)
        } else {
            let mut probe = env.clone();
            probe.learn(failed);
            self.expr(&c.alternate, &mut probe)
        };
        mask(a, b)
    }

    /// Walks a JSX element: raw-HTML props are sinks; expressions and children are walked.
    pub(super) fn jsx_element(&mut self, element: &oxc_ast::ast::JSXElement<'_>, env: &mut Env) {
        use oxc_ast::ast::{JSXAttributeItem, JSXAttributeName, JSXAttributeValue, JSXElementName};
        if !self.enter() {
            return;
        }
        // An intrinsic element (`<a>`, `<embed>`), never a component (`<Link>`).
        let tag = match &element.opening_element.name {
            JSXElementName::Identifier(id) => Some(id.name.as_str()),
            _ => None,
        };
        for item in &element.opening_element.attributes {
            match item {
                JSXAttributeItem::SpreadAttribute(spread) => {
                    self.expr(&spread.argument, env);
                }
                JSXAttributeItem::Attribute(attribute) => {
                    let name = match &attribute.name {
                        JSXAttributeName::Identifier(id) => id.name.as_str(),
                        JSXAttributeName::NamespacedName(_) => "",
                    };
                    match &attribute.value {
                        Some(JSXAttributeValue::ExpressionContainer(container)) => {
                            let Some(expr) = container.expression.as_expression() else {
                                continue;
                            };
                            if let Some((tag, sink)) =
                                tag.and_then(|t| m().url_attribute(t, name).map(|s| (t, s)))
                            {
                                // `<a href={url}>`, `<embed src={href}>`
                                if let Some(origin) = self.expr(expr, env)
                                    && !self.linking.jsx_urls_checked
                                {
                                    self.url_sink(
                                        sink,
                                        format!("<{tag} {name}>"),
                                        expr.span(),
                                        attribute.span,
                                        origin,
                                        env,
                                    );
                                }
                            } else if has(&m().jsx_html_props, name) {
                                // `dangerouslySetInnerHTML={{ __html: value }}`
                                let keys: Vec<&str> =
                                    m().jsx_html_value_keys.iter().map(String::as_str).collect();
                                let value = object_prop(expr, &keys).unwrap_or(expr);
                                if let Some(origin) = self.expr(value, env) {
                                    self.emit(
                                        RawFinding {
                                            class: VulnClass::Xss,
                                            severity: Severity::High,
                                            api: name.to_owned(),
                                            arg: value.span(),
                                            call: attribute.span,
                                            function: env.owner.clone(),
                                            origin,
                                            ext: None,
                                            auth: Auth::NoneDetected,
                                            start: false,
                                        },
                                        env,
                                    );
                                }
                            } else if self.maybe_function(expr, env, None, Role::Plain) {
                                self.apply_closure_writes(env);
                            } else {
                                self.expr(expr, env);
                            }
                        }
                        Some(JSXAttributeValue::Element(child)) => self.jsx_element(child, env),
                        Some(JSXAttributeValue::Fragment(child)) => {
                            self.jsx_children(&child.children, env);
                        }
                        _ => {}
                    }
                }
            }
        }
        self.jsx_children(&element.children, env);
        self.leave();
    }

    /// What a request to an attacker-chosen URL returns (`fetch(url)`, `axios.get(url)`): the
    /// attacker's server answers, so its body is attacker data (an object, for JSON). Nothing for
    /// a URL whose start the code fixed.
    pub(super) fn response_of(
        &self,
        callee: &Callee,
        taints: &[Option<Origin>],
        span: Span,
    ) -> Option<Origin> {
        let sink = match callee {
            Callee::Module { family, export } => {
                m().module_sink(family, export.as_deref().unwrap_or(""))
            }
            Callee::Global(name) => m().global_sink(name),
            Callee::Method { .. } => None,
        }?;
        if !sink.response {
            return None;
        }
        let index = sink.args.iter().find_map(|rule| match rule {
            ArgRule::UrlPrefix(index) => Some(*index),
            _ => None,
        })?;
        let origin = taints.get(index)?.clone()?;
        if !origin.prefix {
            return None;
        }
        let api = callee_label(callee);
        Some(
            Origin {
                object: true,
                built: false,
                sqlish: false,
                htmlish: false,
                escaped: 0,
                primary_escaped: 0,
                response: true,
                ..origin
            }
            .step(span.start, format!("response of `{api}()`")),
        )
    }

    /// A NoSQL query argument that JSON or qs can turn into `{ "$ne": null }`: the value itself
    /// (`find(req.body.filter)`), a value written in a literal query
    /// (`find({ email: req.body.email })`), or in one that is put together step by step
    /// (`query.email = req.body.email; find(query)`). Not a field that is only set when the client
    /// sends the parameter (`if (status) query.status = status`): without the parameter the query
    /// gives everything that an operator could.
    pub(super) fn object_query(
        &mut self,
        index: usize,
        arguments: &[Argument<'_>],
        taints: &[Option<Origin>],
        env: &Env,
    ) -> Option<Origin> {
        let arg = arguments.get(index).and_then(Argument::as_expression);
        let literal = matches!(
            arg.map(Expression::get_inner_expression),
            Some(Expression::ObjectExpression(_) | Expression::ArrayExpression(_))
        );
        let from_fields = arg
            .filter(|_| literal)
            .and_then(|arg| self.query_values(arg, env, 0))
            .or_else(|| {
                let Expression::Identifier(id) = arg?.get_inner_expression() else {
                    return None;
                };
                let fields = env.fields.get(id.name.as_str())?.iter();
                let optional = env.optional.get(id.name.as_str());
                fields
                    .filter(|(key, _)| key.as_str() != REST_FIELD && !is_no_filter(key))
                    .filter(|(key, _)| !optional.is_some_and(|names| names.contains(*key)))
                    .map(|(_, origin)| origin)
                    .find(|o| !o.built && o.object)
                    .cloned()
            });
        let direct = taints
            .get(index)
            .cloned()
            .flatten()
            .filter(|o| !o.built && o.object && !literal);
        from_fields.or(direct)
    }

    /// The request data behind an id that was made a number or passed a check: `Number(req.params.id)`,
    /// `new ObjectId(id)`, `id` after `if (!isUUID(id)) return`. Whoever asks still chooses the record.
    pub(super) fn id_behind(&mut self, expr: &Expression<'_>, env: &Env) -> Option<Origin> {
        let last = |name: String| name.rsplit('.').next().unwrap_or_default().to_owned();
        let mut inner = expr.get_inner_expression();
        for _ in 0..3 {
            let Some(converted) = converted(inner) else {
                break;
            };
            inner = converted;
        }
        let read = match inner {
            // `c.req.param('id')`
            Expression::CallExpression(call) => {
                guards::path_key(&call.callee).is_some_and(|name| last(name) == "param")
            }
            other => guards::path_key(other).is_some(),
        };
        if !read {
            return None;
        }
        let mut probe = env.clone();
        probe.clean.clear();
        for (name, origin) in &env.ids {
            let held = probe.vars.entry(name.clone());
            held.or_insert_with(|| origin.clone());
        }
        self.expr(inner, &mut probe)
    }

    /// The id in a filter that names a record by it and says nothing of an owner (see
    /// [`ArgRule::Record`]).
    pub(super) fn record_by_id(
        &mut self,
        index: usize,
        arguments: &[Argument<'_>],
        taints: &[Option<Origin>],
        env: &Env,
    ) -> Option<Origin> {
        let argument = arguments.get(index)?.as_expression()?;
        match argument.get_inner_expression() {
            Expression::ObjectExpression(_) => {
                let filter = object_prop(argument, &["where"]).unwrap_or(argument);
                let Expression::ObjectExpression(filter) = filter.get_inner_expression() else {
                    return None;
                };
                let mut id = None;
                for property in &filter.properties {
                    let ObjectPropertyKind::ObjectProperty(property) = property else {
                        return None;
                    };
                    let name = prop_name(&property.key)?;
                    if crate::access::owner_name(&name) {
                        return None;
                    }
                    if crate::access::id_name(&name) {
                        let value = object_prop(&property.value, &["equals", "$eq"]);
                        let value = value.unwrap_or(&property.value);
                        let mut probe = env.clone();
                        let taint = self.expr(value, &mut probe);
                        id = id.or(taint).or_else(|| self.id_behind(value, env));
                    }
                }
                id
            }
            // Drizzle: `.where(eq(notes.id, id))`.
            Expression::CallExpression(call) => {
                let named = |expr: &Expression<'_>| guards::path_key(expr);
                let equals = named(&call.callee).is_some_and(|name| name == "eq");
                let column = call.arguments.first().and_then(Argument::as_expression);
                let column = column.and_then(named)?;
                let column = column.rsplit_once('.').map(|(_, column)| column)?;
                let value = call.arguments.get(1).and_then(Argument::as_expression)?;
                (equals && crate::access::id_name(column)).then(|| {
                    let mut probe = env.clone();
                    let taint = self.expr(value, &mut probe);
                    taint.or_else(|| self.id_behind(value, env))
                })?
            }
            // Knex: `.where('id', id)`.
            Expression::StringLiteral(column) => {
                let column = column.value.as_str()?;
                let column = column.rsplit('.').next().unwrap_or(column);
                let value = arguments.get(index + 1)?.as_expression()?;
                crate::access::id_name(column).then(|| {
                    let taint = taints.get(index + 1).cloned().flatten();
                    taint.or_else(|| self.id_behind(value, env))
                })?
            }
            _ => None,
        }
    }

    /// The first value of a query written as a literal (`{ email: x }`, an aggregation
    /// pipeline `[{ $match: { type: t } }]`) that JSON or qs could turn into an operator
    /// object. Not an ORM's options (`{ where: { email } }`: its operators cannot come from
    /// JSON), nor the operand of a comparison (`{ url: { $ne: x } }`: compared as a value).
    pub(super) fn query_values(
        &mut self,
        expr: &Expression<'_>,
        env: &Env,
        depth: u8,
    ) -> Option<Origin> {
        if depth > 6 {
            return None;
        }
        match expr.get_inner_expression() {
            Expression::ObjectExpression(object) => {
                object
                    .properties
                    .iter()
                    .find_map(|property| match property {
                        ObjectPropertyKind::ObjectProperty(p)
                            if prop_name(&p.key).is_some_and(|k| is_no_filter(&k))
                                || literal_comparison(&p.value) =>
                        {
                            None
                        }
                        ObjectPropertyKind::ObjectProperty(p) => {
                            match p.value.get_inner_expression() {
                                nested @ (Expression::ObjectExpression(_)
                                | Expression::ArrayExpression(_)) => {
                                    self.query_values(nested, env, depth + 1)
                                }
                                value => {
                                    let mut probe = env.clone();
                                    self.expr(value, &mut probe)
                                        .filter(|o| !o.built && o.object)
                                }
                            }
                        }
                        ObjectPropertyKind::SpreadProperty(_) => None,
                    })
            }
            Expression::ArrayExpression(array) => array.elements.iter().find_map(|element| {
                let element = element.as_expression()?;
                match element.get_inner_expression() {
                    nested @ (Expression::ObjectExpression(_) | Expression::ArrayExpression(_)) => {
                        self.query_values(nested, env, depth + 1)
                    }
                    value => {
                        let mut probe = env.clone();
                        self.expr(value, &mut probe)
                            .filter(|o| !o.built && o.object)
                    }
                }
            }),
            _ => None,
        }
    }

    /// A URL sink (`<a href={v}>`, `a.href = v` on an anchor): reported when the attacker
    /// chooses the start of the URL, and so its scheme (`javascript:`).
    pub(super) fn url_sink(
        &mut self,
        sink: &models::Sink,
        api: String,
        arg: Span,
        call: Span,
        origin: Origin,
        env: &Env,
    ) {
        if !origin.prefix {
            return;
        }
        self.emit(
            RawFinding {
                class: sink.class,
                severity: m().cap(origin.kind, sink.severity),
                api,
                arg,
                call,
                function: env.owner.clone(),
                origin,
                ext: None,
                auth: Auth::NoneDetected,
                start: true,
            },
            env,
        );
    }

    pub(super) fn jsx_children(&mut self, children: &[oxc_ast::ast::JSXChild<'_>], env: &mut Env) {
        use oxc_ast::ast::JSXChild;
        for child in children {
            match child {
                JSXChild::Element(element) => self.jsx_element(element, env),
                JSXChild::Fragment(fragment) => self.jsx_children(&fragment.children, env),
                JSXChild::ExpressionContainer(container) => {
                    if let Some(expr) = container.expression.as_expression() {
                        self.expr(expr, env);
                    }
                }
                JSXChild::Spread(spread) => {
                    self.expr(&spread.expression, env);
                }
                JSXChild::Text(_) => {}
            }
        }
    }

    /// The fields of an object literal with their taint: written ones, those of spread object
    /// literals (`...(c ? { a } : {})`) and of tracked locals, and under [`REST_FIELD`] what
    /// spreads of unknown shape (`...req.body`) or computed keys may hold.
    pub(super) fn literal_fields(
        &mut self,
        object: &ObjectExpression<'_>,
        env: &Env,
    ) -> BTreeMap<String, Origin> {
        let mut fields: BTreeMap<String, Origin> = BTreeMap::new();
        let add = |fields: &mut BTreeMap<String, Origin>, key: String, origin: Origin| {
            let merged = union(fields.remove(&key), Some(origin.clone())).unwrap_or(origin);
            fields.insert(key, merged);
        };
        for property in &object.properties {
            match property {
                ObjectPropertyKind::ObjectProperty(p) => {
                    // A method value (`{ list: async (req) => {...} }`) carries no data taint,
                    // and the object's own walk already analyzes it under its property name;
                    // re-walking it here as an anonymous function would only duplicate its
                    // findings under the enclosing scope's owner. The same for one in a wrapper.
                    if is_function_value(&p.value) || named_by_wrapper(&p.value).is_some() {
                        continue;
                    }
                    let mut probe = env.clone();
                    let Some(origin) = self.expr(&p.value, &mut probe) else {
                        // Written behind what a spread brought, it takes its place.
                        if let Some(key) = prop_name(&p.key) {
                            fields.remove(&key);
                        }
                        continue;
                    };
                    match prop_name(&p.key) {
                        Some(key) => add(&mut fields, key, origin),
                        // Read under any name, it is the value itself.
                        None => add(&mut fields, REST_FIELD.to_owned(), origin.boxed()),
                    }
                }
                ObjectPropertyKind::SpreadProperty(spread) => {
                    for (key, origin) in self.spread_fields(&spread.argument, env) {
                        add(&mut fields, key, origin);
                    }
                }
            }
        }
        fields
    }

    /// The fields a spread brings into an object literal (see [`Self::literal_fields`]).
    pub(super) fn spread_fields(
        &mut self,
        expr: &Expression<'_>,
        env: &Env,
    ) -> BTreeMap<String, Origin> {
        match expr.get_inner_expression() {
            Expression::ObjectExpression(object) => self.literal_fields(object, env),
            Expression::ConditionalExpression(c) => {
                let mut fields = self.spread_fields(&c.consequent, env);
                for (key, origin) in self.spread_fields(&c.alternate, env) {
                    let merged = union(fields.remove(&key), Some(origin.clone())).unwrap_or(origin);
                    fields.insert(key, merged);
                }
                fields
            }
            Expression::LogicalExpression(l) if l.operator == LogicalOperator::And => {
                self.spread_fields(&l.right, env)
            }
            Expression::Identifier(id) if env.fields.contains_key(id.name.as_str()) => env
                .fields
                .get(id.name.as_str())
                .cloned()
                .unwrap_or_default(),
            other => {
                let mut probe = env.clone();
                self.expr(other, &mut probe)
                    .map(|origin| BTreeMap::from([(REST_FIELD.to_owned(), origin)]))
                    .unwrap_or_default()
            }
        }
    }

    /// The taint of an object's keys, given the object's own taint: attacker-chosen when the
    /// object can be an attacker's (a parsed body or query, a parameter), never for an object
    /// or array literal or a tracked local, whose keys are written in the code.
    pub(super) fn keys_taint(
        &mut self,
        expr: &Expression<'_>,
        taint: Option<&Origin>,
        env: &Env,
    ) -> Option<Origin> {
        // A tracked local: the keys its unknown spreads bring and those an attacker-chosen
        // computed write added; its written keys are the code's.
        if let Expression::Identifier(id) = expr.get_inner_expression()
            && let Some(fields) = env.fields.get(id.name.as_str())
        {
            return union(
                fields.get(REST_FIELD).filter(|o| o.object).cloned(),
                fields.get(KEYED_FIELD).cloned(),
            );
        }
        let taint = taint.filter(|o| o.object)?;
        let keys = match expr.get_inner_expression() {
            // `{ ...req.body }` brings the body's keys; `{ a: req.query.x }` has only `a`.
            Expression::ObjectExpression(object) => object
                .properties
                .iter()
                .any(|p| matches!(p, ObjectPropertyKind::SpreadProperty(_)))
                .then(|| taint.clone()),
            Expression::ArrayExpression(_) => None,
            _ => Some(taint.clone()),
        }?;
        // Summary pass: a parameter's keys are a pseudo-field of it, which each call site
        // resolves to its argument's keys (not its values).
        if self.summarize && keys.param.is_some() && !self.field_of.contains_key(&keys.span.start) {
            let at = expr.span().start;
            if let Some(owner) = self.param_owner.get(&keys.span.start).cloned() {
                self.param_owner.insert(at, owner);
            }
            if let Some(class) = self.ctor_params.get(&keys.span.start).cloned() {
                self.ctor_params.insert(at, class);
            }
            self.field_of.insert(at, KEYS_FIELD.to_owned());
            let mut keyed = keys.with_inputs(Inputs::default());
            keyed.span = expr.span();
            return Some(keyed);
        }
        // The value would have to be a name in the request.
        Some(keys.with_inputs(Inputs::default()))
    }

    /// Stores `value` in what `target` names, as a weak update (`args.push(x)`,
    /// `Object.assign(o, src)`): a variable, a field of `this`, or a field of a tracked object.
    pub(super) fn store_into(
        &mut self,
        target: &Expression<'_>,
        value: Origin,
        at: u32,
        env: &mut Env,
    ) {
        match target.get_inner_expression() {
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                if env.requests.contains_key(name) {
                    return;
                }
                let value = value.step(at, format!("stored in `{name}`"));
                // Its fields are no longer the ones written in the code.
                env.fields.remove(name);
                env.forget(name);
                let merged = union(env.vars.get(name).cloned(), Some(value));
                if let Some(merged) = merged {
                    env.vars.insert(name.to_owned(), merged);
                }
            }
            Expression::StaticMemberExpression(member) => {
                let field = member.property.name.as_str().to_owned();
                match member.object.get_inner_expression() {
                    Expression::ThisExpression(_) => {
                        let Some(class) = self.current_class.clone() else {
                            return;
                        };
                        self.land(&class, &field, &value);
                        let value = value.step(at, format!("stored in `this.{field}`"));
                        let fields = self.class_fields.entry(class).or_default();
                        let merged = union(fields.get(&field).cloned(), Some(value));
                        if let Some(merged) = merged {
                            fields.insert(field, merged);
                        }
                    }
                    Expression::Identifier(root) if env.fields.contains_key(root.name.as_str()) => {
                        let root = root.name.as_str().to_owned();
                        env.forget(&format!("{root}.{field}"));
                        if let Some(fields) = env.fields.get_mut(&root) {
                            let merged = union(fields.get(&field).cloned(), Some(value));
                            if let Some(merged) = merged {
                                fields.insert(field, merged);
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// A plain object's inherited `__proto__` makes `if (!map[key])` skip initialization.
    /// Both `map[key][field] = value` and `map[key].field = value` then write to the global
    /// prototype. This structural candidate does not require the source to be a known HTTP
    /// request, so its origin says `dynamic-key` when the outer key has no known taint.
    fn inherited_plain_map_write(
        &mut self,
        member: &oxc_ast::ast::MemberExpression<'_>,
        env: &Env,
    ) {
        if self.summarize || self.record_only {
            return;
        }
        let Expression::ComputedMemberExpression(first) = member.object().get_inner_expression()
        else {
            return;
        };
        let Expression::Identifier(map) = first.object.get_inner_expression() else {
            return;
        };
        if !env.plain_maps.contains(map.name.as_str()) {
            return;
        }
        let Some(key) = guards::path_key(&first.expression) else {
            return;
        };
        if env.clean.contains(&key)
            || self.walks.checks_inherited()
            || self.counts(&key)
            || self.constants.contains_key(&key)
            || !env
                .inherited_map_keys
                .contains(&(map.name.as_str().to_owned(), key))
        {
            return;
        }
        let mut probe = env.clone();
        let outer_key = self.expr(&first.expression, &mut probe);
        // The ordinary nested-write rule already reports two tainted computed keys.
        if let oxc_ast::ast::MemberExpression::ComputedMemberExpression(second) = member
            && outer_key.is_some()
            && self.expr(&second.expression, &mut probe).is_some()
        {
            return;
        }
        let severity = if outer_key.is_some() {
            Severity::Medium
        } else {
            Severity::Low
        };
        let origin =
            outer_key.unwrap_or_else(|| Origin::source("dynamic-key", first.expression.span()));
        self.emit(
            RawFinding {
                class: VulnClass::PrototypePollution,
                severity,
                api: format!("{}[key][property] =", map.name.as_str()),
                arg: first.expression.span(),
                call: member.span(),
                function: env.owner.clone(),
                origin,
                ext: None,
                auth: Auth::NoneDetected,
                start: false,
            },
            env,
        );
    }

    /// `this.request = request` in a class: the field keeps the request object for the class's
    /// other methods, which read it as the request.
    fn keep_request(&mut self, target: &AssignmentTarget<'_>, value: &Expression<'_>, env: &Env) {
        let Some(member) = target
            .as_simple_assignment_target()
            .and_then(SimpleAssignmentTarget::as_member_expression)
        else {
            return;
        };
        if let Expression::ThisExpression(_) = member.object().get_inner_expression()
            && let (Some(class), Some(field)) = (self.current_class.clone(), own_field(member))
            && let Some(kind) = self.request_kind(value.get_inner_expression(), env)
        {
            self.class_requests
                .entry(class)
                .or_default()
                .insert(field, kind);
        }
    }

    /// The request a field of this class keeps (`this.request`, `this.#request`).
    pub(super) fn kept_request(&self, expr: &Expression<'_>) -> Option<&'static str> {
        let member = expr.get_inner_expression().as_member_expression()?;
        if !matches!(
            member.object().get_inner_expression(),
            Expression::ThisExpression(_)
        ) {
            return None;
        }
        let fields = self.class_requests.get(self.current_class.as_ref()?)?;
        fields.get(&own_field(member)?).copied()
    }

    pub(super) fn assign_target(
        &mut self,
        target: &AssignmentTarget<'_>,
        taint: Option<Origin>,
        env: &mut Env,
    ) {
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let taint =
                    taint.map(|o| o.step(id.span.start, format!("assigned to `{}`", id.name)));
                env.fields.remove(id.name.as_str());
                env.optional.remove(id.name.as_str());
                env.bind(id.name.as_str(), taint);
                // `file = other`: no longer built from what it was.
                env.derived.remove(id.name.as_str());
                env.same_file.remove(id.name.as_str());
                env.joined.remove(id.name.as_str());
                env.relative_of.remove(id.name.as_str());
            }
            // `({ file } = req.body)`, `[a, b] = list`: each name gets the value (as a whole), and
            // what it was built from or checked against before is gone.
            AssignmentTarget::ObjectAssignmentTarget(_)
            | AssignmentTarget::ArrayAssignmentTarget(_) => {
                let mut names = Vec::new();
                assignment_target_names(target, &[], &mut names);
                for (name, way) in names {
                    let taint = taint.clone().map(|o| {
                        way.iter()
                            .fold(o, |o, step| o.below(step))
                            .step(target.span().start, format!("assigned to `{name}`"))
                    });
                    env.fields.remove(&name);
                    env.bind(&name, taint);
                    env.derived.remove(&name);
                    env.same_file.remove(&name);
                    env.joined.remove(&name);
                    env.relative_of.remove(&name);
                }
            }
            other => {
                if let Some(member) = other
                    .as_simple_assignment_target()
                    .and_then(SimpleAssignmentTarget::as_member_expression)
                {
                    self.inherited_plain_map_write(member, env);
                    // `job.name = req.body.name`: what a guard said about `job.name` is gone.
                    // `properties["post-type"] = type` (server data, on every path): that field
                    // of the object is clean now, whatever the rest of it holds.
                    if let Some(key) = guards::member_key(member) {
                        env.forget(&key);
                        env.unrelate(&key);
                        if taint.is_none()
                            && let Some((root, _)) = key.split_once('.')
                            // `req.body.userId = token.id`: on this path, whatever the client sent.
                            // Not `req.body = parse(text)`.
                            && (env.of_request(&key).is_some_and(|at| at.contains('.'))
                                || env.branch == 0
                                    && env.vars.contains_key(root)
                                    && !env.requests.contains_key(root))
                        {
                            env.clean.insert(key);
                        }
                    }
                    // `target[key][key2] = value` with attacker-chosen keys.
                    if let oxc_ast::ast::MemberExpression::ComputedMemberExpression(outer) = member
                        && let Expression::ComputedMemberExpression(inner) =
                            outer.object.get_inner_expression()
                    {
                        let mut probe = env.clone();
                        let outer_key = self.expr(&outer.expression, &mut probe);
                        let inner_key = self.expr(&inner.expression, &mut probe);
                        // In a helper, a second key that is only a parameter pollutes only when the
                        // caller's argument for it is the attacker's too (`store(key, 'fix', v)`
                        // writes a constant second key).
                        let with_param = outer_key
                            .as_ref()
                            .filter(|o| self.summarize && o.also.is_empty())
                            .and_then(|o| o.param);
                        if let (Some(origin), Some(_)) = (inner_key, outer_key)
                            && origin.param.is_none() == !self.summarize
                        {
                            self.emit_with_param = with_param;
                            self.emit(
                                RawFinding {
                                    class: VulnClass::PrototypePollution,
                                    severity: Severity::High,
                                    api: "obj[key][key] =".to_owned(),
                                    arg: outer.span,
                                    call: outer.span,
                                    function: env.owner.clone(),
                                    origin,
                                    ext: None,
                                    auth: Auth::NoneDetected,
                                    start: false,
                                },
                                env,
                            );
                            self.emit_with_param = None;
                        }
                    }
                    // `el.innerHTML = tainted`
                    if let Some(origin) = &taint
                        && member
                            .static_property_name()
                            .is_some_and(|p| has(&m().html_props, p.as_str().unwrap_or("")))
                    {
                        let property = member
                            .static_property_name()
                            .and_then(|p| p.as_str().map(str::to_owned))
                            .unwrap_or_default();
                        self.emit(
                            RawFinding {
                                class: VulnClass::Xss,
                                severity: Severity::High,
                                api: format!(".{property} ="),
                                arg: member.span(),
                                call: member.span(),
                                function: env.owner.clone(),
                                origin: origin.clone(),
                                ext: None,
                                auth: Auth::NoneDetected,
                                start: false,
                            },
                            env,
                        );
                    }
                    // `this.url = url` in a class: remembered for the class's other methods.
                    if let (Expression::ThisExpression(_), Some(class), Some(field)) = (
                        member.object().get_inner_expression(),
                        self.current_class.clone(),
                        own_field(member),
                    ) {
                        if let Some(origin) = &taint {
                            self.land(&class, &field, origin);
                        }
                        let fields = self.class_fields.entry(class).or_default();
                        match taint {
                            Some(origin) => {
                                let origin = origin
                                    .step(member.span().start, format!("stored in `this.{field}`"));
                                fields.insert(field, origin);
                            }
                            None if env.branch == 0 => {
                                fields.remove(&field);
                            }
                            None => {}
                        }
                        return;
                    }
                    // `this.result.html = html`: a part of what the class holds as `result`.
                    if let (Some(origin), Some(class), Some(field)) = (
                        &taint,
                        self.current_class.clone(),
                        held_by_this(member.object()),
                    ) {
                        self.land(&class, &field, origin);
                    }
                    // `properties["post-type"] = type` on an object we do not track field by
                    // field: track it from here, the rest of it as it was.
                    let mut newly_tracked = false;
                    if env.branch == 0
                        && let (Expression::Identifier(root), Some(_)) = (
                            member.object().get_inner_expression(),
                            member.static_property_name(),
                        )
                        && !env.fields.contains_key(root.name.as_str())
                        && !env.requests.contains_key(root.name.as_str())
                        && let Some(whole) = env.vars.get(root.name.as_str()).cloned()
                    {
                        env.fields.insert(
                            root.name.as_str().to_owned(),
                            BTreeMap::from([(REST_FIELD.to_owned(), whole)]),
                        );
                        newly_tracked = true;
                    }
                    // `settings.map = fromUrl` on a clean object we do not track: track it from
                    // here, its other fields as clean as it was (`settings.wpnMode` is not
                    // `fromUrl`); the object as a whole carries what is written to it.
                    if let (Some(origin), Expression::Identifier(root), Some(_)) = (
                        &taint,
                        member.object().get_inner_expression(),
                        member.static_property_name(),
                    ) && !env.fields.contains_key(root.name.as_str())
                        && !env.requests.contains_key(root.name.as_str())
                        && !env.vars.contains_key(root.name.as_str())
                    {
                        let name = root.name.as_str().to_owned();
                        env.fields.insert(name.clone(), BTreeMap::new());
                        env.vars.insert(
                            name,
                            origin.clone().boxed().step(
                                member.span().start,
                                format!("stored in a field of `{}`", root.name),
                            ),
                        );
                    }
                    // `opts.ids = tainted` on a tracked object: that field only.
                    if let (Expression::Identifier(root), Some(property)) = (
                        member.object().get_inner_expression(),
                        member
                            .static_property_name()
                            .and_then(|p| p.as_str().map(str::to_owned)),
                    ) && env.fields.contains_key(root.name.as_str())
                    {
                        let strong = env.branch == 0;
                        env.forget(&format!("{}.{property}", root.name.as_str()));
                        // An object with parts we do not know (tracked from a write on, or with
                        // spreads) still carries what is written to it, as a whole
                        // (`object.extra = additions; return object`).
                        if let Some(origin) = &taint
                            && (newly_tracked
                                || env
                                    .fields
                                    .get(root.name.as_str())
                                    .is_some_and(|f| f.contains_key(REST_FIELD)))
                        {
                            let origin = origin.clone().boxed().step(
                                member.span().start,
                                format!("stored in a field of `{}`", root.name),
                            );
                            if let Some(existing) = env.vars.get_mut(root.name.as_str()) {
                                join(existing, &origin);
                            }
                        }
                        let clean = format!("{}.{property}", root.name.as_str());
                        let cleared = taint.is_none() && strong;
                        if let Some(optional) = env.optional.get_mut(root.name.as_str()) {
                            optional.remove(&property);
                        }
                        if let Some(fields) = env.fields.get_mut(root.name.as_str()) {
                            match taint {
                                Some(origin) => {
                                    fields.insert(property, origin);
                                }
                                None if strong => {
                                    fields.remove(&property);
                                }
                                None => {}
                            }
                        }
                        // A clean value written on every path: the field is clean, not what the
                        // rest of the object may hold.
                        if cleared {
                            env.clean.insert(clean);
                        }
                        return;
                    }
                    // `fields[key] = value` on a tracked object: an unnamed field; the key, if the
                    // attacker chose it, a key of the object.
                    if let oxc_ast::ast::MemberExpression::ComputedMemberExpression(c) = member
                        && let Expression::Identifier(root) = c.object.get_inner_expression()
                        && env.fields.contains_key(root.name.as_str())
                        && guards::member_key(member).is_none()
                    {
                        let mut probe = env.clone();
                        let key = self.expr(&c.expression, &mut probe);
                        let root = root.name.as_str().to_owned();
                        if let Some(fields) = env.fields.get_mut(&root) {
                            if let Some(key) = key {
                                let merged = union(fields.remove(KEYED_FIELD), Some(key));
                                if let Some(merged) = merged {
                                    fields.insert(KEYED_FIELD.to_owned(), merged);
                                }
                            }
                            if let Some(value) = taint.map(Origin::boxed) {
                                let merged = union(fields.remove(VALUES_FIELD), Some(value));
                                if let Some(merged) = merged {
                                    fields.insert(VALUES_FIELD.to_owned(), merged);
                                }
                            }
                        }
                        return;
                    }
                    // `obj.x = tainted` taints `obj` (coarse: other objects' fields are not tracked).
                    // A weak update: an `obj` that already carried data keeps its own origin
                    // (`properties.x = fromConfig` leaves `properties` the caller's argument).
                    if let (Some(origin), Expression::Identifier(root)) =
                        (taint, member.object().get_inner_expression())
                    {
                        let origin = origin.boxed().step(
                            member.span().start,
                            format!("stored in a field of `{}`", root.name),
                        );
                        let merged = match env.vars.get(root.name.as_str()) {
                            Some(existing) => {
                                let mut merged = existing.clone();
                                join(&mut merged, &origin);
                                merged
                            }
                            None => origin,
                        };
                        env.vars.insert(root.name.as_str().to_owned(), merged);
                    }
                }
            }
        }
    }

    pub(super) fn member(&mut self, expr: &Expression<'_>, env: &mut Env) -> Option<Origin> {
        let member = expr.as_member_expression()?;
        self.member_of(member, env)
    }

    pub(super) fn member_of(
        &mut self,
        member: &oxc_ast::ast::MemberExpression<'_>,
        env: &mut Env,
    ) -> Option<Origin> {
        // A guard validated this access path or one of its prefixes.
        let key = guards::member_key(member);
        let prefixes = || {
            key.iter().flat_map(|k| {
                k.match_indices('.')
                    .map(|(at, _)| k.get(..at).unwrap_or(""))
                    .chain(std::iter::once(k.as_str()))
            })
        };
        if prefixes().any(|p| env.clean.contains(p)) {
            if let oxc_ast::ast::MemberExpression::ComputedMemberExpression(c) = member {
                self.expr(&c.expression, env);
            }
            return None;
        }
        let scalar = prefixes().any(|p| env.scalars.contains(p));
        let escaped = prefixes()
            .filter_map(|p| env.partial.get(p))
            .fold(0, |classes, c| classes | c);
        let passed = key.as_ref().and_then(|k| env.passed.get(k)).cloned();
        self.member_of_inner(member, env).map(|mut o| {
            if scalar {
                o.object = false;
            }
            o.escaped |= escaped;
            match passed {
                Some((at, note)) => o.step(at, note),
                None => o,
            }
        })
    }

    pub(super) fn member_of_inner(
        &mut self,
        member: &oxc_ast::ast::MemberExpression<'_>,
        env: &mut Env,
    ) -> Option<Origin> {
        use oxc_ast::ast::MemberExpression as M;
        if let M::ComputedMemberExpression(computed) = member {
            self.expr(&computed.expression, env);
        }

        let property = member
            .static_property_name()
            .and_then(|name| name.as_str().map(str::to_owned));
        let object = member.object().get_inner_expression();
        if let Some(kind) = self.request_kind(object, env)
            && property
                .as_deref()
                .is_some_and(|p| has(&m().request_props, p))
        {
            return Some(Origin {
                kind,
                span: member.span(),
                steps: Vec::new(),
                built: false,
                prefix: true,
                sqlish: false,
                htmlish: false,
                escaped: 0,
                param: None,
                object: property.as_deref().is_some_and(|p| {
                    has(&m().object_props, p) && !has(self.linking.scalar_props, p)
                }),
                also: Vec::new(),
                upload: property
                    .as_deref()
                    .is_some_and(|p| has(&m().upload_objects, p)),
                dash_free: false,
                response: false,
                primary_escaped: 0,
                inputs: match kind {
                    "http" => Inputs::part(property.as_deref().and_then(Part::of_property)),
                    _ => Inputs::part(Some(Part::Message))
                        .named(property.as_deref().unwrap_or_default()),
                },
            });
        }
        // `user.name` of a record loaded from a store, where a request stored that field.
        if let (Expression::Identifier(id), Some(field)) = (object, property.as_deref())
            && !self.summarize
            && env.records.contains(id.name.as_str())
            && let Some(write) = self.linking.stored.get(field)
        {
            let at = member.span();
            let mut origin = Origin::source(STORED, at);
            // A value the write site already proved scalar (`check(x, String)`, a validator) can
            // never carry an operator object here either; only a write whose value could still be
            // an object keeps that possibility open on the read side.
            // The store takes no operator in the `_id` of a record.
            origin.object = write.object && field != "_id";
            return Some(origin.step(
                at.start,
                format!(
                    "stored by {}:{} from `{}`, read back from the store",
                    write.file, write.line, write.expr
                ),
            ));
        }
        // `this.url` in a class method: what another method stored there.
        if let (Expression::ThisExpression(_), Some(field), Some(class)) =
            (object, own_field(member), self.current_class.as_ref())
            && let Some(origin) = self.class_fields.get(class).and_then(|f| f.get(&field))
        {
            return Some(origin.clone());
        }
        // tRPC: `opts.input`
        if let (Expression::Identifier(id), Some(field)) = (object, property.as_deref())
            && has(&m().input_fields, field)
            && let Some(kind) = env.inputs.get(id.name.as_str())
        {
            return Some(Origin::source(kind, member.span()));
        }
        // Pack member sources: `process.argv`, `window.location.hash`.
        if let Some(property) = property.as_deref()
            && m().member_sources.iter().any(|s| s.property == property)
            && let Some(path) = guards::path_key(object).or_else(|| path_of_this(object))
            && let Some(source) = m().member_sources.iter().find(|s| {
                let imported = |family: &String| self.modules.values().any(|i| i.family == family);
                s.reads(&path, property) && s.needs.as_ref().is_none_or(imported)
            })
        {
            let mut origin = Origin::source(source.kind.as_str(), member.span());
            origin.prefix = !source.fixed_start;
            if let Some(part) = &source.part {
                origin = origin.with_inputs(Inputs::part(Part::of_property(part)));
            }
            return Some(origin);
        }
        // multer: the server chooses where an upload is stored (`req.file.path`,
        // `req.files[0].path`, `req.files.avatar[0].path`).
        let upload = {
            let mut cursor = object;
            while let Expression::ComputedMemberExpression(c) = cursor {
                cursor = c.object.get_inner_expression();
            }
            cursor
        };
        if let Some(inner) = upload.as_member_expression()
            && inner
                .static_property_name()
                .is_some_and(|p| has(&m().upload_objects, p.as_str().unwrap_or("")))
            && property
                .as_deref()
                .is_some_and(|p| has(&m().upload_server_fields, p))
            && self
                .request_kind(inner.object().get_inner_expression(), env)
                .is_some()
        {
            return None;
        }
        // `req.query.q`: an input this function reads.
        if let (Some(inner), Some(name)) = (object.as_member_expression(), property.as_deref())
            && let Some(location) = inner
                .static_property_name()
                .and_then(|p| p.as_str().map(str::to_owned))
            && has(&m().request_props, &location)
            && self
                .request_kind(inner.object().get_inner_expression(), env)
                .is_some()
            && !self.summarize
        {
            self.facts
                .inputs
                .entry(env.function.clone())
                .or_default()
                .insert((location, name.to_owned()));
        }
        // A field of an object literal we tracked: only that field's taint, or what its unknown
        // spreads may hold (read below as a field of that value).
        let mut rest = None;
        if let (Expression::Identifier(id), Some(property)) = (object, property.as_deref())
            && let Some(fields) = env.fields.get(id.name.as_str())
        {
            match (fields.get(property), unnamed_fields(fields)) {
                (Some(origin), _) => return Some(origin.clone()),
                (None, None) => return None,
                (None, Some(origin)) => rest = Some(origin),
            }
        }
        // `file.path` of an upload event: chosen by the server.
        if let (Expression::Identifier(id), Some(property)) = (object, property.as_deref())
            && env
                .server_fields
                .get(id.name.as_str())
                .is_some_and(|fields| has(fields, property))
        {
            return None;
        }
        // Any property of a tainted object is tainted. In the summary pass, `opts.cmd` of a
        // parameter is recorded as that field: a call then passes only that field of its
        // argument (`run({ cmd: 'ls', user })`, `discard(req.file)` reading `file.path`).
        let whole = match rest {
            Some(rest) => Some(rest),
            None => self.expr(member.object(), env),
        };
        // `r.success` of a validation result: a boolean, no input.
        if property
            .as_deref()
            .is_some_and(|p| has(&m().validation_clean_fields, p))
            && whole.as_ref().is_some_and(|o| {
                o.steps
                    .last()
                    .is_some_and(|(_, note)| note.starts_with("validated by"))
            })
        {
            return None;
        }
        // `file.path` of an upload that went through a helper, an array or a callback.
        if whole.as_ref().is_some_and(|o| o.upload)
            && property
                .as_deref()
                .is_some_and(|p| has(&m().upload_server_fields, p))
        {
            return None;
        }
        if self.summarize
            && let (Expression::Identifier(_), Some(property)) = (object, property.as_deref())
            && let Some(origin) = &whole
            && origin.param.is_some()
            && !self.field_of.contains_key(&origin.span.start)
            // Not `entry.path` with `entry` an element of the parameter, nor `new URL(param).href`.
            && origin.inputs.is_param(origin.span.start)
        {
            // Every read of the same field of the same parameter is one contributor (the first
            // read's position), so a value built from many reads of one field still has room
            // for the other fields it carries.
            let start = *self
                .field_reads
                .entry((origin.span.start, property.to_owned()))
                .or_insert(member.span().start);
            let mut field = origin.clone();
            field.inputs = origin
                .inputs
                .moved(origin.span.start, start)
                .named(property);
            field.span = if start == member.span().start {
                member.span()
            } else {
                Span::new(start, start)
            };
            self.field_of.insert(start, property.to_owned());
            if let Some(class) = self.ctor_params.get(&origin.span.start).cloned() {
                self.ctor_params.insert(start, class);
            }
            if let Some(owner) = self.param_owner.get(&origin.span.start).cloned() {
                self.param_owner.insert(start, owner);
            }
            if self.rest_params.contains(&origin.span.start) {
                self.rest_params.insert(start);
            }
            return Some(field);
        }
        let step = match (property, member) {
            (Some(property), _) => Step::Name(property),
            (None, M::ComputedMemberExpression(c)) => self.step_named(Some(&c.expression), env),
            _ => Step::Unknown,
        };
        whole.map(|o| o.below(&step))
    }

    /// `!req.user`, `!req.session.userId`, `!req.isAuthenticated()`, `!isAdmin(req)`, or `!user`
    /// after `const user = verifyToken(token)`: a test that is true when the caller is not
    /// logged in (or not an admin). The level it establishes once it failed.
    pub(super) fn requires_login(&self, test: &Expression<'_>, env: &Env) -> Option<Auth> {
        let Expression::UnaryExpression(u) = test.get_inner_expression() else {
            if let Expression::LogicalExpression(l) = test.get_inner_expression() {
                return self
                    .requires_login(&l.left, env)
                    .max(self.requires_login(&l.right, env));
            }
            return None;
        };
        if u.operator != UnaryOperator::LogicalNot {
            return None;
        }
        let argument = u.argument.get_inner_expression();
        // `!user`, where `user` came from an auth call: someone is logged in (whatever an
        // admin-sounding name says: `const owner = findOwner(id)` is a lookup).
        if let Expression::Identifier(id) = argument
            && env.auth_vars.contains_key(id.name.as_str())
        {
            return Some(Auth::User);
        }
        let target = match argument {
            // `!isAdmin(req)`, `!verifyToken(token)`: a yes/no check named like auth.
            Expression::CallExpression(call) => {
                let name = callee_name(&call.callee).unwrap_or_default();
                let last = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
                if guards::is_predicate(&last)
                    && let Some(level) = m().auth_of(&name)
                {
                    return Some(level);
                }
                &call.callee
            }
            other => other,
        };
        let key = guards::path_key(target)?;
        let mut parts = key.split('.');
        let root = parts.next().unwrap_or("");
        (env.requests.contains_key(root) && parts.any(|p| has(&m().auth_request_fields, p)))
            .then_some(Auth::User)
    }

    /// The source kind when `expr` is a request object: a request parameter, or `ctx.request`.
    pub(super) fn request_kind(&self, expr: &Expression<'_>, env: &Env) -> Option<&'static str> {
        if let Some(kind) = self.kept_request(expr) {
            return Some(kind);
        }
        match expr {
            Expression::Identifier(id) => env
                .requests
                .get(id.name.as_str())
                .copied()
                .filter(|kind| *kind != CONTEXT),
            Expression::StaticMemberExpression(mem)
                if has(&m().sub_objects, mem.property.name.as_str()) =>
            {
                match mem.object.get_inner_expression() {
                    Expression::Identifier(id) => env
                        .requests
                        .get(id.name.as_str())
                        .map(|kind| if *kind == CONTEXT { "http" } else { kind }),
                    kept => self.kept_request(kept),
                }
            }
            _ => None,
        }
    }

    pub(super) fn argument(
        &mut self,
        argument: &Argument<'_>,
        env: &mut Env,
        role: Role,
    ) -> Option<Origin> {
        match argument {
            Argument::SpreadElement(spread) => self.expr(&spread.argument, env),
            other => {
                let expr = other.as_expression()?;
                if self.maybe_function(expr, env, None, role) {
                    // `list.forEach((x) => { total += x; })`: the callback's writes.
                    self.apply_closure_writes(env);
                    None
                } else {
                    self.expr(expr, env)
                }
            }
        }
    }

    pub(super) fn callee(&self, callee: &Expression<'_>) -> Callee {
        let callee = callee.get_inner_expression();
        match callee {
            Expression::Identifier(id) => match self.modules.get(id.name.as_str()) {
                Some(imported) => Callee::Module {
                    family: imported.family,
                    export: imported.export.clone(),
                },
                None => Callee::Global(id.name.as_str().to_owned()),
            },
            _ => {
                let Some(member) = callee.as_member_expression() else {
                    return Callee::Method {
                        object: None,
                        method: String::new(),
                    };
                };
                let method = member
                    .static_property_name()
                    .and_then(|name| name.as_str().map(str::to_owned))
                    .unwrap_or_default();
                let object = member.object().get_inner_expression();
                let family = match object {
                    Expression::Identifier(id) => self
                        .modules
                        .get(id.name.as_str())
                        .filter(|imported| {
                            imported.export.is_none()
                                || imported.export.as_deref() == Some("default")
                        })
                        .map(|imported| imported.family)
                        .or_else(|| {
                            // Unimported but conventional: `child_process.exec`, `fs.readFile`.
                            m().module_family(id.name.as_str())
                                .filter(|f| has(&m().implicit_modules, f))
                        }),
                    // `fs.promises.readFile`
                    Expression::StaticMemberExpression(inner)
                        if has(&m().module_namespaces, inner.property.name.as_str()) =>
                    {
                        match inner.object.get_inner_expression() {
                            Expression::Identifier(id) => {
                                self.modules.get(id.name.as_str()).map(|i| i.family)
                            }
                            _ => None,
                        }
                    }
                    other => require_spec(other).and_then(|spec| m().module_family(&spec)),
                };
                match family {
                    Some(family) => Callee::Module {
                        family,
                        export: Some(method),
                    },
                    None => {
                        let object_name = match object {
                            Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
                            // `this.users.find(...)` on an injected `UsersService`.
                            Expression::StaticMemberExpression(field)
                                if matches!(field.object, Expression::ThisExpression(_))
                                    && self
                                        .this_field_class(field.property.name.as_str())
                                        .is_some() =>
                            {
                                self.this_field_class(field.property.name.as_str())
                            }
                            // `FastifyWorker.fastify.all('/x', h)`, `this.app.get(..)` on a router
                            // held in a field, or a framework router read off a host object
                            // (`RED.httpAdmin.post(...)`): keep the member path when it names a
                            // router so the registration is attributed to it.
                            // `res.status(404).send(...)`: named after the response the chain of
                            // receiver-returning calls starts from.
                            Expression::CallExpression(_) => match receiver_of_chain(object) {
                                Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
                                _ => None,
                            },
                            other => member_path(other)
                                .filter(|path| self.routers.contains(path) || self.is_router(path)),
                        };
                        // `Buffer.from`, `JSON.parse`, `Object.keys`, `Object.assign` as globals.
                        if let Some(object) = &object_name {
                            let qualified = format!("{object}.{method}");
                            let model = m();
                            if has(&model.pass_globals, &qualified)
                                || has(&model.key_globals, &qualified)
                                || has(&model.store_globals, &qualified)
                            {
                                return Callee::Global(qualified);
                            }
                        }
                        Callee::Method {
                            object: object_name,
                            method,
                        }
                    }
                }
            }
        }
    }
}

/// Whether what a query has under `key` is no part of its filter: an option of an ORM, or code that a check of
/// its own looks at (`$where`).
fn is_no_filter(key: &str) -> bool {
    has(&m().orm_options, key) || m().key_sinks.contains_key(key)
}

/// What an expression makes a number or another form of an id from: `x` of `Number(x)`, `parseInt(x, 10)`,
/// `+x`, `new ObjectId(x)`.
pub(super) fn converted<'a, 'e>(expr: &'e Expression<'a>) -> Option<&'e Expression<'a>> {
    let named = |callee: &Expression<'_>, names: &[&str]| {
        guards::path_key(callee).is_some_and(|name| {
            let last = name.rsplit('.').next().unwrap_or_default();
            names.contains(&last)
        })
    };
    let argument = match expr.get_inner_expression() {
        Expression::CallExpression(call)
            if named(&call.callee, &["Number", "parseInt", "BigInt", "String"]) =>
        {
            call.arguments.first()?.as_expression()?
        }
        Expression::NewExpression(new) if named(&new.callee, &["ObjectId", "ObjectID"]) => {
            new.arguments.first()?.as_expression()?
        }
        Expression::UnaryExpression(unary) if unary.operator == UnaryOperator::UnaryPlus => {
            &unary.argument
        }
        _ => return None,
    };
    Some(argument.get_inner_expression())
}

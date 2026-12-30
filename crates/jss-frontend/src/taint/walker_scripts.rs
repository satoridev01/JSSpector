//! Code in a string that runs with values of the program, and options that are a set of flags.
//!
//! `vm.runInContext('parse(data)', { parse, data })` calls the program's own `parse` with its own
//! `data`, often to give a slow call a time limit. The string is read as the code that it is, and
//! its free names are the members of the object that it runs with: a sandbox has no others.

use super::*;
use crate::parse::{parse_options, source_type};
use jss_core::{PackageType, SourceKind};
use oxc_allocator::Allocator;
use oxc_parser::Parser;

/// Longer code in a string is a file of its own, and not read here.
const LONGEST_SCRIPT: usize = 4096;

/// The members of an object that code can run with, and the variable that each of them is.
pub(super) type Sandbox = Vec<(String, Option<String>)>;

/// `{ parse, data: text }`: `parse` is `parse`, `data` is `text`.
fn sandbox(object: &ObjectExpression<'_>) -> Sandbox {
    let members = object.properties.iter().filter_map(|property| {
        let ObjectPropertyKind::ObjectProperty(p) = property else {
            return None;
        };
        let variable = match p.value.get_inner_expression() {
            Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
            _ => None,
        };
        Some((prop_name(&p.key)?, variable))
    });
    members.collect()
}

/// The names in `A.X | A.Y`.
fn flag_names(
    expr: &Expression<'_>,
    held: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    match expr.get_inner_expression() {
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::BitwiseOR => {
            let mut names = flag_names(&b.left, held);
            names.extend(flag_names(&b.right, held));
            names
        }
        Expression::Identifier(id) => held.get(id.name.as_str()).cloned().unwrap_or_default(),
        Expression::StaticMemberExpression(m) => {
            let field = guards::path_key(expr).and_then(|key| held.get(&key).cloned());
            field.unwrap_or_else(|| BTreeSet::from([m.property.name.as_str().to_owned()]))
        }
        _ => BTreeSet::new(),
    }
}

impl Walker<'_> {
    fn has_vm(&self) -> bool {
        self.modules.values().any(|m| m.family == "vm")
    }

    /// Whether `callee` is one of these functions of Node's `vm`.
    fn is_vm(&self, callee: &Expression<'_>, exports: &[&str]) -> bool {
        matches!(self.callee(callee), Callee::Module { family: "vm", export: Some(export) }
            if exports.contains(&export.as_str()))
    }

    /// The flags that the option of this name has in an options argument.
    pub(super) fn flags_under(&self, options: &Expression<'_>, option: &str) -> BTreeSet<String> {
        match options.get_inner_expression() {
            Expression::Identifier(id) => self
                .flag_sets
                .get(&format!("{}.{option}", id.name.as_str()))
                .cloned()
                .unwrap_or_default(),
            _ => object_prop(options, &[option])
                .map(|value| flag_names(value, &self.flag_sets))
                .unwrap_or_default(),
        }
    }

    /// `const option = ParseOption.A | ParseOption.B`, `const options = { option: ParseOption.A }`.
    pub(super) fn note_flags(&mut self, name: &str, init: &Expression<'_>) {
        let field = format!("{name}.");
        self.flag_sets
            .retain(|key, _| key != name && !key.starts_with(&field));
        let mut found = vec![(name.to_owned(), init)];
        if let Expression::ObjectExpression(object) = init.get_inner_expression() {
            found = object
                .properties
                .iter()
                .filter_map(|property| match property {
                    ObjectPropertyKind::ObjectProperty(p) => {
                        Some((format!("{field}{}", prop_name(&p.key)?), &p.value))
                    }
                    ObjectPropertyKind::SpreadProperty(_) => None,
                })
                .collect();
        }
        for (key, value) in found {
            let flags = flag_names(value, &self.flag_sets);
            if !flags.is_empty() {
                self.flag_sets.insert(key, flags);
            }
        }
    }

    /// The object of `vm.createContext({ .. })`, which gives back the one that it got.
    pub(super) fn contextified<'e, 'a>(&self, init: &'e Expression<'a>) -> &'e Expression<'a> {
        match init.get_inner_expression() {
            Expression::CallExpression(call) if self.is_vm(&call.callee, &["createContext"]) => {
                let object = call.arguments.first().and_then(Argument::as_expression);
                object.unwrap_or(init)
            }
            _ => init,
        }
    }

    /// `const box = { parse, data }`, `const script = new vm.Script('parse(data)')`.
    pub(super) fn note_script(&mut self, name: &str, init: &Expression<'_>) {
        self.sandboxes.remove(name);
        self.scripts.remove(name);
        if !self.has_vm() {
            return;
        }
        match self.contextified(init).get_inner_expression() {
            Expression::ObjectExpression(object) => {
                self.sandboxes.insert(name.to_owned(), sandbox(object));
            }
            Expression::Identifier(id) => {
                if let Some(same) = self.sandboxes.get(id.name.as_str()).cloned() {
                    self.sandboxes.insert(name.to_owned(), same);
                }
            }
            _ => {
                if let Some(code) = self.script_code(init) {
                    self.scripts.insert(name.to_owned(), code);
                }
            }
        }
    }

    /// The code of `new vm.Script('parse(data)')`, or of a variable that holds it.
    fn script_code(&self, expr: &Expression<'_>) -> Option<(String, u32)> {
        match expr.get_inner_expression() {
            Expression::NewExpression(new) if self.is_vm(&new.callee, &["Script"]) => {
                code_text(new.arguments.first()?.as_expression()?)
            }
            Expression::Identifier(id) => self.scripts.get(id.name.as_str()).cloned(),
            _ => None,
        }
    }

    /// The code that this call runs, where it starts, and the object that it runs with.
    fn script_of<'e, 'a>(
        &self,
        call: &'e CallExpression<'a>,
    ) -> Option<((String, u32), &'e Expression<'a>)> {
        const RUNS: [&str; 2] = ["runInContext", "runInNewContext"];
        let argument = |at: usize| call.arguments.get(at).and_then(Argument::as_expression);
        if self.is_vm(&call.callee, &RUNS) {
            return Some((code_text(argument(0)?)?, argument(1)?));
        }
        let member = call.callee.get_inner_expression().as_member_expression()?;
        if !RUNS.contains(&member.static_property_name()?.as_str()?) {
            return None;
        }
        Some((self.script_code(member.object())?, argument(0)?))
    }

    /// Walks the code of `vm.runInContext('parse(data)', { parse, data })` with what its names stand
    /// for, and gives the value that it ends with. What it does is done by this call.
    pub(super) fn run_script(
        &mut self,
        call: &CallExpression<'_>,
        env: &mut Env,
    ) -> Option<Origin> {
        if self.script_call.is_some() || !self.has_vm() {
            return None;
        }
        let ((code, at), object) = self.script_of(call)?;
        let object = self.contextified(object);
        let name = match object.get_inner_expression() {
            Expression::Identifier(id) => Some(id.name.as_str()),
            _ => None,
        };
        let members = match (object.get_inner_expression(), name) {
            (Expression::ObjectExpression(object), _) => sandbox(object),
            (_, Some(name)) => self.sandboxes.get(name)?.clone(),
            _ => return None,
        };
        // Its places are those of the string in the file: what is kept by place stays apart.
        let text = format!("{}{code}", " ".repeat(at as usize));
        let allocator = Allocator::default();
        let kind = source_type(SourceKind::Js, PackageType::CommonJs);
        let parsed = Parser::new(&allocator, &text, kind)
            .with_options(parse_options())
            .parse();
        if parsed.fatal_error {
            return None;
        }

        let mut inner = Env::new(env.function.clone());
        inner.owner.clone_from(&env.owner);
        inner.auth = env.auth;
        inner.def_scope = env.def_scope;
        inner.own_params.clone_from(&env.own_params);
        inner.params.clone_from(&env.params);
        let fields = match object.get_inner_expression() {
            Expression::ObjectExpression(object) => self.literal_fields(object, env),
            _ => name
                .and_then(|name| env.fields.get(name))
                .cloned()
                .unwrap_or_default(),
        };
        let (mut modules, mut relative) = (BTreeMap::new(), BTreeMap::new());
        let mut flag_sets = BTreeMap::new();
        // Those written into the object later (`box.data = data`) are here too.
        inner.vars.extend(fields);
        for (member, variable) in &members {
            let Some(variable) = variable else { continue };
            if let Some(imported) = self.modules.get(variable) {
                modules.insert(member.clone(), imported.clone());
            }
            if let Some(target) = self.relative.get(variable) {
                relative.insert(member.clone(), target.clone());
            }
            if let Some(flags) = self.flag_sets.get(variable) {
                flag_sets.insert(member.clone(), flags.clone());
            }
            if env.whole.contains(variable) {
                inner.whole.insert(member.clone());
            }
            if let Some(fields) = env.fields.get(variable) {
                inner.fields.insert(member.clone(), fields.clone());
            }
            if let Some(class) = env.instances.get(variable) {
                inner.instances.insert(member.clone(), class.clone());
            }
        }
        std::mem::swap(&mut self.modules, &mut modules);
        std::mem::swap(&mut self.relative, &mut relative);
        std::mem::swap(&mut self.flag_sets, &mut flag_sets);
        self.script_call = call
            .arguments
            .first()
            .map(|first| (call.span, first.span()));
        let value = match parsed.program.body.split_last() {
            Some((Statement::ExpressionStatement(last), before)) => {
                self.statements(before, &mut inner);
                self.expr(&last.expression, &mut inner)
            }
            _ => {
                self.statements(&parsed.program.body, &mut inner);
                None
            }
        };
        self.script_call = None;
        self.modules = modules;
        self.relative = relative;
        self.flag_sets = flag_sets;
        value.map(|origin| origin.step(call.span.start, "through the code that it runs".to_owned()))
    }
}

/// The text of a string that is code, and where it starts in the file.
fn code_text(expr: &Expression<'_>) -> Option<(String, u32)> {
    let text = match expr.get_inner_expression() {
        Expression::StringLiteral(literal) => literal.value.as_str()?.to_owned(),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
            t.quasis.first()?.value.cooked?.as_str()?.to_owned()
        }
        _ => return None,
    };
    (text.len() <= LONGEST_SCRIPT).then(|| (text, expr.span().start + 1))
}

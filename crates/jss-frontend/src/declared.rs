//! `celebrate({ body: Joi.object({ title: Joi.string() }) })` answers 400 to a field that the
//! schema does not declare. The handler behind it may then write `req.body` whole: it holds nothing
//! but what the schema lists. A listed field may still be one that the client should not set, and
//! the names of those are without end (`vip`, `rank`, `salary`, `company`). So the finding goes
//! only where every field is text under the name of something that a client writes in its own
//! words, such as a title or a note. Any other name or kind of value keeps it.

use std::collections::{BTreeMap, BTreeSet};

use oxc_ast::ast::{
    Argument, BindingPattern, CallExpression, Declaration, Expression, ObjectExpression,
    ObjectPropertyKind, PropertyKey, Statement,
};

use crate::scan::ScanReport;

/// The parts of a request that a schema closes: `body`, `query`.
pub(crate) type Parts = BTreeSet<&'static str>;

/// What `celebrate(..)` is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Schema {
    Written(Parts),
    Named(String),
}

/// A constant of a file, or what stands right in front of a route's handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    /// `{ body: Joi.object({ .. }) }`.
    Schema(Parts),
    /// `celebrate(schema)`.
    Middleware(Schema),
    /// One of those, by its name here: `checkNote`, `checks.note`.
    Named(String),
}

/// What one file says about the checks of its routes.
#[derive(Debug, Clone, Default)]
pub(crate) struct Checks {
    pub(crate) defined: BTreeMap<String, Value>,
    /// By the line and method of the registration; `None` where two of them share these.
    pub(crate) routes: BTreeMap<(u32, String), Option<Value>>,
}

/// The names under which a file has the two libraries.
#[derive(Debug, Clone, Default)]
pub(crate) struct Libraries {
    celebrate: BTreeSet<String>,
    joi: BTreeSet<String>,
    segments: BTreeSet<String>,
}

/// What an object schema may be told that lets no further field in.
const OF_AN_OBJECT: &[&str] = &[
    "required",
    "optional",
    "min",
    "max",
    "length",
    "and",
    "or",
    "xor",
    "oxor",
    "nand",
    "with",
    "without",
    "messages",
    "message",
    "label",
    "description",
];

/// What a string may be told that leaves it a string.
const OF_A_TEXT: &[&str] = &[
    "required",
    "optional",
    "allow",
    "valid",
    "default",
    "empty",
    "min",
    "max",
    "length",
    "trim",
    "lowercase",
    "uppercase",
    "email",
    "uri",
    "guid",
    "uuid",
    "hex",
    "alphanum",
    "token",
    "isoDate",
    "pattern",
    "regex",
    "messages",
    "message",
    "label",
    "description",
];

/// What a list may be told besides what its items are.
const OF_A_LIST: &[&str] = &[
    "required",
    "optional",
    "default",
    "unique",
    "min",
    "max",
    "length",
    "messages",
    "message",
    "label",
    "description",
];

/// Names of what a client writes in its own words: these grant nothing and say nothing of whose a
/// record is. A name that is missing here costs no more than a finding that stays.
const PROSE: &[&str] = &[
    "title",
    "subtitle",
    "content",
    "text",
    "body",
    "description",
    "summary",
    "excerpt",
    "message",
    "comment",
    "caption",
    "note",
    "notes",
    "bio",
    "tag",
    "tags",
];

impl Libraries {
    pub(crate) fn of(statements: &[Statement<'_>]) -> Self {
        let mut libraries = Self::default();
        for binding in crate::modules::of_statements(statements) {
            let names = match (binding.module.as_str(), binding.export.as_deref()) {
                ("celebrate", Some("celebrate")) => &mut libraries.celebrate,
                ("celebrate", Some("Segments")) => &mut libraries.segments,
                ("celebrate", Some("Joi")) | ("joi" | "@hapi/joi", None | Some("default")) => {
                    &mut libraries.joi
                }
                _ => continue,
            };
            names.insert(binding.local);
        }
        libraries
    }

    /// The file's constants that are a schema or a middleware made of one.
    pub(crate) fn defined(&self, statements: &[Statement<'_>]) -> BTreeMap<String, Value> {
        let mut defined = BTreeMap::new();
        if self.celebrate.is_empty() && self.joi.is_empty() {
            return defined;
        }
        for statement in statements {
            let declaration = match statement {
                Statement::VariableDeclaration(declaration) => declaration,
                Statement::ExportDeclaration(export) => match &export.declaration {
                    Declaration::VariableDeclaration(declaration) => declaration,
                    _ => continue,
                },
                _ => continue,
            };
            for declarator in &declaration.declarations {
                let (BindingPattern::BindingIdentifier(name), Some(init)) =
                    (&declarator.id, &declarator.init)
                else {
                    continue;
                };
                let value = match init.get_inner_expression() {
                    Expression::ObjectExpression(object) => Some(Value::Schema(self.parts(object))),
                    Expression::CallExpression(call) => self.middleware(call),
                    _ => None,
                };
                if let Some(value) = value {
                    defined.insert(name.name.as_str().to_owned(), value);
                }
            }
        }
        defined
    }

    /// The argument of a registration that stands right in front of the handler.
    pub(crate) fn ahead(&self, expression: &Expression<'_>) -> Option<Value> {
        match expression.get_inner_expression() {
            Expression::CallExpression(call) => self.middleware(call),
            expression => name_of(expression).map(Value::Named),
        }
    }

    fn middleware(&self, call: &CallExpression<'_>) -> Option<Value> {
        let Expression::Identifier(callee) = &call.callee else {
            return None;
        };
        if !self.celebrate.contains(callee.name.as_str()) {
            return None;
        }
        let mut arguments = call.arguments.iter().map(Argument::as_expression);
        let schema = arguments.next()??.get_inner_expression();
        if !arguments.all(|options| options.is_some_and(refuses_unknown)) {
            return None;
        }
        let schema = match schema {
            Expression::ObjectExpression(object) => Schema::Written(self.parts(object)),
            schema => Schema::Named(name_of(schema)?),
        };
        Some(Value::Middleware(schema))
    }

    /// The parts that `{ body: .., [Segments.QUERY]: .. }` closes.
    fn parts(&self, schema: &ObjectExpression<'_>) -> Parts {
        let mut parts = Parts::new();
        for property in &schema.properties {
            // What is spread into the schema may replace any part of it.
            let ObjectPropertyKind::ObjectProperty(property) = property else {
                return Parts::new();
            };
            let segment = match &property.key {
                PropertyKey::StaticMemberExpression(member) => matches!(
                    &member.object,
                    Expression::Identifier(object) if self.segments.contains(object.name.as_str())
                )
                .then(|| member.property.name.as_str().to_ascii_lowercase()),
                key => key
                    .static_name()
                    .and_then(|name| name.as_str().map(str::to_owned)),
            };
            let part = match segment.as_deref() {
                Some("body") => "body",
                Some("query") => "query",
                _ => continue,
            };
            let closed = match property.value.get_inner_expression() {
                // celebrate makes an object schema of a plain object.
                Expression::ObjectExpression(keys) => self.only_prose(keys),
                Expression::CallExpression(call) => self.object_chain(call) == Some(true),
                _ => false,
            };
            if closed {
                parts.insert(part);
            }
        }
        parts
    }

    /// Whether every key of `keys` can be seen, is a name of [`PROSE`] and holds text or a list
    /// of texts. A flag, a number, further fields or a rule written elsewhere are not that.
    fn only_prose(&self, keys: &ObjectExpression<'_>) -> bool {
        keys.properties.iter().all(|property| {
            let ObjectPropertyKind::ObjectProperty(property) = property else {
                return false;
            };
            let prose = property.key.static_name().is_some_and(|name| {
                name.as_str()
                    .is_some_and(|name| PROSE.contains(&name.to_ascii_lowercase().as_str()))
            });
            let text = match property.value.get_inner_expression() {
                Expression::CallExpression(call) => {
                    self.is_text(call) || self.list_chain(call) == Some(true)
                }
                _ => false,
            };
            !property.computed && prose && text
        })
    }

    /// `Joi.string().max(80)`.
    fn is_text(&self, call: &CallExpression<'_>) -> bool {
        let Expression::StaticMemberExpression(member) = &call.callee else {
            return false;
        };
        let method = member.property.name.as_str();
        match &member.object {
            Expression::Identifier(joi) => {
                method == "string" && self.joi.contains(joi.name.as_str())
            }
            Expression::CallExpression(before) => {
                OF_A_TEXT.contains(&method) && self.is_text(before)
            }
            _ => false,
        }
    }

    /// `Joi.array().items(Joi.string())`: whether it says that its items are text, or `None` for a
    /// chain that may hold anything.
    fn list_chain(&self, call: &CallExpression<'_>) -> Option<bool> {
        let Expression::StaticMemberExpression(member) = &call.callee else {
            return None;
        };
        let method = member.property.name.as_str();
        match &member.object {
            Expression::Identifier(joi) => {
                (method == "array" && self.joi.contains(joi.name.as_str())).then_some(false)
            }
            Expression::CallExpression(before) => {
                let said = self.list_chain(before)?;
                if method != "items" {
                    return OF_A_LIST.contains(&method).then_some(said);
                }
                let text = |item: &Argument<'_>| {
                    matches!(
                        item.as_expression().map(Expression::get_inner_expression),
                        Some(Expression::CallExpression(item)) if self.is_text(item)
                    )
                };
                (!call.arguments.is_empty() && call.arguments.iter().all(text)).then_some(true)
            }
            _ => None,
        }
    }

    /// `Joi.object({ .. }).min(1)`, `Joi.object().keys({ .. })`: whether the keys are listed, or
    /// `None` for a chain that may take others too.
    fn object_chain(&self, call: &CallExpression<'_>) -> Option<bool> {
        let Expression::StaticMemberExpression(member) = &call.callee else {
            return None;
        };
        let method = member.property.name.as_str();
        let keys = || match call.arguments.first()?.as_expression()? {
            Expression::ObjectExpression(keys) => self.only_prose(keys).then_some(true),
            _ => None,
        };
        match &member.object {
            Expression::Identifier(joi) if self.joi.contains(joi.name.as_str()) => {
                match method == "object" {
                    // `Joi.object()` alone takes any field.
                    true if call.arguments.is_empty() => Some(false),
                    true => keys(),
                    false => None,
                }
            }
            Expression::CallExpression(before) => {
                let listed = self.object_chain(before)?;
                match method {
                    "keys" => keys(),
                    _ => OF_AN_OBJECT.contains(&method).then_some(listed),
                }
            }
            _ => None,
        }
    }
}

/// Options of `celebrate` that are written here and do not let unknown fields through.
fn refuses_unknown(options: &Expression<'_>) -> bool {
    let Expression::ObjectExpression(options) = options.get_inner_expression() else {
        return false;
    };
    options.properties.iter().all(|property| {
        matches!(property, ObjectPropertyKind::ObjectProperty(property)
        if property.key.static_name().is_some_and(|name| {
            name.as_str().is_some_and(|name| name != "allowUnknown")
        }))
    })
}

fn name_of(expression: &Expression<'_>) -> Option<String> {
    match expression {
        Expression::Identifier(name) => Some(name.name.as_str().to_owned()),
        Expression::StaticMemberExpression(member) => match &member.object {
            Expression::Identifier(object) => {
                Some(format!("{}.{}", object.name, member.property.name))
            }
            _ => None,
        },
        _ => None,
    }
}

/// The parts that the check in front of a route's handler closes, by the file, line and method of
/// the registration.
pub(crate) fn closed(reports: &[ScanReport]) -> BTreeMap<(String, u32, String), Parts> {
    let by_file: BTreeMap<&str, &ScanReport> = reports
        .iter()
        .map(|report| (report.rel_path.as_str(), report))
        .collect();
    let mut closed = BTreeMap::new();
    for report in reports {
        let file = report.rel_path.as_str();
        for ((line, method), ahead) in &report.checks.routes {
            let Some(mut parts) = ahead
                .as_ref()
                .and_then(|ahead| behind(&by_file, file, ahead))
            else {
                continue;
            };
            // celebrate reads no body of a `GET`, and a client can send one all the same.
            if !matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                parts.remove("body");
            }
            if !parts.is_empty() {
                closed.insert((file.to_owned(), *line, method.clone()), parts);
            }
        }
    }
    closed
}

/// What the middleware `ahead`, written in `file`, closes.
fn behind(by_file: &BTreeMap<&str, &ScanReport>, file: &str, ahead: &Value) -> Option<Parts> {
    let (file, schema) = match ahead {
        Value::Middleware(schema) => (file, schema),
        Value::Named(name) => match defined(by_file, file, name)? {
            (file, Value::Middleware(schema)) => (file, schema),
            _ => return None,
        },
        Value::Schema(_) => return None,
    };
    match schema {
        Schema::Written(parts) => Some(parts.clone()),
        Schema::Named(name) => match defined(by_file, file, name)? {
            (_, Value::Schema(parts)) => Some(parts.clone()),
            _ => None,
        },
    }
}

/// The constant that `name` stands for in `file`, its own or an imported one, with its file.
fn defined<'a>(
    by_file: &BTreeMap<&str, &'a ScanReport>,
    file: &str,
    name: &str,
) -> Option<(&'a str, &'a Value)> {
    let report = *by_file.get(file)?;
    if let Some(value) = report.checks.defined.get(name) {
        return Some((&report.rel_path, value));
    }
    let (first, member) = match name.split_once('.') {
        Some((first, member)) => (first, Some(member)),
        None => (name, None),
    };
    let import = report.module.imports.iter().find(|i| i.local == first)?;
    let export = match (import.export.as_deref(), member) {
        (Some(export), None) => export,
        (None, Some(member)) => member,
        (None, None) => "default",
        _ => return None,
    };
    let other = *by_file.get(import.resolved.as_deref()?)?;
    let local = other.module.exports.get(export);
    let value = other
        .checks
        .defined
        .get(local.map_or(export, String::as_str))?;
    Some((&other.rel_path, value))
}

#[cfg(test)]
mod tests {
    use jss_core::VulnClass;

    /// The routes, by line of `routes.js`, whose whole body is still reported as written.
    fn reported(schemas: &str, routes: &str) -> Vec<u32> {
        let files = [
            (
                "package.json",
                r#"{"dependencies":{"express":"4","mongoose":"8","celebrate":"15"}}"#.to_owned(),
            ),
            (
                "schemas.js",
                format!(
                    "import {{ celebrate, Joi, Segments }} from 'celebrate';\n\
                     export const book = {schemas};\n\
                     export const checkBook = celebrate(book);\n"
                ),
            ),
            (
                "routes.js",
                format!(
                    "import express from 'express';\n\
                     import {{ celebrate, Joi, Segments }} from 'celebrate';\n\
                     import {{ book, checkBook }} from './schemas.js';\n\
                     import {{ addBook }} from './books.js';\n\
                     export const router = express.Router();\n\
                     {routes}\n"
                ),
            ),
            (
                "books.js",
                "import mongoose from 'mongoose';\n\
                 const Book = mongoose.model('Book', new mongoose.Schema({ title: String }));\n\
                 export const addBook = async (req, res) => {\n\
                   res.json(await Book.create({ ...req.body, by: req.user.id }));\n\
                 };\n"
                    .to_owned(),
            ),
        ];
        let dir = tempfile::tempdir().unwrap();
        for (file, text) in files {
            std::fs::write(dir.path().join(file), text).unwrap();
        }
        let found = jss_core::discover(dir.path(), &jss_core::DiscoverOptions::default()).unwrap();
        let pool = crate::ParsePool::new(None).unwrap();
        let mut reports = pool.scan(&found.files, jss_core::ClassSet::default());
        crate::attach_entries(&found.root, &mut reports);
        reports
            .into_iter()
            .flat_map(|report| report.findings)
            .filter(|finding| finding.class == VulnClass::MassAssignment)
            .map(|finding| finding.entry_at.map_or(0, |at| at.line))
            .collect()
    }

    const CLOSED: &str = "{ body: Joi.object({ title: Joi.string().required() }) }";

    #[test]
    fn a_body_that_a_schema_closes_is_no_mass_assignment() {
        for route in [
            "router.post('/books', celebrate(book), addBook);",
            "router.post('/books', checkBook, addBook);",
            "router.route('/books').post(celebrate(book, { abortEarly: false }), addBook);",
            "router.post('/books', celebrate({ [Segments.BODY]: { title: Joi.string() } }), addBook);",
        ] {
            assert_eq!(reported(CLOSED, route), Vec::<u32>::new(), "{route}");
        }
        for schema in [
            "{ [Segments.BODY]: Joi.object().keys({ title: Joi.string() }).min(1) }",
            "{ body: Joi.object({ title: Joi.string().valid(...titles).allow('').optional() }) }",
            "{ body: Joi.object({ tags: Joi.array().items(Joi.string().max(9)).max(3) }) }",
        ] {
            let route = "router.put('/books', checkBook, addBook);";
            assert!(reported(schema, route).is_empty(), "{schema}");
        }
    }

    #[test]
    fn a_field_that_may_grant_or_hold_anything_leaves_the_finding() {
        let route = "router.post('/books', celebrate(book), addBook);";
        // Text, but not a name of what a client writes in its own words.
        for name in [
            "role",
            "isModerator",
            "isRoot",
            "vip",
            "rank",
            "salary",
            "account",
            "company",
            "authorId",
            "tenant_id",
        ] {
            let schema = format!("{{ body: Joi.object({{ {name}: Joi.string() }}) }}");
            assert_eq!(reported(&schema, route).len(), 1, "{name}");
        }
        for value in [
            "Joi.boolean()",
            "Joi.number()",
            "Joi.any()",
            "Joi.object()",
            "Joi.object({ title: Joi.string() })",
            "{ title: Joi.string() }",
            "Joi.array()",
            "Joi.array().items(Joi.object())",
            "Joi.alternatives(Joi.string(), Joi.object())",
            "Joi.string().custom(parse)",
            "writtenElsewhere",
        ] {
            let schema = format!("{{ body: Joi.object({{ title: {value} }}) }}");
            assert_eq!(reported(&schema, route).len(), 1, "{value}");
        }
    }

    #[test]
    fn a_schema_that_takes_more_leaves_the_finding() {
        let route = "router.post('/books', celebrate(book), addBook);";
        for schema in [
            "{ body: Joi.object({ title: Joi.string() }).unknown() }",
            "{ body: Joi.object() }",
            "{ body: Joi.object({ title: Joi.string(), isAdmin: Joi.boolean() }) }",
            "{ body: Joi.object({ ...fields }) }",
            "{ query: Joi.object({ title: Joi.string() }) }",
        ] {
            assert_eq!(reported(schema, route).len(), 1, "{schema}");
        }
        for route in [
            "router.post('/books', celebrate(book, { allowUnknown: true }), addBook);",
            "router.post('/books', addBook);",
            // celebrate does not look at the body of a `GET`.
            "router.get('/books', celebrate(book), addBook);",
        ] {
            assert_eq!(reported(CLOSED, route).len(), 1, "{route}");
        }
        // The same handler behind no check: that is the route to report.
        let both = "router.post('/books', checkBook, addBook);\nrouter.post('/raw', addBook);";
        assert_eq!(reported(CLOSED, both), [7]);
    }
}

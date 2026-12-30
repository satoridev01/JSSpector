//! The objects that a library gives out (see [`models::Pack::objects`]): the page of a headless browser.
//! They are followed like the instances of our own classes, through variables, fields and what
//! functions return, as a [`ClassRef`] that names a kind in place of a class.

use super::*;
use models::ObjectSpec;
use oxc_ast::ast::{NewExpression, TSType, TSTypeName};

/// The file of a [`ClassRef`] that is no class of ours but a kind of library object.
pub(super) const LIBRARY: &str = "<library>";
/// Ends the kind of a list of them.
const LIST: &str = "[]";

/// What a sink in a function needs from its caller: an object of this kind as a parameter, or as a field
/// of one (`open({ page, url })`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnObject {
    pub param: usize,
    pub field: Option<String>,
    pub kind: &'static str,
}

/// Whether a value is an object of a library.
pub(super) enum Held {
    Yes,
    /// When the caller of this function hands one in: where its origin is (see
    /// [`Walker::param_owner`]), and as what.
    Given(u32, OnObject),
    No,
}

/// Whether `class` is a kind of library object.
pub(crate) fn is_library(class: &ClassRef) -> bool {
    class.0 == LIBRARY
}

fn library(kind: &str) -> ClassRef {
    (LIBRARY.to_owned(), kind.to_owned())
}

impl Walker<'_> {
    /// Whether this file's project has the library that `spec` is from, or this file loads it. Without
    /// a manifest nothing is held back.
    fn has_library(&self, spec: &ObjectSpec) -> bool {
        let of_it = |package: &String| {
            has(&spec.packages, package) || m().module_family(package) == Some(spec.module.as_str())
        };
        self.linking
            .packages
            .is_none_or(|packages| packages.iter().any(of_it))
            || self.modules.values().any(|it| it.family == spec.module)
    }

    /// What a call makes, by the name of its method: `browser.newPage()`, `(await browser.pages())[0]`.
    pub(super) fn made_by_library(&self, call: &CallExpression<'_>) -> Option<ClassRef> {
        let member = call.callee.get_inner_expression().as_member_expression()?;
        let method = member.static_property_name()?;
        let method = method.as_str()?;
        // A function of another file of ours is known by what it returns.
        if let Expression::Identifier(object) = member.object().get_inner_expression()
            && self.own_function_followed(object.name.as_str(), method)
        {
            return None;
        }
        let mut objects = m().objects.iter().filter(|spec| self.has_library(spec));
        objects.find_map(|spec| {
            if has(&spec.made_by, method) {
                return Some(library(&spec.kind));
            }
            has(&spec.listed_by, method).then(|| library(&format!("{}{LIST}", spec.kind)))
        })
    }

    /// What `new` makes of a class of a library: `new Datastore({ filename })`,
    /// `new MarsDB.Collection('orders')`.
    pub(super) fn made_new_by_library(&self, new: &NewExpression<'_>) -> Option<ClassRef> {
        let name = match new.callee.get_inner_expression() {
            Expression::Identifier(id) if self.known_class(id.name.as_str()).is_none() => {
                id.name.as_str()
            }
            Expression::StaticMemberExpression(member) => member.property.name.as_str(),
            _ => return None,
        };
        let mut objects = m().objects.iter();
        let spec = objects.find(|it| has(&it.classes, name) && self.has_library(it))?;
        Some(library(&spec.kind))
    }

    /// Notes that this file exports `value` as `export`, when it is a library object
    /// (`export const orders = new Collection('orders')`), for the files that import it.
    pub(super) fn note_exported(&mut self, export: &str, value: &Expression<'_>, env: &Env) {
        if self.summarize || env.function != "<module>" {
            return;
        }
        if let [class] = self.value_refs(value, env).as_slice()
            && is_library(class)
        {
            let name = exported(self.linking.file, export);
            self.facts.properties.push((name, class.clone()));
        }
    }

    /// The library object that `export` of the module `spec` of ours is.
    pub(super) fn imported_object(&self, spec: &str, export: &str) -> Option<ClassRef> {
        let file = self.linking.resolve(spec)?;
        let (file, name) = self
            .exported_function_in(&file, export)
            .unwrap_or_else(|| (file, export.to_owned()));
        let known = self.linking.properties.get(&exported(&file, &name))?;
        is_library(known).then(|| known.clone())
    }

    /// An element of a list of library objects: `pages[0]`, `const [page] = await browser.pages()`.
    pub(super) fn elements(classes: &[ClassRef]) -> Vec<ClassRef> {
        let of_lists = classes.iter().filter(|class| is_library(class));
        let of_lists = of_lists.filter_map(|(_, kind)| kind.strip_suffix(LIST));
        of_lists.map(library).collect()
    }

    /// The library object that a type of one of its modules names: `Page` of
    /// `import type { Page } from 'playwright'`.
    pub(super) fn library_type(&self, name: &str) -> Option<ClassRef> {
        let imported = self.modules.get(name)?;
        let export = imported.export.as_deref()?;
        library_export(imported.family, export)
    }

    /// The library object that a type annotation names: `Page`, `Page | null`, `puppeteer.Page`,
    /// `import('playwright').Page`.
    pub(super) fn library_annotation(
        &self,
        annotation: Option<&oxc_ast::ast::TSTypeAnnotation<'_>>,
    ) -> Option<ClassRef> {
        self.library_in(&annotation?.type_annotation)
    }

    pub(super) fn library_in(&self, written: &TSType<'_>) -> Option<ClassRef> {
        match written {
            TSType::TSUnionType(union) => union.types.iter().find_map(|it| self.library_in(it)),
            TSType::TSParenthesizedType(inner) => self.library_in(&inner.type_annotation),
            TSType::TSTypeReference(reference) => match &reference.type_name {
                TSTypeName::IdentifierReference(name) => self.library_type(name.name.as_str()),
                TSTypeName::QualifiedName(name) => {
                    let TSTypeName::IdentifierReference(module) = &name.left else {
                        return None;
                    };
                    let imported = self.modules.get(module.name.as_str())?;
                    library_export(imported.family, name.right.name.as_str())
                }
                TSTypeName::ThisExpression(_) => None,
            },
            TSType::TSImportType(import) => {
                let family = m().module_family(import.source.value.as_str()?)?;
                let Some(oxc_ast::ast::TSImportTypeQualifier::Identifier(name)) = &import.qualifier
                else {
                    return None;
                };
                library_export(family, name.name.as_str())
            }
            _ => None,
        }
    }

    /// Whether the file calls a method on `value` that only an object of `spec` has: `page.screenshot()`
    /// beside `page.goto(url)`.
    fn is_shown(&self, value: &Expression<'_>, method: &str, spec: &ObjectSpec) -> bool {
        let name = match value.get_inner_expression() {
            Expression::StaticMemberExpression(member)
                if matches!(member.object, Expression::ThisExpression(_)) =>
            {
                format!("this.{}", member.property.name.as_str())
            }
            other => match guards::path_key(other) {
                Some(key) => key,
                None => return false,
            },
        };
        if !self.has_library(spec) {
            return false;
        }
        let part_of_a_name = |ch: char| ch.is_alphanumeric() || matches!(ch, '_' | '$' | '.');
        self.source.match_indices(&name).any(|(at, _)| {
            let before = self.source[..at].chars().next_back();
            let after = self.source[at + name.len()..].trim_start();
            let called = after
                .strip_prefix("?.")
                .or_else(|| after.strip_prefix('.'))
                .and_then(|member| member.split_once('('))
                .map(|(called, _)| called.trim_end());
            before.is_none_or(|ch| !part_of_a_name(ch))
                && called.is_some_and(|called| called != method && has(&spec.shown_by, called))
        })
    }

    /// Whether our code has this class. A type that one of our files hands on from the library
    /// (`export type { Page } from 'playwright'`) has no method there.
    fn is_class_of_ours(&self, (file, name): &ClassRef) -> bool {
        if file == self.linking.file {
            return self.declared_classes.contains(name);
        }
        let methods = format!("{name}.");
        let mut functions = self.external.range(methods.clone()..);
        functions
            .next()
            .is_some_and(|(function, _)| function.starts_with(&methods))
    }

    /// Whether `value`, on which `method` is called, is an object of `spec`. `taint` is what it carries:
    /// while a function is summarized, one of its parameters.
    fn held(
        &self,
        value: &Expression<'_>,
        taint: Option<&Origin>,
        method: &str,
        spec: &'static ObjectSpec,
        env: &Env,
    ) -> Held {
        let known = self.value_refs(value, env);
        if known.contains(&library(&spec.kind)) {
            return Held::Yes;
        }
        if known.iter().any(|class| self.is_class_of_ours(class)) {
            return Held::No;
        }
        if self.is_shown(value, method, spec) {
            return Held::Yes;
        }
        match taint {
            Some(origin) if self.summarize && !origin.built && origin.also.is_empty() => {
                let Some(param) = origin.param else {
                    return Held::No;
                };
                let at = origin.span.start;
                let needs = OnObject {
                    param,
                    field: self.field_of.get(&at).cloned(),
                    kind: spec.kind.as_str(),
                };
                Held::Given(at, needs)
            }
            _ => Held::No,
        }
    }

    /// The sink that a method is on the object it is called on, when that is one of a library:
    /// `page.goto(url)`, never `router.goto(url)`.
    pub(super) fn object_sink(
        &self,
        call: &CallExpression<'_>,
        method: &str,
        receiver: Option<&Origin>,
        env: &Env,
    ) -> Option<(&'static models::Sink, Held)> {
        let member = call.callee.get_inner_expression().as_member_expression()?;
        let sinks = m().object_sinks(method);
        let is_checked = !sinks.is_empty()
            && (guards::path_key(member.object()).is_some_and(|key| env.checked.contains(&key))
                || self.is_made_of_checked(member.object(), env));
        if is_checked {
            return None;
        }
        sinks.iter().find_map(|(kind, sink)| {
            let spec = m().object(kind)?;
            match self.held(member.object(), receiver, method, spec, env) {
                Held::No => None,
                held => Some((sink, held)),
            }
        })
    }

    /// Notes that the program checks what an object asks for:
    /// `page.on('request', (request) => isSafe(request) ? request.continue() : request.abort())`.
    pub(super) fn note_checked(&self, callee: &Callee, call: &CallExpression<'_>, env: &mut Env) {
        let Callee::Method {
            object: Some(object),
            method,
        } = callee
        else {
            return;
        };
        let mut checks = m().objects.iter().filter_map(|it| it.checked_by.as_ref());
        let is_checked = checks.any(|check| {
            let handler = call.arguments.last().filter(|_| call.arguments.len() > 1);
            has(&check.listeners, method)
                && handler.is_some_and(|handler| {
                    refuses_by_address(handler.span().source_text(self.source), check)
                })
        });
        if is_checked {
            env.checked.insert(object.clone());
        }
    }

    /// Whether `expr` makes an object of something whose requests are checked: `await context.newPage()`.
    pub(super) fn is_made_of_checked(&self, expr: &Expression<'_>, env: &Env) -> bool {
        let call = match expr.get_inner_expression() {
            Expression::AwaitExpression(waited) => waited.argument.get_inner_expression(),
            other => other,
        };
        let Expression::CallExpression(call) = call else {
            return false;
        };
        let member = call.callee.get_inner_expression().as_member_expression();
        member.is_some_and(|member| {
            guards::path_key(member.object()).is_some_and(|key| env.checked.contains(&key))
                && self.made_by_library(call).is_some()
        })
    }

    /// Whether a call hands a function the object that its sink needs. Inside a function that is
    /// summarized itself, its own caller may have to.
    pub(super) fn hands_over(
        &mut self,
        needs: &OnObject,
        arguments: Option<&[Argument<'_>]>,
        taints: &[Option<Origin>],
        env: &Env,
    ) -> Held {
        let argument = arguments.and_then(|all| all.get(needs.param));
        let (Some(argument), Some(spec)) = (
            argument.and_then(Argument::as_expression),
            m().object(needs.kind),
        ) else {
            return Held::No;
        };
        let taint = taints.get(needs.param).cloned().flatten();
        let Some(field) = &needs.field else {
            return self.held(argument, taint.as_ref(), "", spec, env);
        };
        if let Expression::ObjectExpression(_) = argument.get_inner_expression() {
            let Some(value) = object_prop(argument, &[field.as_str()]) else {
                return Held::No;
            };
            let taint = self.expr(value, &mut env.clone());
            return self.held(value, taint.as_ref(), "", spec, env);
        }
        // `open(options)`, whose own caller wrote `{ page, url }`.
        match taint {
            Some(origin) if self.summarize && !self.field_of.contains_key(&origin.span.start) => {
                origin.param.map_or(Held::No, |param| {
                    let needs = OnObject {
                        param,
                        ..needs.clone()
                    };
                    Held::Given(origin.span.start, needs)
                })
            }
            _ => Held::No,
        }
    }

    /// Types the names that a pattern takes out of a list of library objects:
    /// `const [page] = await browser.pages()`.
    pub(super) fn type_elements(
        &self,
        pattern: &BindingPattern<'_>,
        init: &Expression<'_>,
        env: &mut Env,
    ) {
        let BindingPattern::ArrayPattern(array) = pattern else {
            return;
        };
        let elements = Self::elements(&self.value_refs(init, env));
        for element in array.elements.iter().flatten() {
            if let BindingPattern::BindingIdentifier(id) = element {
                if elements.is_empty() {
                    env.remote.remove(id.name.as_str());
                } else {
                    env.remote
                        .insert(id.name.as_str().to_owned(), elements.clone());
                }
            }
        }
    }
}

/// Whether a handler for requests, by its text, refuses some for where they go: it calls a check that is
/// named like one (`isPrivate(url)`), or compares a part of the address (`url.origin !== origin`).
fn refuses_by_address(handler: &str, check: &models::CheckedBy) -> bool {
    if !handler.contains(&format!(".{}(", check.refusal)) {
        return false;
    }
    let part_of_a_name = |ch: char| ch.is_alphanumeric() || matches!(ch, '_' | '$');
    let mut calls = handler.match_indices('(').map(|(at, _)| {
        let name = handler[..at].rsplit(|ch| !part_of_a_name(ch)).next();
        let given = handler[at + 1..].split(')').next();
        (
            name.unwrap_or_default().to_lowercase(),
            given.unwrap_or_default(),
        )
    });
    let is_check = |(name, given): (String, &str)| {
        check.words.iter().any(|word| name.contains(word.as_str()))
            && !check
                .not_about
                .iter()
                .any(|other| given.contains(other.as_str()))
    };
    let compares = |part: &String| {
        let part = format!(".{part}");
        handler.match_indices(&part).any(|(at, _)| {
            let after = handler[at + part.len()..].trim_start();
            let before =
                handler[..at].trim_end_matches(|ch: char| part_of_a_name(ch) || ".()".contains(ch));
            let signs = ["===", "!==", "==", "!="];
            signs
                .iter()
                .any(|sign| after.starts_with(sign) || before.trim_end().ends_with(sign))
        })
    };
    calls.any(is_check) || check.parts.iter().any(compares)
}

/// The library object that the type `export` of a module family stands for.
fn library_export(family: &str, export: &str) -> Option<ClassRef> {
    let mut objects = m().objects.iter();
    let spec = objects.find(|it| it.module == family && has(&it.types, export))?;
    Some(library(&spec.kind))
}

/// What the repository's table of properties calls a name at the top of `file`: no property is called so.
fn exported(file: &str, name: &str) -> String {
    format!("{file}#{name}")
}

//! Classes with a template of their own (Angular): what they hold for it, and the tables of the
//! router that show them. What a template does with a value is read in [`crate::components`].

use super::*;
use crate::components::{Component, Page};

/// A value that a class of this file holds under a name its template can use.
#[derive(Debug, Clone)]
pub struct Landed {
    pub class: String,
    /// The field, or the method that returns it.
    pub name: String,
    pub origin: Origin,
}

impl Landed {
    /// Whether the value went through the call of `finding`: the sink, or the helper with the sink.
    pub fn came_through(&self, finding: &RawFinding) -> bool {
        let passed = finding.origin.steps.iter();
        let calls = passed
            .filter(|(_, note)| note.starts_with("passed to"))
            .map(|(at, _)| *at)
            .chain([finding.call.start]);
        let mut calls = calls;
        calls.any(|call| self.origin.steps.iter().any(|(at, _)| *at == call))
    }
}

impl Walker<'_> {
    /// Notes that `class` holds a value of the page's address as `name`.
    #[inline(never)]
    pub(super) fn land(&mut self, class: &str, name: &str, origin: &Origin) {
        if self.summarize
            || self.record_only
            || origin.param.is_some()
            || origin.escaped & class_bit(VulnClass::Xss) != 0
            || !has(&m().page_kinds, origin.kind)
        {
            return;
        }
        self.result.landed.push(Landed {
            class: class.to_owned(),
            name: name.to_owned(),
            origin: origin.clone(),
        });
    }

    /// Notes what the method `name`, walked last, returns.
    pub(super) fn land_returned(&mut self, class: Option<&str>, name: Option<String>) {
        if let (Some(class), Some(name), Some(origin)) =
            (class, name, self.callback_returns.clone())
        {
            self.land(class, &name, &origin);
        }
    }

    /// `@Component({ selector, templateUrl })`, `@Pipe({ name })`
    pub(super) fn note_component(&mut self, class: &Class<'_>) {
        let (Some(spec), Some(id), false) = (&m().components, &class.id, self.summarize) else {
            return;
        };
        for decorator in &class.decorators {
            let Expression::CallExpression(call) = &decorator.expression else {
                continue;
            };
            let Expression::Identifier(name) = &call.callee else {
                continue;
            };
            let pipe = name.name == spec.pipe.as_str();
            if !pipe && name.name != spec.component.as_str() {
                continue;
            }
            let options = call.arguments.first().and_then(Argument::as_expression);
            let text = |key: &str| {
                options
                    .and_then(|options| object_prop(options, &[key]))
                    .and_then(literal_text)
            };
            self.facts.components.push(Component {
                class: id.name.as_str().to_owned(),
                pipe,
                name: text(if pipe { "name" } else { "selector" }),
                template: text("template"),
                template_url: text("templateUrl"),
            });
        }
    }

    /// `{ path: 'search', component: SearchComponent }`: a row in a table of the router.
    #[inline(never)]
    pub(super) fn note_page(&mut self, object: &ObjectExpression<'_>) {
        let Some(spec) = &m().components else { return };
        let inside = |span: &Span| span.start <= object.span.start && object.span.end <= span.end;
        if self.summarize
            || self.facts.page_table.is_some_and(|table| inside(&table))
            || !self.modules.values().any(|i| i.family == spec.router)
        {
            return;
        }
        if self.page(object, "", &[], 0) {
            self.facts.page_table = Some(object.span);
        }
    }

    fn page(
        &mut self,
        object: &ObjectExpression<'_>,
        above: &str,
        guards_above: &[String],
        depth: usize,
    ) -> bool {
        let value = |key: &str| {
            object
                .properties
                .iter()
                .find_map(|property| match property {
                    ObjectPropertyKind::ObjectProperty(p)
                        if prop_name(&p.key).as_deref() == Some(key) =>
                    {
                        Some(&p.value)
                    }
                    _ => None,
                })
        };
        let Some(path) = value("path").and_then(literal_text) else {
            return false;
        };
        let path = match (above, path.as_str()) {
            (above, "") => above.to_owned(),
            ("", path) => path.to_owned(),
            (above, path) => format!("{above}/{path}"),
        };
        let mut guards = guards_above.to_vec();
        if let Some(Expression::ArrayExpression(list)) = value("canActivate") {
            let names = list.elements.iter().filter_map(|e| e.as_expression());
            guards.extend(names.filter_map(callee_name));
        }
        let mut known = false;
        let mut add = |walker: &mut Self, component, file, table| {
            walker.facts.pages.push(Page {
                path: path.clone(),
                component,
                file,
                table,
                guards: guards.clone(),
            });
            known = true;
        };
        if let Some(Expression::Identifier(id)) = value("component") {
            add(self, Some(id.name.as_str().to_owned()), None, false);
        }
        for (key, table) in [("loadComponent", false), ("loadChildren", true)] {
            let Some(loader) = value(key) else { continue };
            // `() => import('./about.component').then((m) => m.AboutComponent)`
            let text = loader.span().source_text(self.source);
            let file = text.split_once("import(").and_then(|(_, rest)| {
                let quote = rest.trim_start().chars().next()?;
                let spec = rest.trim_start().split(quote).nth(1)?;
                self.linking.resolve(spec)
            });
            if file.is_some() {
                let export = text
                    .split_once(".then(")
                    .and_then(|(_, then)| then.rsplit('.').next())
                    .map(|name| name.chars().take_while(|c| c.is_alphanumeric()).collect());
                add(self, export.filter(|_| !table), file, table);
            }
        }
        if let Some(Expression::ArrayExpression(children)) = value("children")
            && depth < 8
        {
            for child in &children.elements {
                if let Some(Expression::ObjectExpression(child)) = child.as_expression() {
                    known |= self.page(child, &path, &guards, depth + 1);
                }
            }
        }
        known
    }

    /// What comes out of `source.pipe(...)` for the `value` of the source.
    #[inline(never)]
    pub(super) fn streamed(
        &mut self,
        call: &CallExpression<'_>,
        mut value: Option<Origin>,
        env: &mut Env,
    ) -> Option<Origin> {
        for argument in &call.arguments {
            self.pending_element = value.clone().map(|value| PendingElement {
                element: Some(value),
                initial: None,
                spec: models::CallbackSpec {
                    element: vec![0],
                    ..Default::default()
                },
                positions: None,
            });
            self.callback_returns = None;
            self.argument(argument, env, Role::Plain);
            self.pending_element = None;
            let returned = self.callback_returns.take();
            let maps = argument.as_expression().is_some_and(|e| {
                matches!(e.get_inner_expression(), Expression::CallExpression(call)
                    if matches!(&call.callee, Expression::Identifier(id) if has(&m().stream_maps, id.name.as_str())))
            });
            if maps {
                value = returned;
            }
        }
        value.map(|o| o.step(call.span.start, "through .pipe()".to_owned()))
    }
}

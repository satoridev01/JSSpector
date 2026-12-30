//! The local names a file binds to modules, read from its syntax tree: what `dnsLookup` is in
//! `import { lookup as dnsLookup } from 'node:dns/promises'`, whatever the spelling.

use std::ffi::OsStr;
use std::path::Path;

use jss_core::{PackageType, SourceKind};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    BindingPattern, Expression, ImportDeclarationSpecifier, ModuleDeclaration, PropertyKey,
    Statement, VariableDeclaration,
};
use oxc_parser::Parser;

use crate::parse::{parse_options, source_type, typed_fallbacks};
use crate::process::{WORKER_STACK_BYTES, parser_stack_bound};

/// One local name bound to a module, or to one export of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleBinding {
    /// The name the file uses: `dnsLookup`, `dns`.
    pub local: String,
    /// The module specifier as written, without a `node:` prefix: `dns/promises`, `dns`.
    pub module: String,
    /// The export the name is bound to (`lookup`, `promises`), or `None` for the module itself (a
    /// default or namespace import, or `require(...)` as a whole). `require('dns').promises`
    /// binds the `promises` export.
    pub export: Option<String>,
}

/// Every top-level module binding of `source`, the file `file`: ES imports, and CommonJS
/// `require` declarations (`const dns = require('dns')`, `const { lookup: find } =
/// require('node:dns')`, `const dns = require('dns').promises`). Empty when the file does not
/// parse, or is too large to parse here. Only top-level declarations are read: a binding inside
/// a function is not seen. The parser recurses once per nesting level, so it runs on a thread
/// whose stack is sized for the input, like every other parse.
pub fn module_bindings(file: &str, source: &str) -> Vec<ModuleBinding> {
    let stack = parser_stack_bound(source.as_bytes());
    if stack > WORKER_STACK_BYTES {
        return Vec::new();
    }
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("jss-module-bindings".to_owned())
            .stack_size(stack)
            .spawn_scoped(scope, || bindings_of(file, source))
            .ok()
            .and_then(|worker| worker.join().ok())
            .unwrap_or_default()
    })
}

fn bindings_of(file: &str, source: &str) -> Vec<ModuleBinding> {
    let kind = Path::new(file)
        .file_name()
        .and_then(|name| SourceKind::from_file_name(name as &OsStr))
        .unwrap_or(SourceKind::Js);
    let mut types = vec![source_type(kind, PackageType::CommonJs)];
    if let Some(typed) = typed_fallbacks(kind, PackageType::CommonJs) {
        types.extend(typed);
    }
    for source_type in types {
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, source, source_type)
            .with_options(parse_options())
            .parse();
        if parsed.fatal_error || !parsed.diagnostics.is_empty() {
            continue;
        }
        return of_statements(&parsed.program.body);
    }
    Vec::new()
}

/// The top-level module bindings of a parsed program.
pub(crate) fn of_statements(statements: &[Statement<'_>]) -> Vec<ModuleBinding> {
    let mut bindings = Vec::new();
    for statement in statements {
        match statement {
            Statement::VariableDeclaration(declaration) => {
                required(declaration, &mut bindings);
            }
            _ => {
                if let Some(ModuleDeclaration::ImportDeclaration(import)) =
                    statement.as_module_declaration()
                    && let Some(written) = import.source.value.as_str()
                {
                    let module = specifier(written);
                    for item in import.specifiers.iter().flatten() {
                        let (local, export) = match item {
                            ImportDeclarationSpecifier::ImportSpecifier(named) => (
                                named.local.name.as_str(),
                                Some(named.imported.name().as_str().to_owned()),
                            ),
                            ImportDeclarationSpecifier::ImportDefaultSpecifier(default) => {
                                (default.local.name.as_str(), None)
                            }
                            ImportDeclarationSpecifier::ImportNamespaceSpecifier(all) => {
                                (all.local.name.as_str(), None)
                            }
                        };
                        bindings.push(ModuleBinding {
                            local: local.to_owned(),
                            module: module.clone(),
                            export,
                        });
                    }
                }
            }
        }
    }
    bindings
}

fn specifier(written: &str) -> String {
    written.strip_prefix("node:").unwrap_or(written).to_owned()
}

/// The module a `require('m')` or `require('m').member` expression loads, with the member.
fn required_module(expression: &Expression<'_>) -> Option<(String, Option<String>)> {
    match expression {
        Expression::CallExpression(call) => {
            let Expression::Identifier(callee) = &call.callee else {
                return None;
            };
            if callee.name != "require" || call.arguments.len() != 1 {
                return None;
            }
            match call.arguments.first()?.as_expression()? {
                Expression::StringLiteral(literal) => literal
                    .value
                    .as_str()
                    .map(|written| (specifier(written), None)),
                _ => None,
            }
        }
        Expression::StaticMemberExpression(member) => {
            let (module, None) = required_module(&member.object)? else {
                return None;
            };
            Some((module, Some(member.property.name.as_str().to_owned())))
        }
        _ => None,
    }
}

fn required(declaration: &VariableDeclaration<'_>, bindings: &mut Vec<ModuleBinding>) {
    for declarator in &declaration.declarations {
        let Some((module, member)) = declarator.init.as_ref().and_then(required_module) else {
            continue;
        };
        match &declarator.id {
            BindingPattern::BindingIdentifier(name) => bindings.push(ModuleBinding {
                local: name.name.as_str().to_owned(),
                module,
                export: member,
            }),
            // `const { lookup, promises: dnsPromises } = require('dns')`: each property binds an
            // export of the module (of its member, for `require('dns').promises`, which is
            // recorded as the `promises` export's own members being reached through it).
            BindingPattern::ObjectPattern(object) if member.is_none() => {
                for property in &object.properties {
                    let PropertyKey::StaticIdentifier(key) = &property.key else {
                        continue;
                    };
                    let local = match &property.value {
                        BindingPattern::BindingIdentifier(name) => name.name.as_str(),
                        BindingPattern::AssignmentPattern(assigned) => match &assigned.left {
                            BindingPattern::BindingIdentifier(name) => name.name.as_str(),
                            _ => continue,
                        },
                        _ => continue,
                    };
                    bindings.push(ModuleBinding {
                        local: local.to_owned(),
                        module: module.clone(),
                        export: Some(key.name.as_str().to_owned()),
                    });
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(local: &str, module: &str, export: Option<&str>) -> ModuleBinding {
        ModuleBinding {
            local: local.to_owned(),
            module: module.to_owned(),
            export: export.map(str::to_owned),
        }
    }

    #[test]
    fn es_imports_bind_their_local_names() {
        let source = "import { lookup as dnsLookup, promises } from 'node:dns';\n\
                      import * as net from 'node:net';\n\
                      import dns from 'dns/promises';\n\
                      export function f() { return dnsLookup('a') }\n";
        assert_eq!(
            module_bindings("api/_vault.js", source),
            [
                binding("dnsLookup", "dns", Some("lookup")),
                binding("promises", "dns", Some("promises")),
                binding("net", "net", None),
                binding("dns", "dns/promises", None),
            ]
        );
    }

    #[test]
    fn requires_bind_the_module_or_its_members() {
        let source = "const dns = require('dns');\n\
                      const resolver = require('node:dns').promises, other = 1;\n\
                      const { lookup: find, resolve4, promises: p = null } = require('dns');\n\
                      let notModule = require(name);\n";
        assert_eq!(
            module_bindings("server.js", source),
            [
                binding("dns", "dns", None),
                binding("resolver", "dns", Some("promises")),
                binding("find", "dns", Some("lookup")),
                binding("resolve4", "dns", Some("resolve4")),
                binding("p", "dns", Some("promises")),
            ]
        );
    }

    #[test]
    fn typescript_and_unparsable_files() {
        let typed = "import { lookup } from 'dns';\nconst x: number = 1;\n";
        assert_eq!(
            module_bindings("a.ts", typed),
            [binding("lookup", "dns", Some("lookup"))]
        );
        // A `.js` file with type annotations is read through the TypeScript fallback.
        assert_eq!(
            module_bindings("a.js", typed),
            [binding("lookup", "dns", Some("lookup"))]
        );
        assert!(module_bindings("a.js", "const = ;").is_empty());
    }
}

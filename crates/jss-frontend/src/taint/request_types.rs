//! What a type says of a parameter that is called like a request.
//!
//! `req` and `request` are taken for the HTTP request by their name. A client's outgoing request
//! (`send(request: { url: string; timeoutMs: number })`), a job or a message is called the same, and
//! where its type is written down it says so. A handler of a protocol server gets a request of
//! that protocol (`request: CallToolRequest`).

use oxc_ast::ast::{TSSignature, TSType, TSTypeAnnotation, TSTypeName};

use super::*;

/// Prefix of the constants that say what a type of the project is: no request (empty), or one of
/// another kind (`mcp`).
const REQUEST_TYPE: &str = "\u{1}request:";

/// Members that types of an HTTP request have; any other is a sign of something else.
const HTTP_MEMBERS: [&str; 24] = [
    "app",
    "auth",
    "body",
    "cookies",
    "file",
    "files",
    "get",
    "header",
    "headers",
    "hostname",
    "id",
    "ip",
    "log",
    "method",
    "originalUrl",
    "params",
    "path",
    "protocol",
    "query",
    "session",
    "signal",
    "socket",
    "url",
    "user",
];

/// The kind of a request type with these members, `""` for none; `None` where it may be an HTTP one.
fn kind_of_members(members: &[TSSignature<'_>]) -> Option<&'static str> {
    let (mut incoming, mut own, mut address, mut content) = (false, false, false, false);
    for member in members {
        let TSSignature::TSPropertySignature(property) = member else {
            continue;
        };
        let Some(name) = prop_name(&property.key) else {
            continue;
        };
        let annotation = property.type_annotation.as_deref();
        let kind = annotation.map(|annotation| &annotation.type_annotation);
        match (name.as_str(), kind) {
            // `{ params: { name: string; arguments?: ... } }`: a call of the protocol.
            ("params", Some(TSType::TSTypeLiteral(params)))
                if params.members.iter().any(|member| {
                    matches!(member, TSSignature::TSPropertySignature(property)
                        if prop_name(&property.key).as_deref() == Some("arguments"))
                }) =>
            {
                return Some("mcp");
            }
            // What a search looks for.
            ("query", Some(TSType::TSStringKeyword(_))) => own = true,
            ("query" | "cookies" | "originalUrl", _) => incoming = true,
            ("body" | "params", _) => content = true,
            ("url", _) => address = true,
            (name, _) => own |= !HTTP_MEMBERS.contains(&name),
        }
    }
    (!incoming && (own || address || !content)).then_some("")
}

impl Walker<'_> {
    /// Remembers what the type `name` of this file is, for parameters here and in the files that
    /// import it.
    pub(super) fn note_request_type(&mut self, name: &str, kind: &TSType<'_>) {
        let kind = match kind {
            TSType::TSTypeLiteral(literal) => kind_of_members(&literal.members),
            // `z.infer<typeof schema>`
            TSType::TSTypeReference(reference) => match &reference.type_name {
                TSTypeName::QualifiedName(name) if name.right.name == "infer" => Some(""),
                _ => None,
            },
            _ => None,
        };
        self.note_request_kind(name, kind);
    }

    /// The same for `interface Name { ... }`; one that extends another may be anything.
    pub(super) fn note_request_interface(&mut self, i: &oxc_ast::ast::TSInterfaceDeclaration<'_>) {
        let alone = i.extends.is_empty();
        let kind = alone.then(|| kind_of_members(&i.body.body)).flatten();
        self.note_request_kind(i.id.name.as_str(), kind);
    }

    /// The types that a protocol's own package gives: `CallToolRequest`.
    pub(super) fn note_protocol_types(&mut self, import: &oxc_ast::ast::ImportDeclaration<'_>) {
        let from = import.source.value.as_str().unwrap_or_default();
        if !from.starts_with("@modelcontextprotocol/") {
            return;
        }
        for specifier in import.specifiers.iter().flatten() {
            if let oxc_ast::ast::ImportDeclarationSpecifier::ImportSpecifier(s) = specifier
                && s.imported.name().ends_with("Request")
            {
                self.note_request_kind(s.local.name.as_str(), Some("mcp"));
            }
        }
    }

    fn note_request_kind(&mut self, name: &str, kind: Option<&str>) {
        if let Some(kind) = kind {
            self.constants
                .insert(format!("{REQUEST_TYPE}{name}"), kind.to_owned());
        }
    }

    /// What the type of a parameter says: the kind of request it is, `""` for none, and `None` when
    /// it says nothing and the name has to do.
    pub(super) fn declared_request(
        &self,
        annotation: Option<&TSTypeAnnotation<'_>>,
    ) -> Option<&'static str> {
        match &annotation?.type_annotation {
            TSType::TSTypeLiteral(literal) => kind_of_members(&literal.members),
            TSType::TSTypeReference(reference) => {
                let TSTypeName::IdentifierReference(name) = &reference.type_name else {
                    return None;
                };
                let kind = self.linked_constant(name.name.as_str(), REQUEST_TYPE)?;
                Some(if kind == "mcp" { "mcp" } else { "" })
            }
            _ => None,
        }
    }
}

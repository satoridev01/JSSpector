//! Which arguments of a call can be read a second time without the program noticing.
//!
//! The verifier shows its marker the arguments of a dangerous call. It writes them into the source
//! once more, in front of the call, so they run twice: only what has no effect may be read so.

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, BinaryOperator, CallExpression, ChainElement, Expression,
    MemberExpression, ObjectPropertyKind, PropertyKey, UnaryOperator,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use std::ops::Range;

/// A call longer than this is not read: its nesting could need more stack than the caller has.
const LONGEST_CALL: usize = 16 * 1024;

/// What may be done with one argument of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    /// Literals, names, members, text put together, and calls that only turn a value into text.
    Again,
    /// A function: it holds no value of the request.
    Function,
    /// Running it twice could change what the program does.
    Never,
}

/// The arguments of the call that is the whole of `call`, each as its place in the text and what
/// may be done with it. `None` when the text is no plain call.
pub fn call_arguments(call: &str) -> Option<Vec<(Range<usize>, Reading)>> {
    if call.len() > LONGEST_CALL {
        return None;
    }
    let typescript = SourceType::ts().with_module(true);
    [typescript, SourceType::mjs().with_jsx(true)]
        .into_iter()
        .find_map(|source_type| {
            let allocator = Allocator::default();
            let parsed = Parser::new(&allocator, call, source_type).parse_expression();
            let Ok(Expression::CallExpression(call)) = parsed else {
                return None;
            };
            Some(call.arguments.iter().map(argument).collect())
        })
}

fn argument(argument: &Argument<'_>) -> (Range<usize>, Reading) {
    let span = argument.span();
    let reading = match argument.as_expression() {
        Some(Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)) => {
            Reading::Function
        }
        Some(expression) if again(expression) => Reading::Again,
        _ => Reading::Never,
    };
    (span.start as usize..span.end as usize, reading)
}

/// Whether running `expression` a second time gives the same value and changes nothing.
fn again(expression: &Expression<'_>) -> bool {
    match expression {
        Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::StringLiteral(_)
        | Expression::Identifier(_)
        | Expression::ThisExpression(_) => true,
        Expression::TemplateLiteral(it) => it.expressions.iter().all(again),
        Expression::ParenthesizedExpression(it) => again(&it.expression),
        Expression::TSAsExpression(it) => again(&it.expression),
        Expression::TSSatisfiesExpression(it) => again(&it.expression),
        Expression::TSTypeAssertion(it) => again(&it.expression),
        Expression::TSNonNullExpression(it) => again(&it.expression),
        // `a in b` and `a instanceof B` can run a method of the project.
        Expression::BinaryExpression(it) => {
            !matches!(it.operator, BinaryOperator::In | BinaryOperator::Instanceof)
                && again(&it.left)
                && again(&it.right)
        }
        Expression::LogicalExpression(it) => again(&it.left) && again(&it.right),
        Expression::ConditionalExpression(it) => {
            again(&it.test) && again(&it.consequent) && again(&it.alternate)
        }
        Expression::UnaryExpression(it) => {
            it.operator != UnaryOperator::Delete && again(&it.argument)
        }
        // `...items` in an array would use up an iterator that can be read only once.
        Expression::ArrayExpression(it) => it.elements.iter().all(|element| match element {
            ArrayExpressionElement::SpreadElement(_) => false,
            ArrayExpressionElement::Elision(_) => true,
            element => element.as_expression().is_some_and(again),
        }),
        Expression::ObjectExpression(it) => it.properties.iter().all(|property| match property {
            ObjectPropertyKind::SpreadProperty(spread) => again(&spread.argument),
            ObjectPropertyKind::ObjectProperty(property) => {
                !property.method && key(&property.key) && again(&property.value)
            }
        }),
        Expression::CallExpression(call) => turns_into_text(call),
        Expression::ChainExpression(chain) => match &chain.expression {
            ChainElement::CallExpression(call) => turns_into_text(call),
            ChainElement::TSNonNullExpression(it) => again(&it.expression),
            element => element.as_member_expression().is_some_and(member),
        },
        expression => expression.as_member_expression().is_some_and(member),
    }
}

fn key(key: &PropertyKey<'_>) -> bool {
    match key {
        PropertyKey::StaticIdentifier(_) => true,
        PropertyKey::PrivateIdentifier(_) => false,
        key => key.as_expression().is_some_and(again),
    }
}

fn member(member: &MemberExpression<'_>) -> bool {
    match member {
        MemberExpression::ComputedMemberExpression(it) => {
            again(&it.object) && again(&it.expression)
        }
        MemberExpression::StaticMemberExpression(it) => again(&it.object),
        MemberExpression::PrivateFieldExpression(it) => again(&it.object),
    }
}

/// The calls that only make another text or number of what they get.
fn turns_into_text(call: &CallExpression<'_>) -> bool {
    let arguments = &call.arguments;
    if !arguments
        .iter()
        .all(|argument| argument.as_expression().is_some_and(again))
    {
        return false;
    }
    match &call.callee {
        Expression::Identifier(function) => matches!(
            function.name.as_str(),
            "String"
                | "Number"
                | "parseInt"
                | "parseFloat"
                | "encodeURIComponent"
                | "encodeURI"
                | "decodeURIComponent"
        ),
        Expression::StaticMemberExpression(it) => {
            let of = match &it.object {
                Expression::Identifier(object) => object.name.as_str(),
                _ => "",
            };
            let method = it.property.name.as_str();
            if of == "path" || of == "nodePath" {
                return matches!(
                    method,
                    "join" | "resolve" | "normalize" | "basename" | "relative"
                );
            }
            if of == "Number" {
                return matches!(method, "parseInt" | "parseFloat");
            }
            // Other objects have a `join` or a `replace` of their own, which may change them: a
            // query builder's `join('table', …)`, a router's `replace('/path')`. The arguments
            // tell them from the methods of a text.
            let text = |at: usize| {
                arguments.get(at).is_some_and(|argument| {
                    matches!(
                        argument,
                        Argument::StringLiteral(_) | Argument::TemplateLiteral(_)
                    )
                })
            };
            let pattern = |at: usize| {
                text(at) || matches!(arguments.get(at), Some(Argument::RegExpLiteral(_)))
            };
            let separator = || match arguments.first() {
                None => true,
                Some(Argument::StringLiteral(text)) => text.value.as_str().is_some_and(|text| {
                    let word = text.trim().to_ascii_lowercase();
                    matches!(word.as_str(), "and" | "or")
                        || !text.chars().any(char::is_alphanumeric)
                }),
                _ => false,
            };
            let known = match method {
                "trim" | "trimStart" | "trimEnd" | "toLowerCase" | "toUpperCase" => {
                    arguments.is_empty()
                }
                "toString" => arguments.len() < 2,
                "replace" | "replaceAll" => arguments.len() == 2 && pattern(0) && text(1),
                "join" => arguments.len() < 2 && separator(),
                "slice" | "substring" | "substr" => arguments.iter().all(|argument| {
                    argument.as_expression().is_some_and(|argument| {
                        matches!(
                            argument,
                            Expression::NumericLiteral(_) | Expression::UnaryExpression(_)
                        )
                    })
                }),
                _ => false,
            };
            known && again(&it.object)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn readings(call: &str) -> Vec<(&str, Reading)> {
        call_arguments(call)
            .unwrap()
            .into_iter()
            .map(|(place, reading)| (call.get(place).unwrap(), reading))
            .collect()
    }

    #[test]
    fn text_put_together_is_read_again() {
        for argument in [
            "sql",
            "'SELECT 1'",
            "`SELECT ${req.query.id} FROM t`",
            "'a' + req.body['name'] + (page - 1) * 10",
            "req.query?.sort || 'id'",
            "asc ? 'ASC' : 'DESC'",
            "[id, name as string, x!]",
            "{ text: `x ${y}`, values: [id], ...options }",
            "String(req.params.id).trim().toLowerCase()",
            "name.replace(/'/g, \"''\")",
            "fields.join(', ')",
            "where.join(' AND ')",
            "path.join(__dirname, 'files', req.params.name)",
            "encodeURIComponent(name)",
            "parseInt(req.query.page, 10)",
        ] {
            let call = format!("db.query({argument})");
            assert_eq!(readings(&call), [(argument, Reading::Again)], "{argument}");
        }
    }

    #[test]
    fn what_could_change_the_program_is_not_read_again() {
        for argument in [
            "build(req.query)",
            "await load(id)",
            "await sql",
            "count++",
            "last = req.query.id",
            "new Query(x)",
            "qb.join('users', 'a', 'b')",
            "qb.join('users')",
            "router.replace('/x')",
            "name.replace(/x/, m => seen.push(m))",
            "rows.map(String)",
            "[...rows]",
            "...rows",
            "queue.shift()",
            "{ sql: next() }",
            "{ get sql() { return 1 } }",
            "delete a.b",
            "sql`SELECT ${id}`",
            "(a, b)",
        ] {
            let call = format!("db.query({argument})");
            assert_eq!(readings(&call), [(argument, Reading::Never)], "{argument}");
        }
    }

    #[test]
    fn a_callback_is_left_out() {
        assert_eq!(
            readings("db.get(sql, [id], (err, row) => { next(err) })"),
            [
                ("sql", Reading::Again),
                ("[id]", Reading::Again),
                ("(err, row) => { next(err) }", Reading::Function),
            ]
        );
        assert_eq!(
            readings("db.get(sql, function (err) { done(err) })")[1].1,
            Reading::Function
        );
    }

    #[test]
    fn only_a_plain_call_has_arguments() {
        assert_eq!(call_arguments("db?.query(sql)"), None);
        assert_eq!(call_arguments("new Function(code)"), None);
        assert_eq!(call_arguments("el.innerHTML = text"), None);
        assert_eq!(call_arguments("db.query("), None);
        assert_eq!(readings("db.prepare(sql)"), [("sql", Reading::Again)]);
    }
}

//! How a file of the project is written, so that the code which JSSpector adds reads like the rest.

use std::path::Path;

/// One import of a file: the whole statement, the names it binds and the module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Import {
    pub(super) statement: String,
    pub(super) names: Vec<String>,
    pub(super) module: String,
}

/// The imports that start a line, with `import` or `require`.
pub(super) fn imports(source: &str) -> Vec<Import> {
    let mut found = Vec::new();
    let mut at = 0;
    for line in source.split_inclusive('\n') {
        let statement = &source[at..];
        at += line.len();
        let keyword = line.split(' ').next().unwrap_or_default();
        let Some((head, quoted)) = statement.split_once(['\'', '"']) else {
            break;
        };
        let names = match keyword {
            "import" if !head.starts_with("import type ") => head.trim_end().strip_suffix("from"),
            "const" | "let" | "var" => {
                (head.strip_suffix("require(")).and_then(|head| head.trim_end().strip_suffix('='))
            }
            _ => None,
        };
        let Some(names) = names.filter(|names| !names.contains([';', '='])) else {
            continue;
        };
        let module = quoted.split(['\'', '"', '\n']).next().unwrap_or_default();
        let tail = quoted[module.len()..].lines().next().unwrap_or_default();
        let names = names[keyword.len()..].split([',', '{', '}']);
        let names = names.filter_map(|name| name.trim().rsplit([' ', ':']).next());
        found.push(Import {
            names: names
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect(),
            module: module.to_owned(),
            statement: statement[..head.len() + 1 + module.len() + tail.len()].to_owned() + "\n",
        });
    }
    found
}

/// Where the line after the one at `at` starts.
pub(super) fn line_end(source: &str, at: usize) -> usize {
    let end = source[at..].find('\n');
    end.map_or(source.len(), |end| at + end + 1)
}

/// Where new statements go in a file: below its first imports, else below what has to stay at the
/// top, `#!` and `'use strict'`.
pub(super) fn below_imports(source: &str) -> usize {
    let line_end = |at: usize| line_end(source, at);
    let (mut at, mut below) = (0, 0);
    while at < source.len() {
        let rest = &source[at..];
        let starts = |words: &[&str]| words.iter().any(|word| rest.starts_with(word));
        let head = rest.split(['\'', '"']).next().unwrap_or_default();
        let requires = head.ends_with("require(") && !head.contains(';');
        if starts(&["import", "require("]) || requires && starts(&["const ", "let ", "var "]) {
            at = behind_statement(source, at);
            below = at;
        } else if starts(&["'", "\"", "#!"]) {
            at = line_end(at);
            below = at;
        } else if starts(&["/*"]) {
            at = line_end(at + rest.find("*/").unwrap_or_default());
        } else if starts(&["//", "\n", "\r\n"]) {
            at = line_end(at);
        } else {
            break;
        }
    }
    below
}

/// Behind the last line of the statement at `at`. It may go on for more lines: `var a = require('a'),`
/// or `require('dotenv').config({`, and so may a block: `if (a)` above `{`.
pub(super) fn behind_statement(source: &str, mut at: usize) -> usize {
    let bytes = source.as_bytes();
    let find = |at: usize, end: &str| {
        let found = source.get(at..).and_then(|rest| rest.find(end));
        found.map_or(source.len(), |found| at + found)
    };
    // The last sign of code, and the start of the next line where the statement may be over.
    let (mut depth, mut last, mut end) = (0usize, b' ', None);
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'\n' if depth == 0 && end.is_none() && !b",=+&|?:.".contains(&last) => {
                end = Some(at + 1);
                at += 1;
            }
            b' ' | b'\t' | b'\r' | b'\n' => at += 1,
            b'/' if bytes.get(at + 1) == Some(&b'/') => at = find(at, "\n"),
            b'/' if bytes.get(at + 1) == Some(&b'*') => at = find(at + 2, "*/") + 2,
            _ if end.is_some() && !b",=+&|?:.([{".contains(&byte) => break,
            b';' if depth == 0 => return line_end(source, at),
            _ => {
                match byte {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                    // A pattern, where no value stands before it that something divides.
                    b'\'' | b'"' | b'`' | b'/'
                        if byte != b'/'
                            || b"(,=:[!&|?{};>".contains(&last)
                            || source
                                .get(..at)
                                .unwrap_or_default()
                                .trim_end()
                                .ends_with("return") =>
                    {
                        at += 1;
                        // Between `[` and `]` a pattern does not end.
                        let mut one_of = false;
                        while let Some(&next) = bytes.get(at)
                            && (one_of || next != byte)
                        {
                            one_of = byte == b'/' && next != b']' && (one_of || next == b'[');
                            at += if next == b'\\' { 2 } else { 1 };
                        }
                    }
                    _ => {}
                }
                (last, end) = (byte, None);
                at += 1;
            }
        }
    }
    end.unwrap_or(source.len())
}

/// Whether code in `source` (the file `file`) must use ES module syntax.
/// The extension decides first (`.mjs`/`.mts` are modules, `.cjs`/`.cts` CommonJS); otherwise
/// the file is a module when it uses module syntax itself: an `import` or `export` statement, or
/// `import.meta`. A handler module that only exports (`export default async function handler`,
/// `export function helper`) is a module too, where `require` is not defined.
pub(super) fn es_module(file: &str, source: &str) -> bool {
    match Path::new(file)
        .extension()
        .and_then(|extension| extension.to_str())
    {
        Some("mjs" | "mts") => return true,
        Some("cjs" | "cts") => return false,
        _ => {}
    }
    source.contains("import.meta")
        || source.lines().any(|line| {
            let line = line.trim_start();
            let statement = |keyword: &str| {
                line.strip_prefix(keyword).is_some_and(|rest| {
                    let next = rest.trim_start();
                    (rest.starts_with(char::is_whitespace) || rest.starts_with(['{', '*']))
                        && !next.is_empty()
                        && !next.starts_with(['(', '.', '='])
                })
            };
            statement("import") || statement("export")
        })
}

/// How one file is written.
#[derive(Debug, Clone)]
pub(super) struct CodeStyle {
    double_quotes: bool,
    semicolons: bool,
    /// A comma after the last item of a list over several lines. `standard` forbids it.
    last_commas: bool,
    indent: String,
    pub(super) typescript: bool,
    /// `import` statements, not `require`.
    pub(super) modules: bool,
    /// `node:`, when the file writes it before the names of built-in modules.
    pub(super) node: &'static str,
}

impl CodeStyle {
    pub(super) fn of(file: &str, source: &str) -> Self {
        let first = imports(source).into_iter().next();
        let quoted = first.map_or_else(|| source.to_owned(), |import| import.statement);
        let count = |quote: char| quoted.matches(quote).count();
        let indent = source.lines().find_map(|line| {
            let code = line.trim_start_matches([' ', '\t']);
            let indented = code.len() < line.len() && !code.is_empty() && !code.starts_with('*');
            indented.then(|| &line[..line.len() - code.len()])
        });
        let prefixed = source.contains("'node:") || source.contains("\"node:");
        let extension = Path::new(file).extension().unwrap_or_default();
        let semicolons = source.lines().any(|line| line.ends_with(';'));
        let lines = source.lines().map(str::trim).collect::<Vec<_>>();
        let ends = lines.iter().zip(lines.iter().skip(1));
        let ends = ends.filter_map(|(line, next)| next.starts_with(['}', ']']).then_some(*line));
        // An item without one: `port: 3000` or `'a'`, but no statement.
        let last_item = |line: &str| {
            line.contains(": ") && !line.ends_with([';', '{', '[', '('])
                || line.ends_with(['\'', '"'])
        };
        let without = ends.clone().any(last_item);
        let last_commas = ends.into_iter().any(|line| line.ends_with(','));
        Self {
            double_quotes: count('"') > count('\''),
            semicolons,
            last_commas: last_commas || semicolons && !without,
            indent: indent.unwrap_or("  ").to_owned(),
            typescript: extension.to_string_lossy().contains("ts"),
            modules: es_module(file, source),
            node: if prefixed { "node:" } else { "" },
        }
    }

    /// Statements that import whole built-in modules.
    pub(super) fn builtin(&self, names: &[&str]) -> String {
        names.iter().map(|name| self.whole(name, name)).collect()
    }

    /// The statement that imports the whole built-in `module` as `name`.
    pub(super) fn whole(&self, name: &str, module: &str) -> String {
        let node = self.node;
        self.dressed(&match (self.modules, self.typescript) {
            (true, true) => format!("import * as {name} from '{node}{module}';"),
            (true, false) => format!("import {name} from '{node}{module}';"),
            (false, _) => format!("const {name} = require('{node}{module}');"),
        })
    }

    pub(super) fn named(&self, names: &str, module: &str) -> String {
        self.dressed(&if self.modules {
            format!("import {{ {names} }} from '{module}';")
        } else {
            format!("const {{ {names} }} = require('{module}');")
        })
    }

    /// A line of single-quoted code with the quotes of the file.
    pub(super) fn quoted(&self, code: &str) -> String {
        if self.double_quotes {
            with_double_quotes(code)
        } else {
            code.to_owned()
        }
    }

    /// Code the way the file is written: its quotes, semicolons, last commas and indentation. `«...»`
    /// holds what only TypeScript needs.
    pub(super) fn dressed(&self, code: &str) -> String {
        let mut text = String::new();
        let mut rest = code;
        while let Some((before, types)) = rest.split_once('«') {
            let (types, after) = types.split_once('»').unwrap_or((types, ""));
            text.push_str(before);
            text.push_str(if self.typescript { types } else { "" });
            rest = after;
        }
        text.push_str(rest);
        let mut lines = text.lines().peekable();
        let line = || {
            let line = lines.next()?;
            let code = line.trim_start_matches(' ');
            let depth = (line.len() - code.len()) / 2;
            let closes = |next: &&str| next.trim_start().starts_with(['}', ']', ')']);
            let code = if !self.last_commas && lines.peek().is_some_and(closes) {
                code.trim_end_matches(',')
            } else {
                code
            };
            let code = match code {
                comment if comment.starts_with("//") => comment.to_owned(),
                code if self.semicolons => self.quoted(code),
                code => self.quoted(code.trim_end_matches(';')),
            };
            Some(self.indent.repeat(depth) + &code + "\n")
        };
        std::iter::from_fn(line).collect()
    }
}

/// `text` as a JavaScript string.
pub(super) fn literal(text: &str) -> String {
    let quoted = serde_json::to_string(text).unwrap_or_default();
    if text.contains('\'') {
        return quoted;
    }
    format!("'{}'", quoted[1..quoted.len() - 1].replace("\\\"", "\""))
}

/// A line of code with its single-quoted strings in double quotes, where no escape changes.
fn with_double_quotes(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(start) = rest.find(['\'', '`', '"']) {
        let quote = rest[start..].chars().next().unwrap_or_default();
        let mut escaped = false;
        let closes = |ch: char| {
            let closes = ch == quote && !escaped;
            escaped = ch == '\\' && !escaped;
            closes
        };
        let Some(length) = rest[start + 1..].find(closes) else {
            break;
        };
        let (before, text) = (&rest[..start], &rest[start + 1..start + 1 + length]);
        let plain = !text.contains('"') && !text.contains("\\'");
        let new = if quote == '\'' && plain { '"' } else { quote };
        out.push_str(&format!("{before}{new}{text}{new}"));
        rest = &rest[start + length + 2..];
    }
    out + rest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_takes_the_style_of_the_file() {
        let code =
            "const send = (value«: string») => get('/');\nif (a) {\n  b('`\"', `it's`);\n}\n";
        let four = "const a = require(\"a\")\nif (a) {\n    a('x', 'y')\n}\n";
        assert_eq!(
            CodeStyle::of("a.js", four).dressed(code),
            "const send = (value) => get(\"/\")\nif (a) {\n    b('`\"', `it's`)\n}\n"
        );
        let tabs = "import a from 'a';\nif (a) {\n\ta(\"x\", \"y\");\n}\n";
        assert_eq!(
            CodeStyle::of("a.mts", tabs).dressed(code),
            "const send = (value: string) => get('/');\nif (a) {\n\tb('`\"', `it's`);\n}\n"
        );
        let imported = |file: &str, source: &str| CodeStyle::of(file, source).builtin(&["fs"]);
        assert_eq!(imported("a.js", four), "const fs = require(\"fs\")\n");
        assert_eq!(imported("a.ts", tabs), "import * as fs from 'fs';\n");
        let prefixed = "import os from 'node:os';\n";
        assert_eq!(imported("a.js", prefixed), "import fs from 'node:fs';\n");
        // `standard` wants no comma after the last item, and others want one.
        let list = "f([\n  'a',\n  'b',\n]);\n";
        for (source, last) in [
            ("a();\n", "'b',\n]);"),
            ("a()\n", "'b'\n])"),
            ("a({\n  b: 1,\n  c: 2,\n})\n", "'b',\n])"),
            ("a({\n  b: 1,\n  c: 2\n});\n", "'b'\n]);"),
            ("a([\n  'b'\n]);\nif (c) {\n  d();\n}\n", "'b'\n]);"),
        ] {
            let written = CodeStyle::of("a.js", source).dressed(list);
            assert_eq!(written, format!("f([\n  'a',\n  {last}\n"), "{source}");
        }
    }

    #[test]
    fn new_statements_go_below_the_first_imports() {
        for above in [
            "",
            "#!/usr/bin/env node\n",
            "'use strict';\n",
            "// a\n/* b\n * c */\nimport a from 'a';\nimport {\n  b,\n} from 'b';\nimport 'c';\n",
            "const a = require('a');\n\n// The rest.\nrequire('b').config();\nvar c = require('c')();\r\n",
            "var a = require('a'),\n    b = require('b');\nimport 'c' // };\n",
            "var a = require('a') // {\n  , b = require('b')('it\\'s') /* ( */\n\n  , c = {\n    d: 1\n  }\n",
            "require('a').config({\n  path: `.env;`\n});\nrequire('b')\n  .config()\n",
            "const a = require('a')(/it's \\/(/, 6 / 2);\nimport 'b';\n",
        ] {
            for below in [
                "\nconst app = a();\nconst late = require('late');\n",
                "// The app.\nconst {\n  port,\n} = settings;\nconst b = require('b');\n",
                "app.listen(1);\n",
                "",
            ] {
                assert_eq!(
                    below_imports(&format!("{above}{below}")),
                    above.len(),
                    "{above}"
                );
            }
        }
    }

    #[test]
    fn module_syntax_is_known_by_the_file_and_its_statements() {
        assert!(es_module(
            "a.js",
            "export default async function handler(req, res) {}\n"
        ));
        assert!(es_module(
            "a.js",
            "  import { readFile } from 'node:fs/promises'\n"
        ));
        assert!(es_module("a.js", "export{ a }\n"));
        assert!(es_module("a.js", "const here = import.meta.url\n"));
        assert!(es_module("a.mts", "const a = 1\n"));
        assert!(!es_module("a.cjs", "export default 1\n"));
        assert!(!es_module(
            "a.js",
            "const m = await import('x')\nmodule.exports = m\n"
        ));
        assert!(!es_module("a.js", "exports.handler = async () => {}\n"));
        assert!(!es_module(
            "a.js",
            "// import this later\nconst importer = 1\n"
        ));
    }
}

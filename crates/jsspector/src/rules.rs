//! One rule per vulnerability class: what it means, how to fix it, and its metadata (CWE, SARIF
//! security severity). Shared by `scan --format sarif` and `explain`.

use jss_core::{Auth, Finding, Severity, VulnClass};

/// Every class, in rule-index order (the SARIF `ruleIndex`).
pub const CLASSES: [VulnClass; 17] = VulnClass::ALL;

/// The documentation of one rule.
pub struct Rule {
    pub class: VulnClass,
    /// `SqlInjection`.
    pub name: &'static str,
    /// `SQL injection`.
    pub title: &'static str,
    pub cwe: u32,
    /// SARIF `security-severity` (CVSS-like, 0.0-10.0): how bad the class typically is.
    pub security_severity: &'static str,
    /// What reaching the sink lets an attacker do.
    pub summary: &'static str,
    /// How to fix it, as short paragraphs.
    pub fix: &'static [&'static str],
    /// What the engine accepts as making the value safe.
    pub safe: &'static str,
}

/// The rule of `class`.
pub fn rule(class: VulnClass) -> &'static Rule {
    match class {
        VulnClass::CommandInjection => &COMMAND_INJECTION,
        VulnClass::CodeInjection => &CODE_INJECTION,
        VulnClass::SqlInjection => &SQL_INJECTION,
        VulnClass::NosqlInjection => &NOSQL_INJECTION,
        VulnClass::PathTraversal => &PATH_TRAVERSAL,
        VulnClass::Ssrf => &SSRF,
        VulnClass::Xss => &XSS,
        VulnClass::PrototypePollution => &PROTOTYPE_POLLUTION,
        VulnClass::Xxe => &XXE,
        VulnClass::MassAssignment => &MASS_ASSIGNMENT,
        VulnClass::TemplateInjection => &TEMPLATE_INJECTION,
        VulnClass::JwtForgery => &JWT_FORGERY,
        VulnClass::CrossOriginAccess => &CROSS_ORIGIN_ACCESS,
        VulnClass::UnrestrictedUpload => &UNRESTRICTED_UPLOAD,
        VulnClass::OpenRedirect => &OPEN_REDIRECT,
        VulnClass::UnsafeReflection => &UNSAFE_REFLECTION,
        VulnClass::Redos => &REDOS,
    }
}

/// The rule of a class named `name` (`sql-injection`, or the rule id `jsspector.sql-injection`).
pub fn by_name(name: &str) -> Option<&'static Rule> {
    let name = name.strip_prefix("jsspector.").unwrap_or(name);
    CLASSES
        .iter()
        .find(|class| class.name().eq_ignore_ascii_case(name))
        .map(|class| rule(*class))
}

/// The rule id used in every output: `jsspector.sql-injection`.
pub fn id(class: VulnClass) -> String {
    format!("jsspector.{}", class.name())
}

/// The index of `class` in [`CLASSES`].
pub fn index(class: VulnClass) -> usize {
    CLASSES.iter().position(|c| *c == class).unwrap_or(0)
}

/// The lowercase name of a severity.
pub fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

/// Parses a severity name.
pub fn parse_severity(value: &str) -> Result<Severity, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "critical" => Ok(Severity::Critical),
        "high" => Ok(Severity::High),
        "medium" => Ok(Severity::Medium),
        "low" => Ok(Severity::Low),
        _ => Err(format!(
            "unknown severity `{value}` (expected critical, high, medium or low)"
        )),
    }
}

/// A plain-language description of what happens to the data at the sink.
/// A finding's title, one line: its class, the entry point (or function, or file) where it is
/// reached, and what flows into what. `Path traversal in POST /api/watch/file: req.body reaches
/// fs.readFile`.
pub fn title(f: &Finding) -> String {
    let place = match &f.entry {
        Some(entry) => entry_label(entry),
        None if !f.function.starts_with('<') => format!("{}()", f.function),
        None => f.file.clone(),
    };
    format!(
        "{} in {}: {} reaches {}",
        rule(f.class).title,
        clip(&place, 60),
        clip(&f.source.expr, 48),
        clip(&f.sink.api, 40)
    )
}

/// Where the sink is: `file:line`.
pub fn resource(f: &Finding) -> String {
    format!(
        "{}:{}",
        f.sink.file.as_deref().unwrap_or(&f.file),
        f.sink.line
    )
}

/// An entry point for people. A route registered for every method (`app.all`, shown as `ALL`
/// or `ANY`) is just its path: the method word reads as noise.
pub fn entry_label(entry: &str) -> String {
    for any in ["ALL ", "ANY "] {
        if let Some(path) = entry.strip_prefix(any) {
            return path.to_owned();
        }
    }
    entry.to_owned()
}

/// A finding in two short paragraphs: what flows where, from which entry point and with what
/// authentication; then what the class lets an attacker do. Where the lines are is in the
/// excerpt, not here.
pub fn description(f: &Finding) -> String {
    let mut text = format!(
        "Data from `{}` ({}) {}: `{}`.",
        f.source.expr,
        f.source.kind,
        describe(f.class),
        f.sink.api
    );
    match &f.entry {
        Some(entry) => {
            text.push_str(&format!(" It is reachable from `{}`", entry_label(entry)));
            text.push_str(match f.auth {
                Auth::NoneDetected => " with no authentication check detected.",
                Auth::User => " by any logged-in user.",
                Auth::Admin => " by administrators only.",
            });
        }
        None => text.push_str(&format!(" It is in `{}`.", f.function)),
    }
    text.push_str("\n\n");
    text.push_str(rule(f.class).summary);
    text
}

/// How to fix a finding of `class`, as one paragraph.
pub fn remediation(class: VulnClass) -> String {
    rule(class).fix.join(" ")
}

/// `text` on one line, cut to `max` characters (ending in `…` when cut).
fn clip(text: &str, max: usize) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() <= max {
        return text;
    }
    let mut cut: String = text.chars().take(max.saturating_sub(1)).collect();
    cut.push('…');
    cut
}

pub fn describe(class: VulnClass) -> &'static str {
    match class {
        VulnClass::CommandInjection => "reaches a shell command or program execution",
        VulnClass::CodeInjection => "is evaluated as code",
        VulnClass::SqlInjection => "is concatenated into an SQL query",
        VulnClass::NosqlInjection => {
            "is used in a database query, where an object changes its meaning"
        }
        VulnClass::PathTraversal => "is used as a file path without confinement",
        VulnClass::Ssrf => "controls the URL of a server-side request",
        VulnClass::Xss => "is written into the page as HTML",
        VulnClass::PrototypePollution => "chooses both keys of a nested object write",
        VulnClass::Xxe => "is parsed as XML with external entities resolved",
        VulnClass::MassAssignment => "is written into a model or query as a whole object",
        VulnClass::TemplateInjection => "is compiled as a template",
        VulnClass::JwtForgery => "is trusted as a token without a signature check",
        VulnClass::CrossOriginAccess => "lets another site read the user's responses",
        VulnClass::UnrestrictedUpload => {
            "is stored with the name and type its sender chose where the app serves it"
        }
        VulnClass::OpenRedirect => "chooses where the response redirects",
        VulnClass::UnsafeReflection => "chooses the method that is called",
        VulnClass::Redos => "is compiled as a regular expression",
    }
}

static COMMAND_INJECTION: Rule = Rule {
    class: VulnClass::CommandInjection,
    name: "CommandInjection",
    title: "OS command injection",
    cwe: 78,
    security_severity: "9.8",
    summary: "Attacker-controlled data reaches a shell command or the program and arguments of a \
              new process. With a shell (`exec`, `execSync`, `spawn(..., { shell: true })`), \
              metacharacters such as `;`, `|`, `$( )` run arbitrary commands on the server.",
    fix: &[
        "Do not build shell command strings from input. Call the program directly with an \
         argument array (`execFile`/`spawn` without `shell`), so input can only ever be an \
         argument.",
        "When input chooses an argument, validate it against an allowlist or a strict pattern, \
         and put `--` before positional arguments so a value starting with `-` is not read as \
         an option.",
    ],
    safe: "an allowlist or strict-pattern check that returns or throws before the call \
           (`if (!/^[\\w.-]+$/.test(name)) return`), a comparison with a constant, numeric \
           conversion, or a shell escaper (`quote`, `shellescape`)",
};

static CODE_INJECTION: Rule = Rule {
    class: VulnClass::CodeInjection,
    name: "CodeInjection",
    title: "Code injection",
    cwe: 94,
    security_severity: "9.3",
    summary: "Attacker-controlled data is evaluated as JavaScript (`eval`, `new Function`, \
              `vm.runIn*`, a string passed to `setTimeout`, a renderer's \
              `executeJavaScript`), which runs arbitrary code with the privileges of the \
              process.",
    fix: &[
        "Never evaluate input. Parse data with `JSON.parse`, look values up in a map, or \
         dispatch through a fixed table of functions.",
        "`vm` is not a security boundary: do not use it to run untrusted code.",
    ],
    safe: "an allowlist check that returns or throws before the call, a comparison with a \
           constant, or numeric conversion",
};

static SQL_INJECTION: Rule = Rule {
    class: VulnClass::SqlInjection,
    name: "SqlInjection",
    title: "SQL injection",
    cwe: 89,
    security_severity: "8.8",
    summary: "Attacker-controlled data is concatenated or interpolated into the text of an SQL \
              statement, so it can change the statement: read or modify other rows and tables, \
              bypass checks, and sometimes run commands through the database.",
    fix: &[
        "Pass values as bound parameters (`db.query('... WHERE id = ?', [id])`, `$1`, named \
         parameters) or through the query builder's value methods, never by building the SQL \
         text.",
        "Identifiers (table, column, sort order) cannot be parameters: map them from an \
         allowlist.",
    ],
    safe: "bound parameters (values passed apart from the SQL text), an SQL escaper \
           (`escape`, `escapeId`, `escapeLiteral`), an allowlist check, a comparison with a \
           constant, or numeric conversion (`parseInt`, `Number`)",
};

static NOSQL_INJECTION: Rule = Rule {
    class: VulnClass::NosqlInjection,
    name: "NosqlInjection",
    title: "NoSQL injection",
    cwe: 943,
    security_severity: "8.8",
    summary: "A request value that can be an object (a JSON body, or `?id[$ne]=x` with the \
              default query parser) is used as a query or filter value, so operators such as \
              `$ne`, `$gt` or `$where` change what the query matches: login bypass, reading \
              other users' data.",
    fix: &[
        "Make sure the value is a scalar before it reaches the query: `String(id)`, \
         `typeof id === 'string'` checks, a schema validator, or `mongo-sanitize`.",
        "Turn on the driver's sanitizing options where they exist (`sanitizeFilter` in \
         Mongoose), and never pass input to `$where`.",
    ],
    safe: "a `typeof x === 'string'` (or number, boolean) check, a type assertion such as \
           `check(x, String)`, or numeric conversion",
};

static PATH_TRAVERSAL: Rule = Rule {
    class: VulnClass::PathTraversal,
    name: "PathTraversal",
    title: "Path traversal",
    cwe: 22,
    security_severity: "7.5",
    summary: "Attacker-controlled data is used as a file path (`fs.readFile`, `res.sendFile`, \
              `createReadStream`, archive extraction) without being confined to a directory, so \
              `../` sequences or absolute paths read or write files elsewhere on the server.",
    fix: &[
        "Resolve the path against a base directory and check the result stays inside it: \
         `const p = path.resolve(base, input); if (!p.startsWith(base + path.sep)) throw ...`.",
        "Prefer looking files up by an identifier (a database row, a map) over taking paths \
         from the request; with `res.sendFile`, pass the `root` option.",
    ],
    safe: "`path.basename`, a `startsWith(base)` check, rejecting `..` (`if \
           (p.includes('..')) return`), the `root` option of `sendFile`/`download`, an \
           allowlist check, or numeric conversion",
};

static SSRF: Rule = Rule {
    class: VulnClass::Ssrf,
    name: "Ssrf",
    title: "Server-side request forgery",
    cwe: 918,
    security_severity: "9.1",
    summary: "Attacker-controlled data chooses the scheme or host of a request the server makes \
              (`fetch`, `axios`, `http.request`), so the server can be made to call internal \
              services, cloud metadata endpoints (`169.254.169.254`) or other hosts on the \
              attacker's behalf.",
    fix: &[
        "Do not let input choose the host: build URLs from a fixed base and only let input fill \
         a path segment or query value (encoded).",
        "When users must give URLs (webhooks, imports), resolve the host and reject private, \
         loopback and link-local addresses, check again after redirects, and use an \
         allowlist where possible.",
    ],
    safe: "a fixed scheme and host before the input (`https://api.example.com/${id}`), \
           `encodeURIComponent`, or an allowlist or URL-validation check before the call",
};

static XSS: Rule = Rule {
    class: VulnClass::Xss,
    name: "Xss",
    title: "Cross-site scripting",
    cwe: 79,
    security_severity: "7.8",
    summary: "Attacker-controlled data is written into a page as HTML (`innerHTML`, \
              `outerHTML`, `insertAdjacentHTML`, `document.write`, jQuery `.html`, React \
              `dangerouslySetInnerHTML`), so it can run script in other users' browsers: \
              session theft, actions as the victim.",
    fix: &[
        "Write text, not HTML: `textContent`, template engines with auto-escaping, React \
         children instead of `dangerouslySetInnerHTML`.",
        "When HTML is really needed, sanitize it with a maintained sanitizer (DOMPurify) right \
         before writing it, and set a Content-Security-Policy.",
    ],
    safe: "an HTML escaper or sanitizer (`escapeHtml`, `DOMPurify.sanitize`, `sanitizeHtml`, \
           `he.encode`), numeric conversion, or an allowlist check",
};

static PROTOTYPE_POLLUTION: Rule = Rule {
    class: VulnClass::PrototypePollution,
    name: "PrototypePollution",
    title: "Prototype pollution",
    cwe: 1321,
    security_severity: "7.3",
    summary: "Attacker-controlled data chooses the keys of a nested write (`obj[a][b] = v`, \
              `_.set(obj, path, v)`, deep merges), so a key of `__proto__` or \
              `constructor.prototype` changes `Object.prototype` for the whole process: \
              authorization bypass, denial of service, and code execution through gadgets.",
    fix: &[
        "Reject `__proto__`, `constructor` and `prototype` as keys before nested writes, or \
         check `Object.hasOwn` before walking into a key.",
        "Use `Map` or objects made with `Object.create(null)` for attacker-keyed data, and keep \
         merge and set libraries up to date (most now refuse these keys).",
    ],
    safe: "an allowlist check on the keys (`ALLOWED.includes(key)`), a comparison with a \
           constant, or keys that are not attacker-controlled",
};

static XXE: Rule = Rule {
    class: VulnClass::Xxe,
    name: "Xxe",
    title: "XML external entity injection",
    cwe: 611,
    security_severity: "7.5",
    summary: "Attacker-controlled XML is parsed with external entities resolved (libxmljs \
              `parseXml(xml, { noent: true })`), so a `<!DOCTYPE>` the attacker writes can pull any \
              file the server can read (`file:///etc/passwd`, keys, `.env`) into the parsed \
              document, and make the server request internal URLs.",
    fix: &[
        "Do not enable entity substitution (`noent`) or external DTD loading (`dtdload`) for \
         untrusted XML; libxml2's defaults leave external entities unresolved.",
        "Reject documents that carry a `<!DOCTYPE>` when the format does not need one, or use a \
         parser that never resolves external entities (`fast-xml-parser`, `@xmldom/xmldom`).",
    ],
    safe: "parsing without `noent`, a check that rejects `<` or `<!DOCTYPE` before the call, or \
           an allowlist check",
};

static MASS_ASSIGNMENT: Rule = Rule {
    class: VulnClass::MassAssignment,
    name: "MassAssignment",
    title: "Mass assignment",
    cwe: 915,
    security_severity: "8.1",
    summary: "The whole request object is written into a model (`User.create(req.body)`, \
              `user.update(req.body)`, `prisma.user.update({ data: req.body })`) or used as its \
              query (`findAll({ where: req.query })`), so the attacker sets fields the route never \
              meant to expose (`isAdmin`, `role`, `ownerId`, `balance`) or filters on any column \
              (CWE-943).",
    fix: &[
        "Copy only the fields the route accepts (`const { name, email } = req.body`, \
         `_.pick(req.body, ['name', 'email'])`) or validate the body with a schema that drops or \
         rejects unknown keys (zod, joi, class-validator with `whitelist`).",
        "Build query filters from named fields with fixed operators instead of passing the \
         request object through.",
    ],
    safe: "a destructuring or pick of named fields, or a schema validation that strips or \
           rejects unknown keys",
};

static TEMPLATE_INJECTION: Rule = Rule {
    class: VulnClass::TemplateInjection,
    name: "TemplateInjection",
    title: "Server-side template injection",
    cwe: 1336,
    security_severity: "9.8",
    summary: "Request data is compiled as a template (`ejs.render(req.body.tpl)`, \
              `pug.compile(text)`, `handlebars.compile(text)`, `_.template(text)`) or chooses the \
              engine's options, so the attacker's template code runs on the server with the \
              app's privileges.",
    fix: &[
        "Never compile request data as a template: keep templates as files or constants and \
         pass the request data in as the template's values.",
        "When users must write templates, use a logic-less engine (Mustache) and keep the \
         values passed to it free of functions.",
    ],
    safe: "a template that is a constant or a file, with request data passed only as values",
};

static JWT_FORGERY: Rule = Rule {
    class: VulnClass::JwtForgery,
    name: "JwtForgery",
    title: "Forgeable authentication token",
    cwe: 347,
    security_severity: "9.1",
    summary: "The server trusts a token without checking its signature: `jwt.decode` read as \
              if it verified, the `none` algorithm accepted, or a signing secret written in the \
              code (or used when the environment does not set one). Anyone can then forge a \
              token for any user, administrators included.",
    fix: &[
        "Verify every token with `jwt.verify(token, key, { algorithms: ['HS256'] })` (or the \
         one algorithm the app issues) before trusting its claims; never authorize on \
         `jwt.decode`.",
        "Load the signing key from the environment or a secret store and refuse to start \
         without it, instead of falling back to a value in the code.",
    ],
    safe: "a `jwt.verify` call with a pinned algorithm list and a key that is not in the code",
};

static CROSS_ORIGIN_ACCESS: Rule = Rule {
    class: VulnClass::CrossOriginAccess,
    name: "CrossOriginAccess",
    title: "Cross-origin access to authenticated data",
    cwe: 942,
    security_severity: "7.1",
    summary: "Another site's page can read this app's responses with the user's cookies: CORS \
              that echoes any `Origin` together with `Access-Control-Allow-Credentials: true`, \
              or a WebSocket that never checks `Origin` (cross-site WebSocket hijacking, \
              CWE-1385). A page the user visits reads their data or acts as them.",
    fix: &[
        "Allow credentials only for a fixed list of trusted origins, compared exactly, and \
         never echo the request's `Origin` back.",
        "Check `Origin` against the same list when a WebSocket connects, and mark session \
         cookies `SameSite=Lax` or `Strict`.",
    ],
    safe: "an exact comparison of the origin with a fixed list, or no credentials",
};

static UNRESTRICTED_UPLOAD: Rule = Rule {
    class: VulnClass::UnrestrictedUpload,
    name: "UnrestrictedUpload",
    title: "Unrestricted file upload",
    cwe: 434,
    security_severity: "7.3",
    summary: "An upload is stored with the file name or type its sender chose in a directory \
              the app serves, so an `.html` or `.svg` file comes back as a page of the app's own \
              origin: stored cross-site scripting that runs with the user's session, and code \
              execution when the directory holds templates or modules the server loads.",
    fix: &[
        "Store uploads under a name the server makes (a random id) with an extension from an \
         allowlist, outside any directory served as static files or loaded as code.",
        "Serve them with `Content-Disposition: attachment` and a fixed safe content type, or \
         from a separate domain.",
    ],
    safe: "a stored name the server makes, an extension allowlist, or a directory that is not \
           served",
};

static OPEN_REDIRECT: Rule = Rule {
    class: VulnClass::OpenRedirect,
    name: "OpenRedirect",
    title: "Open redirect",
    cwe: 601,
    security_severity: "6.1",
    summary: "The request chooses where the response redirects (`res.redirect(req.query.next)`), \
              so a link on the app's own domain takes the user to the attacker's site: phishing \
              that borrows the app's name, and stolen OAuth codes or tokens when the redirect \
              follows a login.",
    fix: &[
        "Redirect only to a path on this app (a value that starts with a single `/` and not \
         `//` or `/\\`), or map a short name to a fixed list of destinations.",
        "When another host is needed, parse the URL and compare its origin exactly with an \
         allowlist.",
    ],
    safe: "a check that the target is a local path, or an exact origin comparison with an \
           allowlist",
};

static UNSAFE_REFLECTION: Rule = Rule {
    class: VulnClass::UnsafeReflection,
    name: "UnsafeReflection",
    title: "Unsafe reflection",
    cwe: 470,
    security_severity: "8.1",
    summary: "The request names the method that is called (`handlers[req.body.action](args)`), \
              so it reaches any method of the object and its prototype chain, not just the ones \
              the route offers: internal or privileged functions, and through `constructor` the \
              `Function` constructor, which runs the attacker's code.",
    fix: &[
        "Look the name up in a `Map` or an object made with `Object.create(null)` that holds \
         only the allowed handlers, or check `Object.hasOwn(handlers, name)` against an \
         explicit allowlist before calling.",
    ],
    safe: "an allowlist check of the name, a `Map` of handlers, or `Object.hasOwn` on an \
           object without a prototype",
};

static REDOS: Rule = Rule {
    class: VulnClass::Redos,
    name: "Redos",
    title: "Regular expression denial of service",
    cwe: 1333,
    security_severity: "7.5",
    summary: "Request data is compiled as a regular expression (`new RegExp(req.query.q)`), so \
              the attacker writes one whose backtracking takes seconds or hours on the server's \
              single JavaScript thread, which stops answering every other request meanwhile.",
    fix: &[
        "Escape the text before building the pattern (`_.escapeRegExp`, \
         `escape-string-regexp`), or search with `includes`/`indexOf` when no pattern is \
         needed.",
        "When users must write patterns, run them with a linear-time engine (`re2`) and a \
         length limit.",
    ],
    safe: "an escaping call, a check that allows only letters, digits and spaces, or a \
           linear-time engine",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_class_has_its_own_rule() {
        for (index, class) in CLASSES.iter().enumerate() {
            let rule = rule(*class);
            assert_eq!(rule.class, *class);
            assert_eq!(super::index(*class), index);
            assert!(rule.security_severity.parse::<f64>().is_ok());
        }
        assert_eq!(by_name("jsspector.sql-injection").map(|r| r.cwe), Some(89));
        assert_eq!(by_name("XSS").map(|r| r.cwe), Some(79));
        assert_eq!(by_name("jsspector.xxe").map(|r| r.cwe), Some(611));
        assert_eq!(by_name("jsspector.open-redirect").map(|r| r.cwe), Some(601));
        assert_eq!(by_name("redos").map(|r| r.cwe), Some(1333));
        assert!(by_name("lint").is_none());
    }
}

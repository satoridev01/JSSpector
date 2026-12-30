//! What a file says about tokens: the calls that sign one and those that check one, with the key
//! each is given. Whether that makes tokens anybody can forge is judged over the whole repository
//! (see [`crate::tokens`]): the key can be signed with in one file and trusted in another.

use super::*;

/// Prefix of the constants that hold where a key file is read from (see [`REGEX_CONSTANT`]).
const KEY_FILE: &str = "\u{1}key-file:";

/// Calls that hand the text of a key on: `createPrivateKey(pem)`, `Buffer.from(pem)`.
const KEY_READERS: [&str; 7] = [
    "createPrivateKey",
    "createPublicKey",
    "importPKCS8",
    "importSPKI",
    "importX509",
    "from",
    "resolve",
];

/// Methods of a text that leave a key what it is: `KEY.replace(/\\n/g, '\n')`.
const KEY_METHODS: [&str; 5] = ["replace", "replaceAll", "trim", "toString", "export"];

/// Where a key comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKey {
    /// Written in the code: its text.
    Text(String),
    /// Read from one of these files, the likeliest first (paths from the scan root).
    File(Vec<String>),
}

/// A call that signs or checks a token.
#[derive(Debug, Clone)]
pub struct TokenCall {
    /// It signs (with a private key), else it checks.
    pub signs: bool,
    /// The package, as a pack names it.
    pub module: &'static str,
    pub api: String,
    pub call: Span,
    /// The key, as the call is given it.
    pub key: Span,
    /// Where the key comes from, when the code says it.
    pub from: Option<TokenKey>,
    /// It is only used when the environment sets none: `process.env.KEY || KEY`.
    pub fallback: bool,
    /// The function that makes the call, or the name of the middleware that it makes.
    pub function: String,
    pub makes_middleware: bool,
    /// How many arguments the call has, where that tells two forms of it apart.
    pub arguments: Option<usize>,
    /// The call names the algorithms that it takes.
    pub pinned: bool,
}

impl Walker<'_> {
    /// Notes a call that signs or checks a token.
    pub(super) fn note_token_call(
        &mut self,
        callee: &Callee,
        call: &CallExpression<'_>,
        env: &Env,
    ) {
        if self.summarize || self.record_only {
            return;
        }
        let Callee::Module { family, export } = callee else {
            return;
        };
        let export = export.as_deref().unwrap_or_default();
        let argument = |index: Option<usize>| {
            index
                .and_then(|i| call.arguments.get(i))
                .and_then(Argument::as_expression)
        };
        let named = |exports: &[String]| exports.iter().any(|e| e == export);
        let verifier = m().token_verifiers.iter().find(|v| {
            v.module == *family
                && named(&v.exports)
                && v.arguments.is_none_or(|n| n == call.arguments.len())
        });
        let signer = m()
            .token_signers
            .iter()
            .find(|s| s.module == *family && named(&s.exports));
        let (key, module, options) = match (verifier, signer) {
            (Some(v), _) => {
                let options = argument(v.options_arg);
                let key = match &v.secret_key {
                    Some(key) => options.and_then(|o| object_prop(o, &[key.as_str()])),
                    None => argument(v.secret_arg),
                };
                (key, &v.module, options)
            }
            (None, Some(s)) => {
                let first = argument(s.key_arg);
                let key = if s.key_options.is_empty() {
                    first
                } else {
                    let names: Vec<&str> = s.key_options.iter().map(String::as_str).collect();
                    first.and_then(|o| object_prop(o, &names))
                };
                (key, &s.module, None)
            }
            (None, None) => return,
        };
        let Some(key) = key else {
            return;
        };
        let (from, fallback) = match self.token_key(key, 8) {
            Some((from, fallback)) => (Some(from), fallback),
            None => (None, false),
        };
        self.facts.token_calls.push(TokenCall {
            signs: verifier.is_none(),
            module: module.as_str(),
            api: token_api(family, export),
            call: call.span,
            key: key.span(),
            from,
            fallback,
            function: env.owner.clone(),
            makes_middleware: verifier.is_some_and(models::TokenVerifier::makes_middleware),
            arguments: verifier.and_then(|v| v.arguments),
            pinned: options.is_some_and(|o| object_prop(o, &["algorithms"]).is_some())
                || self.compares_the_algorithm(call.span),
        });
    }

    /// `if (jws.decode(token).header.alg !== 'RS256') return`: shortly before the call the code looks
    /// at the algorithm that the token names.
    fn compares_the_algorithm(&self, call: Span) -> bool {
        const BEFORE: usize = 400;
        let end = call.start as usize;
        let mut start = end.saturating_sub(BEFORE);
        while !self.source.is_char_boundary(start) {
            start += 1;
        }
        let before = self.source.get(start..end).unwrap_or_default();
        ["header.alg", "header?.alg", ".alg =", ".alg !"]
            .iter()
            .any(|word| before.contains(word))
    }

    /// Where the key that `expr` stands for comes from, and whether only an unset environment
    /// variable makes it the key.
    fn token_key(&self, expr: &Expression<'_>, budget: usize) -> Option<(TokenKey, bool)> {
        let budget = budget.checked_sub(1)?;
        let expr = expr.get_inner_expression();
        match expr {
            Expression::StringLiteral(_) => Some((TokenKey::Text(literal_path(expr)?), false)),
            Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
                Some((TokenKey::Text(literal_path(expr)?), false))
            }
            // A long key is often written in pieces.
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
                let piece = |e: &Expression<'_>| match self.token_key(e, budget) {
                    Some((TokenKey::Text(text), _)) => Some(text),
                    _ => None,
                };
                let text = format!("{}{}", piece(&b.left)?, piece(&b.right)?);
                Some((TokenKey::Text(text), false))
            }
            Expression::LogicalExpression(logical) => {
                let (key, _) = self.token_key(&logical.right, budget)?;
                Some((key, true))
            }
            Expression::ConditionalExpression(choice) => self
                .token_key(&choice.consequent, budget)
                .or_else(|| self.token_key(&choice.alternate, budget)),
            Expression::AwaitExpression(wait) => self.token_key(&wait.argument, budget),
            // `{ key: PRIVATE_KEY }`. A locked key is no use to who reads the code.
            Expression::ObjectExpression(_) => {
                let key = object_prop(expr, &["key"])?;
                object_prop(expr, &["passphrase"])
                    .is_none()
                    .then(|| self.token_key(key, budget))?
            }
            Expression::CallExpression(call) => {
                let name = callee_name(&call.callee)?;
                let last = name.rsplit('.').next().unwrap_or_default();
                let first = call.arguments.first().and_then(Argument::as_expression);
                if ["readFileSync", "readFile"].contains(&last) {
                    let path = literal_path(first?)?;
                    let files = key_files(self.linking.file, &path);
                    return Some((TokenKey::File(files), false));
                }
                if KEY_METHODS.contains(&last)
                    && let Some(member) = call.callee.get_inner_expression().as_member_expression()
                    && let Some(found) = self.token_key(member.object(), budget)
                {
                    return Some(found);
                }
                KEY_READERS
                    .contains(&last)
                    .then(|| self.token_key(first?, budget))?
            }
            _ => {
                let key = guards::path_key(expr)?;
                if let Some(files) = self.linked_constant(&key, KEY_FILE) {
                    let files = files.split('\n').map(str::to_owned).collect();
                    return Some((TokenKey::File(files), false));
                }
                Some((TokenKey::Text(self.constant(&key)?), false))
            }
        }
    }

    /// `const KEY = fs.readFileSync('keys/private.pem')`, `const KEY = createPrivateKey(PEM)`: what
    /// a constant that is a key comes from.
    pub(super) fn note_key_constant(&mut self, name: &str, init: &Expression<'_>) {
        let from = match init.get_inner_expression() {
            Expression::AwaitExpression(wait) => wait.argument.get_inner_expression(),
            // `fs ? fs.readFileSync(path) : ''`
            Expression::ConditionalExpression(choice) => choice.consequent.get_inner_expression(),
            other => other,
        };
        if !matches!(
            from,
            Expression::CallExpression(_)
                | Expression::BinaryExpression(_)
                | Expression::StringLiteral(_)
                | Expression::TemplateLiteral(_)
        ) {
            return;
        }
        match self.token_key(init, 8) {
            Some((TokenKey::File(files), _)) => {
                self.constants
                    .insert(format!("{KEY_FILE}{name}"), files.join("\n"));
            }
            Some((TokenKey::Text(text), _)) if text.contains("-----BEGIN ") => {
                self.constants.insert(name.to_owned(), text);
            }
            _ => {}
        }
    }

    /// The call in `expr` that makes a middleware which checks tokens: `expressjwt({ secret })`,
    /// also with the paths that it leaves out (`expressjwt({ secret }).unless({ path })`).
    fn token_middleware<'a, 'e>(&self, expr: &'e Expression<'a>) -> Option<&'e CallExpression<'a>> {
        let mut at = expr;
        for _ in 0..4 {
            let Expression::CallExpression(call) = at.get_inner_expression() else {
                return None;
            };
            if let Callee::Module { family, export } = self.callee(&call.callee) {
                let export = export.unwrap_or_default();
                return m()
                    .token_verifiers
                    .iter()
                    .any(|v| {
                        v.module == family && v.makes_middleware() && v.exports.contains(&export)
                    })
                    .then_some(&**call);
            }
            at = call
                .callee
                .get_inner_expression()
                .as_member_expression()?
                .object();
        }
        None
    }

    /// `const auth = expressjwt({ secret })`: `auth` is the function that checks the tokens, and
    /// the routes that name it lead to the call.
    pub(super) fn name_token_middleware(&mut self, name: &str, init: &Expression<'_>) {
        let Some(span) = self.token_middleware(init).map(|call| call.span) else {
            return;
        };
        self.facts
            .token_middlewares
            .insert(span.start, name.to_owned());
        self.facts
            .functions
            .entry(name.to_owned())
            .or_insert((span.start, Vec::new()));
    }

    /// Whether a function returns such a middleware: `const auth = () => expressjwt({ secret })`.
    pub(super) fn returns_token_middleware(&self, returned: &Expression<'_>) -> bool {
        self.token_middleware(returned).is_some()
    }

    /// The name of a middleware that is made where a route is registered
    /// (`app.get('/me', expressjwt({ secret }), handler)`): what it is called there.
    pub(super) fn inline_token_middleware(&mut self, expr: &Expression<'_>) -> Option<String> {
        let call = self.token_middleware(expr)?;
        let start = call.span.start;
        if let Some(known) = self.facts.token_middlewares.get(&start) {
            return Some(known.clone());
        }
        let made = callee_name(&call.callee).unwrap_or_default();
        let known = |name: &str| self.facts.functions.contains_key(name);
        let name = (1..)
            .map(|n| match n {
                1 => format!("{made}()"),
                n => format!("{made}() {n}"),
            })
            .find(|name| !known(name))?;
        self.name_token_middleware(&name, expr);
        Some(name)
    }

    /// `app.use('/api', expressjwt({ secret }), router)`: each middleware that checks tokens is an
    /// entry of its own there.
    pub(super) fn note_mounted_token_middleware(
        &mut self,
        call: &CallExpression<'_>,
        receiver: Option<String>,
        prefix: &str,
    ) {
        if self.summarize || self.record_only {
            return;
        }
        for argument in call.arguments.iter().filter_map(Argument::as_expression) {
            let Some(handler) = self.inline_token_middleware(argument).or_else(|| {
                let name = guards::path_key(argument)?;
                let made = self.facts.token_middlewares.values().any(|m| *m == name);
                made.then_some(name)
            }) else {
                continue;
            };
            self.facts.routes.push(RouteFact {
                at: None,
                receiver: receiver.clone(),
                receiver_file: None,
                method: "USE".to_owned(),
                path: prefix.to_owned(),
                handler,
                span: call.span,
                auth: Auth::NoneDetected,
                kind: "http",
            });
        }
    }
}

/// How a report names a call of a package: `jsonwebtoken.verify`, `express-jwt()`.
pub(super) fn token_api(family: &str, export: &str) -> String {
    match export {
        "" | "default" => format!("{family}()"),
        export => format!("{family}.{export}"),
    }
}

/// The files that `path`, read by the code of `file`, can name: beside the file, then in each
/// folder above it, where the program may be started.
fn key_files(file: &str, path: &str) -> Vec<String> {
    let mut folder: Vec<&str> = file.split('/').collect();
    let mut files = Vec::new();
    while folder.pop().is_some() {
        let mut parts = folder.clone();
        let inside = path.split('/').all(|part| match part {
            "" | "." => true,
            ".." => parts.pop().is_some(),
            part => {
                parts.push(part);
                true
            }
        });
        let found = parts.join("/");
        if inside && !found.is_empty() && !files.contains(&found) {
            files.push(found);
        }
    }
    files
}

/// Whether `text` holds a key or a certificate that everybody may read.
pub(super) fn is_public_key(text: &str) -> bool {
    text.contains("-----BEGIN ") && !text.contains("PRIVATE KEY-----")
}

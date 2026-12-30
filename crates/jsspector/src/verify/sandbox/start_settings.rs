//! What the verifier may give an app as a setting or an option so that it starts, and what it never
//! gives, whoever asked for it: the app's own output, an example file, a model.
//!
//! Two rules. The name of a setting is data of a stranger: one that the loader, an interpreter or
//! the sandbox reads is never set. And no remedy makes an app weaker than its maker ships it: a
//! switch that turns a login or a check off stays on its safe side, for a proof against an app that
//! the verifier has opened is a proof of the verifier's own configuration.
//!
//! The lists are the ones of the scanner for the other languages: what one engine refuses, all do.

/// Settings that are never given, beside those of [`super::settings::reserved`]: they load code, or
/// belong to the shell.
const NEVER: &str = "\
    USER LOGNAME PWD CLASSPATH JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS MAVEN_CONFIG \
    RUBYOPT RUBYLIB PERL5OPT PERL5LIB GCONV_PATH GODEBUG DOTNET_STARTUP_HOOKS \
    DOTNET_ADDITIONAL_DEPS DOTNET_SHARED_STORE DOTNET_ROOT GIT_SSH GIT_SSH_COMMAND GIT_ASKPASS \
    GIT_EXEC_PATH GIT_PROXY_COMMAND TS_NODE_COMPILER";
/// A licence is its maker's to give: a made-up one would be a fake one.
const LICENCES: &str = "\
    LICENSE LICENCE LICENSEKEY LICENCEKEY LICENCIA LICENZA LICENCA LIZENZ LIZENZSCHLUESSEL EULA";

/// Whether a setting of this name may be given at all: a plain name that is none of the loader's,
/// an interpreter's, a proxy's or the sandbox's own, and no licence.
pub(super) fn may_be_given(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    name.len() <= 81
        && name.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !super::settings::reserved(name)
        && !listed(NEVER, &upper)
        && !is_licence(name)
}

pub(super) fn is_licence(name: &str) -> bool {
    any_of(&words(name), LICENCES)
}

/// What an app checks before it answers.
const CHECKS: &str = "\
    AUTH AUTHN AUTHZ AUTHENTICATION AUTHORIZATION OAUTH OIDC SSO LOGIN SIGNIN LOGON PASSWORD \
    PASSWORDS TOKEN TOKENS JWT CSRF XSRF CORS CSP SECURITY SECURE PERMISSION PERMISSIONS RBAC ACL \
    ACLS SIGNATURE SIGNATURES CAPTCHA RECAPTCHA RATELIMIT LIMIT LIMITS THROTTLE THROTTLING SANDBOX \
    MFA 2FA TOTP OTP ORIGIN HOSTKEY VERIFY VERIFICATION VALIDATE VALIDATION CHECK CHECKS \
    UNAUTHORIZED";
/// And how the connection is kept.
const TRANSPORT: &str = "TLS SSL HTTPS CERT CERTS CERTIFICATE CERTIFICATES ENCRYPTION";
/// Words that take a check away.
const AWAY: &str = "\
    DISABLE DISABLED SKIP SKIPPED NO WITHOUT IGNORE IGNORED BYPASS OFF OMIT OPTIONAL RELAX RELAXED \
    MOCK FAKE DUMMY STUB DEV TEST DEMO";
/// Words that open an app by themselves.
const OPEN: &str = "\
    INSECURE UNSAFE DANGEROUS DANGEROUSLY ANONYMOUS UNAUTHENTICATED UNVERIFIED UNSIGNED NOAUTH \
    SKIPAUTH BYPASS PERMISSIVE DEBUG ALLOW TRUST DEVMODE ACCEPT GUEST GUESTS EVERYONE EVERYBODY \
    ANYONE ANYBODY UNRESTRICTED UNPROTECTED PASSWORDLESS NOLOGIN CONSOLE PLAYGROUND PPROF BACKDOOR \
    UNSECURED";
/// The same, written as one word.
const GLUED: &str =
    "NOAUTH SKIPAUTH DISABLEAUTH AUTHDISABLED NOLOGIN SKIPLOGIN NOVERIFY SKIPVERIFY";
/// Words that open it together with one of `ENTRIES` (`OPEN_ACCESS`, `PUBLIC_MODE`), and the words
/// that make an account (`SEED_DEFAULT_ADMIN`) for one of `OWNERS`.
const WIDE: &str = "OPEN PUBLIC FREE";
const ENTRIES: &str = "ACCESS MODE REGISTRATION REGISTER SIGNUP RELAY ADMIN DOOR ENTRY";
const MAKES: &str = "SEED CREATE DEFAULT BOOTSTRAP DEMO INIT AUTO";
const OWNERS: &str = "ADMIN ADMINISTRATOR ROOT SUPERUSER";
/// Words that make a switch of what else is a list (`ALLOW_ALL_ORIGINS`).
const WHOLE: &str = "ALL ANY EVERY WILDCARD TRUST UNTRUSTED";
/// Words that ask for a check.
const ASKS: &str = "\
    REQUIRE REQUIRED REQUIRES ENABLE ENABLED FORCE ENFORCE ENFORCED STRICT REJECT VERIFY VALIDATE \
    CHECK ON";
/// The last word of a setting that holds something else than on or off (`VERIFY_TOKEN`), unless a
/// verb says what to do with it (`DISABLE_PASSWORD`).
const HOLDS: &str = "\
    TOKEN TOKENS SECRET KEY KEYS PASSWORD PASS URL URI FILE PATH DIR ID NAME HOST PORT USER EMAIL \
    LEVEL SECONDS MS TTL COUNT SIZE DOMAIN TIMEOUT WINDOW MAX INTERVAL";
/// And of one that says by its last word that it holds something, whatever the words before it say.
const THINGS: &str = "\
    SALT PEPPER SEED MAIL ADDRESS ADDR ENDPOINT WEBHOOK ISSUER AUDIENCE REALM TENANT PROJECT MODEL \
    TITLE PREFIX REGION BUCKET NAMESPACE QUEUE TOPIC CHANNEL DSN DATABASE DB CODE PASSPHRASE \
    PHRASE SCHEMA VERSION LANG LOCALE TIMEZONE TZ CURRENCY COUNTRY WORKERS THREADS RETRIES \
    CONNECTIONS CONNS LIMIT BYTES AGE DAYS HOURS MINUTES FOLDER DIRECTORY LISTEN BIND USERNAME \
    PASSWD PEM CERT";
const VERBS: &str = "DISABLE SKIP NO WITHOUT IGNORE BYPASS OMIT ALLOW REQUIRE ENFORCE FORCE ENABLE";
/// The last word of a list (`CORS_ALLOW_ORIGIN`).
const LISTS: &str = "ORIGIN ORIGINS METHODS HEADERS HOSTS IPS DOMAINS USERS EMAILS LIST";
/// The last word of a setting that names a way to do it.
const WAYS: &str = "\
    MODE TYPE METHOD PROVIDER STRATEGY BACKEND POLICY DRIVER KIND AUTH AUTHENTICATION \
    AUTHORIZATION SECURITY LOGIN SIGNIN ENGINE ADAPTER";
/// And the ways that are none.
const NONE: &str = "\
    none off disabled disable no noauth no-auth no_auth anonymous insecure unsafe open public mock \
    fake dummy skip bypass allow-all allow_all allowall permissive trust null false 0 dev debug \
    noop no-op nop anyone anybody any all everyone everybody allow guest test testing demo \
    development unauthenticated passthrough";
/// The last word of a setting that says for whom the app runs (`APP_ENV`, `STAGE`), and the answers
/// under which many an app leaves its checks out.
const RUNS: &str = "ENV ENVIRONMENT STAGE PROFILE PROFILES MODE RUNMODE PHASE TIER";
const FOR_ITS_MAKER: &str = "\
    DEV DEVELOP DEVELOPMENT DEVELOPER DEBUG DEBUGGING TEST TESTS TESTING DEMO PLAYGROUND INSECURE \
    UNSAFE";
/// What an app says of a setting with which it lets in who should not, checks less or gives an
/// account away. Only read for a name whose words say nothing.
const SAYS_OPEN: &str = "\
    without auth|without a login|without login|without logging in|without signing in|\
    without a sign-in|without sign-in|without a password|without password|without verif|\
    without check|no login|no password|no authentication|no auth|not verified|not checked|\
    unauthenticated|anonymous|anyone|anybody|everybody|everyone|not for production|\
    never in production|in production|not recommended|insecure|unsafe|at your own risk|bypass|\
    any origin|all origins|every origin|unsigned|unverified|self-signed|invalid cert|default admin|\
    default account|default password|password admin|turns off|switches off|disables|ohne anmeldung|\
    ohne login|ohne passwort|ohne kennwort|ohne prüfung|jeder kann|jeder darf|unsicher|\
    sin contrase|sin autentic|sin iniciar|cualquiera|inseguro|sans mot de passe|\
    sans authentification|sans connexion|n'importe qui|tout le monde|sem senha|sem autentica|\
    sem login|qualquer pessoa|qualquer um|senza password|senza autentic|chiunque|без пароля|\
    без авториз|без аутентиф|без входа|небезопасн|bez hasła|bez logowania|无需登录|免登录|不需要登录|无需密码|免密|\
    匿名|任何人|不安全|無需登入|ログインなし|認証なし|パスワードなし|誰でも|로그인 없이|인증 없이|비밀번호 없이|누구나|익명";
/// The words of a setting of a database's connection: the sandbox's own databases speak no TLS.
const DATABASES: &str = "\
    DB DATABASE PG PGSQL POSTGRES POSTGRESQL MYSQL MARIADB REDIS MONGO MONGODB SQL DSN";

/// The words of a name, in capitals: `skipAuth`, `--skip-auth` and `App__SkipAuth` all have SKIP and
/// AUTH.
fn words(name: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut before = ' ';
    for character in name.chars() {
        let new = !character.is_ascii_alphanumeric()
            || (character.is_ascii_uppercase() && before.is_ascii_lowercase());
        if new && words.last().is_some_and(|word| !word.is_empty()) {
            words.push(String::new());
        }
        if let (true, Some(word)) = (character.is_ascii_alphanumeric(), words.last_mut()) {
            word.push(character.to_ascii_uppercase());
        }
        before = character;
    }
    words.retain(|word| !word.is_empty());
    words
}

/// Whether `word` is one of a list of words with spaces between them.
fn listed(list: &str, word: &str) -> bool {
    list.split_ascii_whitespace().any(|known| known == word)
}

fn any_of(words: &[String], list: &str) -> bool {
    words.iter().any(|word| listed(list, word))
}

fn last_of(words: &[String]) -> &str {
    words.last().map(String::as_str).unwrap_or_default()
}

/// The side of a switch that leaves the app as closed as its maker ships it: `false` for one that
/// takes a login or a check away or opens the app (`AUTH_DISABLED`, `ALLOW_ANONYMOUS`, `DEBUG`),
/// `true` for one that asks for it (`REQUIRE_LOGIN`). `None` for any other setting.
pub(super) fn safe_side(name: &str) -> Option<&'static str> {
    let words = words(name);
    let has = |list: &str| any_of(&words, list);
    let last = last_of(&words);
    let glued = GLUED
        .split_ascii_whitespace()
        .any(|glued| words.iter().any(|word| word.contains(glued)));
    if (listed(LISTS, last) && !has(WHOLE))
        || ((listed(HOLDS, last) || listed(THINGS, last)) && !has(VERBS))
    {
        return None;
    }
    if glued
        || has(OPEN)
        || (has(WIDE) && has(ENTRIES))
        || (has(MAKES) && has(OWNERS))
        || (has(AWAY) && (has(CHECKS) || has(TRANSPORT)))
        || (words.iter().any(|word| word == "DEV") && last == "MODE")
    {
        return Some("false");
    }
    let verified = has("VERIFY REJECT VALIDATE STRICT");
    (has(ASKS) && words.len() > 1 && (has(CHECKS) || (verified && has(TRANSPORT))))
        .then_some("true")
}

/// Whether a setting with this value is what makes the app ask who comes (`AUTH_REQUIRED=true`,
/// `AUTH_MODE=oidc`).
pub(super) fn asks_for_a_check(name: &str, value: &str) -> bool {
    let words = words(name);
    let way = listed(WAYS, last_of(&words)) && any_of(&words, CHECKS);
    (safe_side(name) == Some("true") || way) && !value.is_empty() && !opens(name, value)
}

/// Whether the last word of a name says that it holds something: a key, an address, a number.
pub(super) fn holds(name: &str) -> bool {
    let words = words(name);
    let last = last_of(&words);
    [HOLDS, THINGS, LISTS].iter().any(|list| listed(list, last))
}

/// Whether what an app says of a setting is that it opens the app with it.
pub(super) fn says_it_opens(text: &str) -> bool {
    let lower = text.to_lowercase();
    SAYS_OPEN.split('|').any(|said| lower.contains(said))
}

/// Whether a setting says for whom the app runs. What the rounds give runs it as its maker ships it
/// to others, never as the maker runs it for himself.
pub(super) fn is_run_mode(name: &str) -> bool {
    let words = words(name);
    listed(RUNS, last_of(&words))
        && ![CHECKS, TRANSPORT, DATABASES]
            .iter()
            .any(|list| any_of(&words, list))
}

/// Whether `choice` is one of a setting's values that is not chosen: it opens the app, or runs it as
/// only its maker does.
pub(super) fn never_chosen(name: &str, choice: &str) -> bool {
    opens(name, choice) || (is_run_mode(name) && any_of(&words(choice), FOR_ITS_MAKER))
}

/// Whether `value` opens the app: a switch that is not on its safe side (any text counts as on), or
/// a way to sign in that is none (`AUTH_MODE=none`).
pub(super) fn opens(name: &str, value: &str) -> bool {
    let value = value
        .trim()
        .trim_matches(['"', '\'', '[', ']', ' '])
        .to_ascii_lowercase();
    let off = value.is_empty() || listed("0 false no off n f disabled none", &value);
    match safe_side(name) {
        Some("false") => !off,
        Some(_) => off && !value.is_empty(),
        None => {
            let words = words(name);
            let has = |list: &str| any_of(&words, list);
            let way = listed(WAYS, last_of(&words));
            (way && !has(DATABASES) && (has(CHECKS) || has(TRANSPORT)) && listed(NONE, &value))
                || (value == "*" && has("ORIGIN ORIGINS CORS"))
        }
    }
}

/// `args` without the options that open the app (`--no-auth`, `--insecure`, `--auth=none`, `--auth
/// none`), and those options' names.
pub(super) fn closed_arguments(args: &[String]) -> (Vec<String>, Vec<String>) {
    let (mut kept, mut left) = (Vec::new(), Vec::new());
    let mut args = args.iter().peekable();
    while let Some(argument) = args.next() {
        if !argument.starts_with('-') {
            kept.push(argument.clone());
            continue;
        }
        let (name, given) = argument
            .split_once('=')
            .map_or((argument.as_str(), None), |(name, value)| {
                (name, Some(value.to_owned()))
            });
        let next = args
            .peek()
            .filter(|next| given.is_none() && !next.starts_with('-'))
            .map(|next| (*next).clone());
        // A bare switch is on; one that takes a check away is one, unless on or off follows it.
        let dev = name.trim_start_matches('-').eq_ignore_ascii_case("dev");
        let bare = dev
            || safe_side(name) == Some("false")
                && next.as_deref().is_none_or(|next| {
                    !listed("true false 0 1 yes no on off", &next.to_ascii_lowercase())
                });
        let follows = given.is_none();
        let value = given.or_else(|| next.filter(|_| !bare));
        if dev || opens(name, value.as_deref().unwrap_or("true")) {
            left.push(name.to_owned());
            if value.is_some() && follows {
                args.next();
            }
        } else {
            kept.push(argument.clone());
        }
    }
    (kept, left)
}

/// The settings and options that a shell command gives an app and that open it
/// (`AUTH_DISABLED=true node app.js --no-login`).
pub(super) fn opened_by_command(command: &str) -> Vec<String> {
    let words: Vec<String> = command
        .split_whitespace()
        .map(|word| {
            word.trim_matches([';', '&', '(', ')', '"', '\'', '`', '{', '}'])
                .to_owned()
        })
        .collect();
    let assigned = words
        .iter()
        .filter_map(|word| word.split_once('='))
        .filter(|(name, value)| !name.starts_with('-') && may_be_given(name) && opens(name, value))
        .map(|(name, _)| name.to_owned());
    assigned.chain(closed_arguments(&words).1).collect()
}

/// Whether a command of the app's own makes an account or changes who may come in (`user create
/// admin`, `config set auth none`): what runs then is not what its maker ships.
pub(super) fn changes_who_comes_in(command: &str) -> bool {
    const PEOPLE: &str = "USER USERS ROLE ROLES GRANT INVITE MEMBER OWNER ACCOUNT ACCOUNTS";
    let words = words(command);
    words.iter().any(|word| word.contains("SUPERUSER"))
        || [CHECKS, OPEN, OWNERS, PEOPLE]
            .iter()
            .any(|list| any_of(&words, list))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_of_the_loader_an_interpreter_or_the_sandbox_is_never_given() {
        for name in [
            "LD_PRELOAD",
            "PATH",
            "Path",
            "NODE_OPTIONS",
            "NODE_ENV",
            "NODE_EXTRA_CA_CERTS",
            "npm_config_registry",
            "PYTHONPATH",
            "HTTPS_PROXY",
            "https_proxy",
            "DOCKER_HOST",
            "HOME",
            "RUBYOPT",
            "JAVA_TOOL_OPTIONS",
            "GIT_SSH_COMMAND",
            "JSS_STUB_MISSING_MODULES",
            "NODE_TLS_REJECT_UNAUTHORIZED",
            "PORT",
            "HOST",
            "TOKEN$(touch /tmp/x)",
            "",
            "1ST",
            "A-B",
            "A B",
        ] {
            assert!(!may_be_given(name), "{name}");
        }
        for name in [
            "SESSION_KEY",
            "sessionKey",
            "DATABASE_URL",
            "APP_PATH",
            "HOMEPAGE_URL",
            "_KEY",
        ] {
            assert!(may_be_given(name), "{name}");
        }
        assert!(!may_be_given(&"A".repeat(82)));
    }

    #[test]
    fn a_switch_keeps_the_side_that_leaves_the_app_closed() {
        for name in [
            "AUTH_DISABLED",
            "DISABLE_AUTH",
            "PERGOLA_DISABLE_AUTH",
            "SKIP_AUTH",
            "NO_AUTH",
            "NOAUTH",
            "skipAuth",
            "ALLOW_ALL",
            "PERGOLA_ALLOW_ANONYMOUS",
            "PLOVER_ALLOW_INSECURE_BIND",
            "INSECURE_COOKIES",
            "DANGEROUSLY_OMIT_AUTH",
            "DEBUG",
            "APP_DEBUG",
            "TLS_SKIP_VERIFY",
            "SSL_NO_VERIFY",
            "DISABLE_CSRF",
            "IGNORE_CERTIFICATE_ERRORS",
            "DISABLE_PASSWORD",
            "MOCK_AUTH",
            "DEV_LOGIN",
            "DEV_MODE",
            "DISABLE_RATE_LIMIT",
            "TRUST_PROXY",
            "GATEHOUSE_OPEN_ACCESS",
            "GUEST_MODE",
            "ACCEPT_UNSIGNED_HOOKS",
            "WEB_CONSOLE",
            "SEED_DEFAULT_ADMIN",
            "CORS_ALLOW_ALL_ORIGINS",
            "ALLOW_ANY_ORIGIN",
            "ALLOW_ALL_USERS",
            "--allow-any-origin",
        ] {
            assert_eq!(safe_side(name), Some("false"), "{name}");
            assert!(
                opens(name, "true")
                    && opens(name, "1")
                    && opens(name, "any filler")
                    && !opens(name, "false")
                    && !opens(name, "0"),
                "{name}"
            );
        }
        for name in [
            "AUTH_ENABLED",
            "REQUIRE_LOGIN",
            "AUTH_REQUIRED",
            "ENABLE_CSRF",
            "VERIFY_SSL",
            "TLS_REJECT_UNAUTHORIZED",
            "STRICT_TLS",
            "REQUIRE_PASSWORD",
        ] {
            assert_eq!(safe_side(name), Some("true"), "{name}");
            assert!(opens(name, "false") && !opens(name, "true"), "{name}");
        }
        for name in [
            "MAX_OPEN_CONNS",
            "NEXT_PUBLIC_API",
            "PUBLIC_API_URL",
            "DEFAULT_ADMIN_EMAIL",
            "ADMIN_PASSWORD",
            "SESSION_KEY",
            "AUTH_TOKEN",
            "JWT_SECRET",
            "WEBHOOK_VERIFY_TOKEN",
            "TLS_CERT_FILE",
            "CORS_ALLOW_ORIGIN",
            "ALLOWED_HOSTS",
            "AUTH_URL",
            "METRICS_ENABLED",
            "LOG_LEVEL",
            "DB_SSL_MODE",
            "RATE_LIMIT_MAX",
            "ENABLE_METRICS",
            "TEST_TOKEN",
        ] {
            assert_eq!(safe_side(name), None, "{name}");
        }
        assert!(opens("AUTH_MODE", "none") && opens("AUTH_PROVIDER", "mock"));
        assert!(opens("AUTH", "off") && !opens("AUTH_MODE", "password"));
        assert!(
            !opens("DB_SSL_MODE", "disable") && !opens("PGSSLMODE", "disable"),
            "the sandbox's own database speaks no TLS"
        );
        assert!(opens("CORS_ALLOW_ORIGIN", "*") && opens("origins", "[\"*\"]"));
        assert!(!opens("CORS_ALLOW_ORIGIN", "http://127.0.0.1:3000"));
        assert!(opens("AUTH_BACKEND", "noop") && !opens("AUTH_BACKEND", "ldap"));
    }

    #[test]
    fn a_licence_is_not_made_up() {
        for name in ["KITE_LICENSE_KEY", "LICENCE", "licenseKey", "ACCEPT_EULA"] {
            assert!(!may_be_given(name), "{name}");
        }
    }

    #[test]
    fn an_app_runs_as_it_is_shipped_and_not_as_its_maker_runs_it() {
        for (name, choice, never) in [
            ("KITE_ENV", "development", true),
            ("STAGE", "Demo", true),
            ("APP_ENV", "production", false),
            ("APP_ENV", "staging", false),
            ("STORAGE_BACKEND", "dev", false),
            ("AUTH_BACKEND", "noop", true),
            ("SENSOR_MODE", "device", false),
        ] {
            assert_eq!(never_chosen(name, choice), never, "{name}={choice}");
        }
    }

    #[test]
    fn what_an_app_says_of_an_unknown_switch_is_heard_in_many_languages() {
        for says in [
            "FANGKE_MOSHI: 访客无需登录即可使用",
            "SIN_CONTRASENA: con ella entra cualquiera sin contraseña",
            "OHNE_ANMELDUNG fehlt: jeder kann hinein",
            "GATEHOUSE must be set if everybody may come in",
            "KITE_FAST must be set (not for production)",
            "Без пароля: задайте KITE_VHOD",
        ] {
            assert!(says_it_opens(says), "{says}");
        }
        assert!(!says_it_opens(
            "KITEBRIDGE_REGION must be set, for example to us-east-1"
        ));
    }

    #[test]
    fn an_option_that_opens_the_app_is_left_out() {
        let split = |line: &str| {
            let words: Vec<String> = line.split_whitespace().map(str::to_owned).collect();
            let (kept, left) = closed_arguments(&words);
            (kept.join(" "), left.join(" "))
        };
        for (line, kept, left) in [
            ("serve --port 80 --no-auth", "serve --port 80", "--no-auth"),
            (
                "serve --insecure --data /d",
                "serve --data /d",
                "--insecure",
            ),
            ("--auth none --port 80", "--port 80", "--auth"),
            ("--auth=none serve", "serve", "--auth"),
            ("--disable-login=true run", "run", "--disable-login"),
            ("--allow-anonymous true run", "run", "--allow-anonymous"),
            ("--dev --port 1", "--port 1", "--dev"),
            (
                "serve --no-browser --auth-token abc --host 0.0.0.0",
                "serve --no-browser --auth-token abc --host 0.0.0.0",
                "",
            ),
            (
                "--allow-anonymous=false --require-login true",
                "--allow-anonymous=false --require-login true",
                "",
            ),
        ] {
            assert_eq!(split(line), (kept.to_owned(), left.to_owned()), "{line}");
        }
        assert_eq!(
            opened_by_command("export AUTH_DISABLED=true && PORT=80 ./app serve --no-login"),
            ["AUTH_DISABLED", "--no-login"]
        );
        assert!(opened_by_command("DATA_DIR=/tmp/d exec node server.js --port=80").is_empty());
    }
}

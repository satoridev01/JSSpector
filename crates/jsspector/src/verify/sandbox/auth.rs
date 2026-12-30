use super::remedies::{Answer, opaque_token, token_headers, with_account_name};
use super::ways_in::Gate;
use super::*;
use crate::verify::reach::{self, Needs, Step};
use crate::verify::{forging, plan};

/// An account, and what became of its sign-up.
pub(super) struct Account {
    pub(super) email: String,
    /// Its name for an app that takes no address as one.
    pub(super) plain: String,
    pub(super) password: String,
    /// The confirmation, display name and similar fields that the app's sign-up requires.
    pub(super) fields: Vec<String>,
    /// Whether the app answered the sign-up at all, be it with a refusal, whether it took the account
    /// or broke off after it may have (a mail that cannot be sent), and the session that the sign-up
    /// itself gave.
    pub(super) answered: bool,
    pub(super) taken: bool,
    pub(super) failed: bool,
    pub(super) fresh: Option<SessionCred>,
}

impl Account {
    /// The request that signs this account up, or in, at `path`.
    fn request(&self, path: &str) -> Attempt {
        payload::registration_post(path, &self.email, &self.password, &self.fields)
    }
}

impl Session {
    /// Mints a genuine authenticated session by exercising the app's own routes: registers a
    /// throwaway account on each candidate registration endpoint (failures ignored — the account may
    /// already exist, or the app may seed accounts), then logs in on each candidate login endpoint
    /// until one returns a bearer token. The returned token is a real server-issued session the
    /// gated request presents under the handler's own cookie; the verifier never forges a token or
    /// bypasses the authentication — it satisfies the precondition the way a user would. `None` when
    /// no login returns a token, leaving the gated request to be sent unauthenticated (and so, for a
    /// genuinely authenticated sink, honestly not reproduce).
    ///
    /// With the session comes what a sender needs for one like it.
    pub(super) fn obtain_session(
        &self,
        boot: &plan::AuthBootstrap,
    ) -> Option<(SessionCred, Needs)> {
        // A framework-middleware gate: mint a session against the app's own login route using the
        // deployment's first-run default credential, sent as a genuine loopback request (no synthetic
        // forwarding header) so a login that issues its session only to a local first-run client does
        // so honestly. Capture the session from the login's `Set-Cookie`, or a bearer token in its body.
        // These requests are not the finding's own.
        reach::aside(|| self.obtain_session_aside(boot))
    }

    fn obtain_session_aside(&self, boot: &plan::AuthBootstrap) -> Option<(SessionCred, Needs)> {
        let session = if boot.default_credentials {
            let restore = self.omit_forwarding.replace(true);
            let session = self.obtain_default_session(boot);
            self.omit_forwarding.set(restore);
            session.map(|session| (session, Needs::Admin))
        } else {
            // An in-handler session gate: register a throwaway account, log in with those generated
            // credentials, and carry the returned bearer token back under the handler's cookie.
            self.obtain_registered_session(boot)
        };
        if let Some((_, needs)) = &session {
            reach::signed_in(*needs);
        }
        session
    }

    /// A session for a route behind login middleware: registers throwaway accounts on each candidate
    /// registration endpoint and logs in on each login endpoint, each as JSON and as a form submission
    /// (apps parse one or the other). The session is the bearer token the login returns in its body, or
    /// the session cookie a successful (2xx/3xx) login sets. Registration failures are ignored; the
    /// caller's control request still checks the gate accepts what came back.
    ///
    /// The first account of a new installation is often its administrator. One is made ahead and left
    /// alone, so the session is that of an account that any visitor can make. Only an app that takes no
    /// second account is entered with the first, and then the record says that it needs the operator.
    fn obtain_registered_session(
        &self,
        boot: &plan::AuthBootstrap,
    ) -> Option<(SessionCred, Needs)> {
        let (mut first, mut visitor) = (self.throwaway("first"), self.throwaway(""));
        // A route file names its routes without the prefix that it is mounted at.
        let mut prefixes = self.prefixes();
        let (login_paths, register_paths) = self.served_first(with_usual_paths(boot));
        for path in &register_paths {
            if !self.sign_up(boot, path, &mut prefixes, &mut first) {
                continue;
            }
            // A new account often needs a row that the project's seed data brings: that of its role.
            // Before any login fails, for an app that counts those.
            if first.failed && !first.taken && self.run_seed_script() {
                first.failed = false;
                self.sign_up(boot, path, &mut prefixes, &mut first);
            }
            self.sign_up_from_afar(boot, path, &mut prefixes, &mut visitor);
            // An app may say yes to the second sign-up as well and still not let that account in: it
            // waits for the operator's approval, or the sign-up is closed.
            let entrants = [
                (&visitor, Needs::Account, visitor.taken || !first.taken),
                (&first, Needs::Admin, first.taken),
            ];
            for (account, needs, fits) in entrants {
                if fits
                    && (account.taken || account.failed)
                    && let Some(session) = self.log_in(boot, &login_paths, &mut prefixes, account)
                {
                    return Some((session, needs));
                }
            }
            // An app whose sign-up breaks has no other one that works.
            if first.failed && !first.taken {
                return None;
            }
        }
        if first.taken || visitor.taken {
            return None;
        }
        // Nobody signed up. An app that lets any name in does so for a second one too; one that makes
        // its administrator of the first name that signs in does not.
        let first = self.log_in(boot, &login_paths, &mut prefixes, &first)?;
        let second = self.log_in(boot, &login_paths, &mut prefixes, &visitor);
        Some(second.map_or((first, Needs::Admin), |session| (session, Needs::Account)))
    }

    /// The sign-up of a visitor, who is on another computer: some apps take one only from the computer
    /// that they run on. An app that no other computer reaches gets it from its own.
    fn sign_up_from_afar(
        &self,
        boot: &plan::AuthBootstrap,
        path: &str,
        prefixes: &mut Vec<String>,
        account: &mut Account,
    ) {
        let here = self.vantage.replace(Vantage::Remote);
        self.sign_up(boot, path, prefixes, account);
        self.vantage.set(here);
        if !account.answered {
            self.sign_up(boot, path, prefixes, account);
        }
    }

    /// Sends the sign-up of `account` to where the app serves `path`, as JSON and as a form, and keeps
    /// what came of it. `false` when the app has no such route, or none without a session.
    pub(super) fn sign_up(
        &self,
        boot: &plan::AuthBootstrap,
        path: &str,
        prefixes: &mut Vec<String>,
        account: &mut Account,
    ) -> bool {
        let build = |path: &str| account.request(path);
        let sent = self.submit_mounted(path, prefixes, &build, &account.plain);
        account.answered |= sent
            .as_ref()
            .is_none_or(|(_, answer)| answer.status.is_some());
        let Some((served, answer)) = sent else {
            return false;
        };
        if matches!(answer.status, Some(401 | 403)) {
            return false;
        }
        // An app that took the account, or counts sign-ups, is not asked a second time.
        let form = (!answer.accepted() && answer.status != Some(429))
            .then(|| payload::urlencoded_twin(&account.request(&served)))
            .flatten()
            .and_then(|form| self.submit(&form, &account.plain));
        for answer in std::iter::once(answer).chain(form) {
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                eprintln!(
                    "[verify] sign-up path={served} status={:?} cookies={} body[{}]",
                    answer.status,
                    answer.cookies.len(),
                    answer.body.chars().take(200).collect::<String>()
                );
            }
            account.failed |= answer.status.is_some_and(|status| status >= 500);
            if answer.accepted() {
                account.taken = true;
                self.note_account(&account.email);
                if account.fresh.is_none() {
                    account.fresh = self.session_in(boot, &answer);
                }
            }
        }
        true
    }

    /// Logs `account` in. A sign-up often signs its new account in: that session is taken where no
    /// login gives one.
    ///
    /// An account that no sign-up took is tried once only, for an app that takes any: every further
    /// failure would count against the ones that are tried after it.
    pub(super) fn log_in(
        &self,
        boot: &plan::AuthBootstrap,
        login_paths: &[String],
        prefixes: &mut Vec<String>,
        account: &Account,
    ) -> Option<SessionCred> {
        // The account's name is its address where the app took that, else the plain one.
        for path in login_paths {
            if plan::is_nextauth_login(path) {
                let answer = self.submit_to_nextauth(&account.request(path));
                if let Some(session) = answer.and_then(|answer| self.session_in(boot, &answer)) {
                    return Some(session);
                }
                continue;
            }
            let build = |path: &str| account.request(path);
            let Some((served, first)) = self.submit_mounted(path, prefixes, &build, &account.plain)
            else {
                continue;
            };
            let login = account.request(&served);
            let made = account.taken || account.failed;
            let mut others = Vec::new();
            if made {
                others.extend(payload::urlencoded_twin(&login));
                if let Some(named) = with_account_name(&login, &account.plain) {
                    others.extend(payload::urlencoded_twin(&named));
                    others.insert(0, named);
                }
            }
            let others = others
                .iter()
                .filter_map(|attempt| self.submit(attempt, &account.plain));
            for answer in std::iter::once(first).chain(others) {
                if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                    eprintln!(
                        "[verify] user-login path={served} status={:?} cookies={} body[{}]",
                        answer.status,
                        answer.cookies.len(),
                        answer.body.chars().take(200).collect::<String>()
                    );
                }
                if let Some(session) = self.session_in(boot, &answer) {
                    return Some(session);
                }
                // Too many logins: every further one would only be refused as well.
                if answer.status == Some(429) {
                    return account.fresh.clone();
                }
            }
            if !made {
                break;
            }
        }
        account.fresh.clone()
    }

    /// Sends the account request that `build` makes for `path` to where the app serves it: below one
    /// of the `prefixes`. The one that is served moves to the front for the next route. `None` when
    /// the app has no such route anywhere.
    fn submit_mounted(
        &self,
        path: &str,
        prefixes: &mut Vec<String>,
        build: &dyn Fn(&str) -> Attempt,
        plain: &str,
    ) -> Option<(String, Answer)> {
        let mut gated = None;
        for index in 0..prefixes.len() {
            let prefix = prefixes.get(index)?;
            // `/api/admin` + `/api/login`: a path that begins like the prefix is whole already.
            let first = |path: &str| path.split('/').nth(1).map(str::to_owned);
            if !prefix.is_empty() && first(path) == first(prefix) {
                continue;
            }
            let served = format!("{prefix}{path}");
            let Some(answer) = self.submit(&build(&served), plain) else {
                continue;
            };
            match answer.status {
                Some(404 | 405 | 410) => {}
                // A login that refuses the account says so like this, but so does every path below
                // a gate: only when no other place answers.
                Some(401 | 403) => {
                    gated.get_or_insert((served, answer));
                }
                _ => {
                    let prefix = prefixes.remove(index);
                    prefixes.insert(0, prefix);
                    return Some((served, answer));
                }
            }
        }
        gated
    }

    /// The session that a login or sign-up answered with: a token in its body, or a cookie.
    fn session_in(&self, boot: &plan::AuthBootstrap, answer: &Answer) -> Option<SessionCred> {
        let session = self.session_of(boot, answer);
        if session.is_some() {
            self.note_told_token(&answer.body);
        }
        session
    }

    fn session_of(&self, boot: &plan::AuthBootstrap, answer: &Answer) -> Option<SessionCred> {
        let token = payload::extract_bearer_token(&answer.body)
            .or_else(|| opaque_token(&answer.body).filter(|_| answer.accepted()));
        if let Some(token) = token {
            // What this account's browser has for a cookie: the one that the login set besides, and
            // the token under the name that the gate reads.
            let named = format!("{}={token}", boot.cookie);
            let cookies = match payload::session_cookie_pair(&answer.cookies) {
                Some(set) if boot.cookie.is_empty() || has_the_cookie(&set, &named) => set,
                Some(set) => format!("{named}; {set}"),
                // A gate that reads no cookie has no name for one.
                None if boot.cookie.is_empty() => String::new(),
                None => named,
            };
            return Some(SessionCred::Bearer {
                cookies,
                token,
                headers: token_headers(&self.root),
            });
        }
        let pair = payload::session_cookie_pair(&answer.cookies).filter(|_| answer.accepted())?;
        Some(SessionCred::Cookie { pair })
    }

    pub(super) fn obtain_default_session(&self, boot: &plan::AuthBootstrap) -> Option<SessionCred> {
        // An app whose inbound Web-UI/login password is read from an environment variable runs, in the
        // sandbox, with that variable set to the strong filler the sandbox plants to satisfy the
        // credential precondition (see `credential_env`). The deployment is therefore configured with
        // that exact secret, so the app's own login route accepts it: log in with the credential the
        // running deployment was configured with, before the published first-run defaults. This is the
        // real secret the sandbox set, never a forged token, and it is tried first so a rate-limited
        // login route is not exhausted before the configured credential is reached.
        let mut passwords = vec![STRONG_FILLER_SECRET.to_owned()];
        passwords.extend(template_login_passwords(&self.root));
        for password in payload::default_login_passwords() {
            if !passwords.iter().any(|candidate| candidate == password) {
                passwords.push((*password).to_owned());
            }
        }
        for path in &boot.login_paths {
            for password in &passwords {
                let attempt = payload::default_login_post(path, password);
                let Some((body, status, cookies)) = self.fetch_meta(&attempt) else {
                    continue;
                };
                if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                    eprintln!(
                        "[verify] default-login path={path} status={status:?} cookies={} body[{}]",
                        cookies.len(),
                        body.chars().take(300).collect::<String>()
                    );
                }
                if let Some(pair) = payload::session_cookie_pair(&cookies) {
                    return Some(SessionCred::Cookie { pair });
                }
                if let Some(token) = payload::extract_bearer_token(&body) {
                    let name = if boot.cookie.is_empty() {
                        "token"
                    } else {
                        &boot.cookie
                    };
                    return Some(SessionCred::Bearer {
                        cookies: format!("{name}={token}"),
                        token,
                        headers: Vec::new(),
                    });
                }
            }
        }
        None
    }

    /// A session for a route whose source shows no gate, when the running app asks for one all the
    /// same (a global middleware, a gateway in front of the router). `None` when it does not ask, or
    /// when no way in was found: then the finding's requests are watched, and end after a few equal
    /// refusals.
    pub(super) fn session_when_asked(&self, probe: &Probe) -> Option<SessionCred> {
        if probe.method.is_remote_call()
            || probe.class == jss_core::VulnClass::JwtForgery
            || !self.asks_for_a_remedy(probe, None)
        {
            return None;
        }
        let harmless = remedies::ordinary(payload::benign(probe));
        let (step, ..) = self.answered_step(&harmless)?;
        // Where people sign in, a refusal is the answer to the name and the password that were sent.
        if step != Step::SignIn || oracles::authentication_endpoint(&harmless.target) {
            return None;
        }
        match self.pass_gate(probe, &self.usual_sign_in(), &harmless) {
            Gate::Open(session) => Some(session),
            Gate::WrongRole(_) | Gate::Shut(_) => {
                self.watch_refusals();
                None
            }
        }
    }

    /// The tokens that the proof of a forgeable token sends: with the claims of the app's own one, when
    /// its sign-in gave one, and signed. A private key signs in the app's container.
    pub(super) fn forged_tokens(
        &self,
        probe: &Probe,
        credential: Option<&SessionCred>,
    ) -> Option<plan::TokenForge> {
        let forge = probe.token_forge.as_ref()?;
        let session = match credential {
            Some(SessionCred::Bearer { token, .. }) => token.clone(),
            Some(SessionCred::Cookie { pair }) => pair.clone(),
            _ => String::new(),
        };
        let own = forging::own_token(&session);
        let checked_in = self.sink_binding.as_ref().map(|binding| &binding.file);
        let source = checked_in
            .and_then(|file| std::fs::read_to_string(self.root.join(file)).ok())
            .unwrap_or_default();
        let run = &self.canary.token;
        let contents = forging::contents(own.as_ref().map(|(_, claims)| claims), &source, run);
        let header = own.map_or_else(|| serde_json::json!({ "typ": "JWT" }), |(header, _)| header);
        let plan::TokenForge::Key { pem, alg } = forge else {
            let tokens = forging::signed_here(forge, &header, &contents, run);
            return Some(plan::TokenForge::Ready(tokens));
        };
        let tokens: Vec<_> = contents
            .iter()
            .map(|content| serde_json::json!({ "header": header, "claims": content.claims }))
            .collect();
        let spec = serde_json::json!({ "key": pem, "alg": alg, "tokens": tokens }).to_string();
        let output = self
            .exec(&self.app, &["node", "-e", forging::SIGNER_JS, "--", &spec])
            .ok()?;
        let signed: Vec<(String, String)> = match serde_json::from_slice(&output.stdout) {
            Ok(signed) => signed,
            Err(_) => {
                if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                    let why = String::from_utf8_lossy(&output.stderr);
                    eprintln!("[verify] the key of the code signs nothing: {}", why.trim());
                }
                return None;
            }
        };
        let tokens = signed.into_iter().zip(contents);
        let tokens = tokens.map(|((token, wrong), content)| forging::Token {
            token,
            wrong,
            user: content.user,
            how: forging::BY_KEY,
        });
        Some(plan::TokenForge::Ready(tokens.collect()))
    }

    /// Where the project signs people in and up, for a route whose source names no gate.
    pub(super) fn usual_sign_in(&self) -> plan::AuthBootstrap {
        let (login_paths, register_paths) = plan::project_auth_endpoints(&self.root);
        plan::AuthBootstrap {
            cookie: "token".to_owned(),
            register_paths,
            login_paths,
            default_credentials: false,
            route_gate: true,
        }
    }

    /// Whether the app answers these probes with an authentication challenge (HTTP 401/403, a
    /// redirect commonly used to send anonymous clients to login, or an auth-shaped body). Used to
    /// attempt a login bootstrap only when the route is actually gated, so an app that returns a
    /// normal 2xx response receives no spurious login traffic.
    pub(super) fn auth_challenge(&self, attempts: &[Attempt]) -> bool {
        let Some(attempt) = attempts.first() else {
            return false;
        };
        let Some(first) = self.answer_once_built(attempt) else {
            return false;
        };
        let (_, status, body) = self.answered_from(attempt, first);
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] anonymous-auth-probe status={status:?} body[{}]",
                body.chars().take(200).collect::<String>()
            );
        }
        response_is_auth_challenge(status, &body)
    }
}

/// Whether one of the `name=value` cookies in `set` has the name of `named`.
fn has_the_cookie(set: &str, named: &str) -> bool {
    let name = |pair: &str| pair.split('=').next().unwrap_or_default().trim().to_owned();
    set.split(';').any(|pair| name(pair) == name(named))
}

/// The login and sign-up routes of the plan, or the usual ones where the source names none.
pub(super) fn with_usual_paths(boot: &plan::AuthBootstrap) -> (Vec<String>, Vec<String>) {
    let or = |found: &[String], usual: &[&str]| -> Vec<String> {
        if found.is_empty() {
            usual.iter().map(|path| (*path).to_owned()).collect()
        } else {
            found.to_vec()
        }
    };
    (
        or(&boot.login_paths, &["/login", "/signin"]),
        or(&boot.register_paths, &["/register", "/signup"]),
    )
}

/// Whether an anonymous response is the application's authentication refusal. Some applications
/// deliberately return a generic 5xx error instead of 401/403 so the route does not disclose its
/// authentication state (`Blocked illegal activity`, `session required`). Recognize those explicit
/// refusal messages without treating an arbitrary server error as an auth challenge.
fn response_is_auth_challenge(status: Option<u16>, body: &str) -> bool {
    if matches!(status, Some(300..=399) | Some(401) | Some(403)) {
        return true;
    }
    let lower = body.to_ascii_lowercase();
    lower.contains("unauthorized")
        || lower.contains("authentication required")
        || lower.contains("login required")
        || lower.contains("requirelogin")
        || (lower.contains("session")
            && (lower.contains("required")
                || lower.contains("missing")
                || lower.contains("invalid")))
        || lower.contains("blocked illegal activity")
}

#[cfg(test)]
mod tests {
    use super::response_is_auth_challenge;

    #[test]
    fn explicit_auth_refusals_are_recognized_without_classifying_arbitrary_failures() {
        assert!(response_is_auth_challenge(Some(401), ""));
        assert!(response_is_auth_challenge(
            Some(500),
            "Error: Blocked illegal activity by 127.0.0.1"
        ));
        assert!(response_is_auth_challenge(
            Some(400),
            "A valid session is required"
        ));
        assert!(!response_is_auth_challenge(
            Some(500),
            "database connection failed"
        ));
        assert!(!response_is_auth_challenge(Some(200), "login"));
    }
}

//! What a page of the app itself sends and a page of another site cannot: its CSRF token, its
//! origin, a header of the app's own. An app that asks for one of these refuses every other client,
//! and that refusal says nothing about who may use the route.
//!
//! Every client but a browser on a foreign page can send them. So the requests of the verifier have
//! them once the app has asked, except where they stand for such a page.

use super::*;
use crate::verify::plan;
use crate::verify::reach::{self, FormToken, Step};

/// What the app's refusals have told so far.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct OwnPage {
    /// The CSRF token that the app gave out.
    token: Option<FormToken>,
    /// The one that the answer to a login named beside the session.
    told: Option<String>,
    origin: Option<Origin>,
    headers: Vec<(String, String)>,
    /// The refusals, by their words, that none of this has helped with.
    spent: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Origin {
    /// The address that the request goes to.
    ItsOwn,
    Named(String),
}

impl OwnPage {
    /// The app starts anew: its token is gone, what it asks for is not.
    pub(super) fn forget_token(&mut self) {
        self.token = None;
        self.told = None;
    }
}

/// What was tried already for one request.
#[derive(Default)]
struct Tried {
    token_at_hand: bool,
    token_of_a_page: bool,
    headers: bool,
    browser: bool,
    origins: Option<std::vec::IntoIter<Option<Origin>>>,
}

enum Next {
    /// The answer is no refusal of this kind.
    Passed,
    /// It is one, and there is nothing left to try.
    Spent,
    Again,
}

/// Where apps hand out their CSRF token when the form has no page of its own.
const TOKEN_PAGES: [&str; 8] = [
    "/",
    "/login",
    "/csrf-token",
    "/api/csrf-token",
    "/api/csrf",
    "/api/auth/csrf",
    "/api/auth/csrf-token",
    "/api/health",
];

const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";

impl Session {
    /// The app's answer to `attempt`: its body, status and cookies, past a check of this kind.
    pub(super) fn answered(&self, attempt: &Attempt) -> Option<(String, Option<u16>, Vec<String>)> {
        let first = self.fetch_meta(attempt)?;
        let read = |(body, status, _): &(String, Option<u16>, Vec<String>)| (*status, body.clone());
        Some(self.past_the_page_check(attempt, first, read, || self.fetch_meta(attempt)))
    }

    /// How far `attempt` gets, with the status and the beginning of its answer, past such a check.
    pub(super) fn answered_step(&self, attempt: &Attempt) -> Option<(Step, Option<u16>, String)> {
        let first = self.whole_answer(attempt)?;
        let (step, status, body) = self.answered_from(attempt, first);
        Some((step, status, body.chars().take(400).collect()))
    }

    /// The same for a request that had its `first` answer already.
    pub(super) fn answered_from(
        &self,
        attempt: &Attempt,
        first: (Step, Option<u16>, String),
    ) -> (Step, Option<u16>, String) {
        let read = |(_, status, body): &(Step, Option<u16>, String)| (*status, body.clone());
        self.past_the_page_check(attempt, first, read, || self.whole_answer(attempt))
    }

    /// The last answer to a request whose first one was `answer`. What the app's page has is added,
    /// one thing after the other, for all further requests; what did not help is taken back.
    fn past_the_page_check<T>(
        &self,
        attempt: &Attempt,
        mut answer: T,
        read: impl Fn(&T) -> (Option<u16>, String),
        send: impl Fn() -> Option<T>,
    ) -> T {
        if !from_an_own_page(attempt, self.vantage.get()) {
            return answer;
        }
        let before = self.own_page.borrow().clone();
        let mut tried = Tried::default();
        loop {
            let (status, body) = read(&answer);
            match self.next_of_the_page(attempt, status, &body, &mut tried) {
                Next::Again => match send() {
                    Some(next) => answer = next,
                    None => break,
                },
                Next::Passed => break,
                Next::Spent => {
                    let mut page = self.own_page.borrow_mut();
                    page.origin.clone_from(&before.origin);
                    page.headers.clone_from(&before.headers);
                    page.spent.push(ways_in::words_of(&body));
                    break;
                }
            }
        }
        let page = self.own_page.borrow();
        for (remedy, changed) in [
            ("csrf", page.token != before.token),
            ("origin", page.origin != before.origin),
            ("header", page.headers != before.headers),
        ] {
            if changed {
                reach::helped(remedy);
            }
        }
        answer
    }

    fn next_of_the_page(
        &self,
        attempt: &Attempt,
        status: Option<u16>,
        body: &str,
        tried: &mut Tried,
    ) -> Next {
        let token = attempt.verb != "GET" && reach::asks_for_form_token(status, body);
        if token {
            if !std::mem::replace(&mut tried.token_at_hand, true)
                && let Some(token) = self.token_at_hand(attempt)
            {
                self.own_page.borrow_mut().token = Some(token);
                return Next::Again;
            }
            if !std::mem::replace(&mut tried.token_of_a_page, true)
                && let Some(token) = self.token_of_a_page(attempt)
            {
                self.own_page.borrow_mut().token = Some(token);
                return Next::Again;
            }
        }
        // The same words again, for which nothing helped before.
        if self
            .own_page
            .borrow()
            .spent
            .contains(&ways_in::words_of(body))
        {
            return Next::Passed;
        }
        let refused = matches!(status, Some(400 | 401 | 403 | 422));
        let named = refused.then(|| reach::named_header(body)).flatten();
        // The words alone say little: the check in front of them says what it looks at.
        let looked_up = matches!(status, Some(400 | 403)) && body.len() < 2_000;
        if !std::mem::replace(&mut tried.headers, true) {
            let mut wanted: Vec<(String, String)> = Vec::new();
            if let Some((name, value)) = &named {
                let value = plan::header_value(self.sources(), name).unwrap_or(value.clone());
                wanted.push((name.clone(), value));
            } else if looked_up {
                wanted = plan::page_headers(self.sources(), body);
            }
            let mut page = self.own_page.borrow_mut();
            wanted.retain(|(name, _)| {
                let known = |(known, _): &(String, String)| known.eq_ignore_ascii_case(name);
                !page.headers.iter().any(known)
            });
            if !wanted.is_empty() {
                page.headers.extend(wanted);
                return Next::Again;
            }
        }
        let browser = reach::asks_for_a_browser(status, body);
        if browser && !std::mem::replace(&mut tried.browser, true) {
            let agent = ("User-Agent".to_owned(), BROWSER.to_owned());
            self.own_page.borrow_mut().headers.push(agent);
            return Next::Again;
        }
        // An app that lets in some origins only may break at another one.
        let broken = tried.origins.is_some() && status.is_none_or(|status| status >= 500);
        let origin = token
            || broken
            || reach::asks_for_own_origin(status, body)
            || looked_up && plan::checks_the_origin(self.sources(), body);
        if origin {
            let next = tried
                .origins
                .get_or_insert_with(|| self.origins().into_iter())
                .next();
            if let Some(next) = next {
                self.own_page.borrow_mut().origin = next;
                return Next::Again;
            }
        }
        if token || named.is_some() || browser || origin {
            Next::Spent
        } else {
            Next::Passed
        }
    }

    /// The origins to try, other than the present one: the address of the app, then those that it is
    /// told to let in.
    fn origins(&self) -> Vec<Option<Origin>> {
        let known = plan::own_origins(&self.app_settings(), self.sources());
        let present = self.own_page.borrow().origin.clone();
        std::iter::once(None)
            .chain(std::iter::once(Some(Origin::ItsOwn)))
            .chain(known.into_iter().map(|origin| Some(Origin::Named(origin))))
            .filter(|origin| *origin != present)
            .collect()
    }

    /// A CSRF token that the sender has already: from the answer to the login, or from a cookie that
    /// the app compares with a header.
    fn token_at_hand(&self, refused: &Attempt) -> Option<FormToken> {
        let cookies: Vec<String> = refused
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, pairs)| pairs.split(';'))
            .map(|pair| pair.trim().to_owned())
            .collect();
        let page = self.own_page.borrow();
        let known = page.token.as_ref().map(|known| known.token.as_str());
        reach::form_token_of_cookies(&cookies)
            .into_iter()
            .chain(page.told.clone())
            .find(|token| Some(token.as_str()) != known)
            .map(|token| FormToken {
                token,
                ..FormToken::default()
            })
    }

    /// The CSRF token that a page of the app has, also in place of one that the app no longer takes.
    /// The page is asked as whom the request was refused: a token is often good for one session only.
    fn token_of_a_page(&self, refused: &Attempt) -> Option<FormToken> {
        let signed: Vec<(String, String)> = refused
            .headers
            .iter()
            .filter(|(name, _)| {
                ["cookie", "authorization"].contains(&name.to_ascii_lowercase().as_str())
            })
            .cloned()
            .collect();
        let ask = |page: &str| {
            let (body, _, cookies) = self.fetch_meta(&Attempt {
                verb: "GET",
                target: page.to_owned(),
                body: None,
                headers: signed.clone(),
                signal: payload::Signal::InResponse,
            })?;
            reach::form_token(&body, &cookies)
        };
        let found = reach::aside(|| {
            let mut pages = pages_above(&refused.target);
            pages.extend(TOKEN_PAGES.map(str::to_owned));
            let known = pages.iter().find_map(|page| ask(page));
            known.or_else(|| {
                let routes = plan::form_token_routes(self.sources());
                if routes.is_empty() {
                    return None;
                }
                let prefixes = self.prefixes();
                routes
                    .iter()
                    .flat_map(|route| {
                        prefixes
                            .iter()
                            .map(move |prefix| format!("{prefix}{route}"))
                    })
                    .take(24)
                    .filter(|page| !pages.contains(page))
                    .find_map(|page| ask(&page))
            })
        })?;
        (self.own_page.borrow().token.as_ref() != Some(&found)).then_some(found)
    }

    /// The answer to a login may name the CSRF token of the new session.
    pub(super) fn note_told_token(&self, body: &str) {
        let told = serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|body| reach::named_form_token(body.as_object()?, 2));
        if told.is_some() {
            self.own_page.borrow_mut().told = told;
        }
    }

    /// `attempt` as a page of the app sends it, as far as the app has asked for that.
    pub(super) fn with_page_headers(&self, attempt: &Attempt) -> Option<Attempt> {
        let page = self.own_page.borrow();
        let nothing = page.origin.is_none() && page.headers.is_empty();
        let sent = |name: &str| {
            let sent = |(sent, _): &(String, String)| sent.eq_ignore_ascii_case(name);
            attempt.headers.iter().any(sent)
        };
        if nothing || !from_an_own_page(attempt, self.vantage.get()) || sent("origin") {
            return None;
        }
        let mut with = attempt.clone();
        if let Some(origin) = &page.origin {
            let origin = match origin {
                Origin::Named(origin) => origin.clone(),
                Origin::ItsOwn => {
                    let scheme = if self.tls { "https" } else { "http" };
                    let host = match self.vantage.get() {
                        Vantage::Remote => "localhost",
                        _ => "127.0.0.1",
                    };
                    format!("{scheme}://{host}:{}", self.port_of_route())
                }
            };
            let referer = format!("{origin}/");
            for (name, value) in [
                ("Origin", origin.as_str()),
                ("Referer", referer.as_str()),
                ("Sec-Fetch-Site", "same-origin"),
                ("Sec-Fetch-Mode", "cors"),
            ] {
                if !sent(name) {
                    with.headers.push((name.to_owned(), value.to_owned()));
                }
            }
        }
        let own = page.headers.iter().filter(|(name, _)| !sent(name));
        with.headers.extend(own.cloned());
        Some(with)
    }

    /// `attempt` with the token that the app gave out, and the cookies that go with it.
    pub(super) fn with_form_token(&self, attempt: &Attempt) -> Option<Attempt> {
        let page = self.own_page.borrow();
        let token = page.token.as_ref()?;
        may_carry_form_token(attempt.verb, self.vantage.get())
            .then(|| add_form_token(attempt, token))
    }
}

/// Whether `attempt` may stand for a request of the app's own page. Not one that comes from a page of
/// another site or from a link, by where it is sent from or by what its proof looks for.
fn from_an_own_page(attempt: &Attempt, vantage: Vantage) -> bool {
    !matches!(attempt.verb, "MCP" | "SOCKET")
        && matches!(vantage, Vantage::Local | Vantage::Remote)
        && !matches!(
            attempt.signal,
            Signal::RedirectsTo(_) | Signal::CrossOriginCredentialed(_)
        )
}

/// The page at the path of a request, and those above it: `/admin/products/new`, `/admin/products`,
/// `/admin`.
fn pages_above(target: &str) -> Vec<String> {
    const MAX_PAGES: usize = 3;
    let mut path = target.split('?').next().unwrap_or_default();
    let mut pages = Vec::new();
    while !path.is_empty() && path != "/" && pages.len() < MAX_PAGES {
        pages.push(path.to_owned());
        path = path.rsplit_once('/').map_or("", |(above, _)| above);
    }
    pages
}

/// Only a client of the app itself has read its token: a request that a foreign page makes a
/// visitor's browser send goes without, or a CSRF check would look as if it did not hold.
fn may_carry_form_token(verb: &str, vantage: Vantage) -> bool {
    !matches!(verb, "GET" | "HEAD" | "MCP" | "SOCKET")
        && matches!(vantage, Vantage::Local | Vantage::Remote)
}

fn add_form_token(attempt: &Attempt, token: &FormToken) -> Attempt {
    let mut with = attempt.clone();
    for name in ["X-CSRF-Token", "X-XSRF-TOKEN", "CSRF-Token"] {
        if with
            .headers
            .iter()
            .all(|(sent, _)| !sent.eq_ignore_ascii_case(name))
        {
            with.headers.push((name.to_owned(), token.token.clone()));
        }
    }
    let form = with.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type")
            && value.starts_with("application/x-www-form-urlencoded")
    });
    if form && let Some(body) = &mut with.body {
        let value: String = token
            .token
            .bytes()
            .map(|byte| {
                if byte.is_ascii_alphanumeric() {
                    char::from(byte).to_string()
                } else {
                    format!("%{byte:02X}")
                }
            })
            .collect();
        body.push_str(&format!("&_csrf={value}"));
        let named = token.field.as_deref().filter(|field| {
            *field != "_csrf"
                && field
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        });
        if let Some(field) = named {
            body.push_str(&format!("&{field}={value}"));
        }
    }
    let sent = with
        .headers
        .iter_mut()
        .find(|(name, _)| name.eq_ignore_ascii_case("cookie"));
    match sent {
        Some((_, value)) => {
            for pair in &token.cookies {
                let name = pair.split('=').next().unwrap_or_default();
                // The session of a signed-in user stays the one that the login gave.
                if !value.split(';').any(|sent| {
                    sent.trim()
                        .split('=')
                        .next()
                        .is_some_and(|sent| sent == name)
                }) {
                    value.push_str(&format!("; {pair}"));
                }
            }
        }
        None if !token.cookies.is_empty() => {
            with.headers
                .push(("Cookie".to_owned(), token.cookies.join("; ")));
        }
        None => {}
    }
    with
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_from_a_foreign_page_never_carries_what_the_own_page_has() {
        assert!(may_carry_form_token("POST", Vantage::Local));
        assert!(may_carry_form_token("DELETE", Vantage::Remote));
        assert!(!may_carry_form_token("GET", Vantage::Local));
        assert!(!may_carry_form_token("POST", Vantage::CrossOrigin));
        let attempt = |signal: Signal| Attempt {
            verb: "GET",
            target: "/go".to_owned(),
            body: None,
            headers: Vec::new(),
            signal,
        };
        let plain = attempt(Signal::InResponse);
        assert!(from_an_own_page(&plain, Vantage::Local));
        assert!(!from_an_own_page(&plain, Vantage::CrossOrigin));
        assert!(!from_an_own_page(&plain, Vantage::Rebinding));
        // A link leads to a redirect, from anywhere.
        let link = attempt(Signal::RedirectsTo("http://jss-marker/".to_owned()));
        assert!(!from_an_own_page(&link, Vantage::Local));
    }

    #[test]
    fn a_form_token_rides_along_and_the_session_stays() {
        let attempt = |kind: &str, body: &str, cookie: Option<&str>| Attempt {
            verb: "POST",
            target: "/api/login".to_owned(),
            body: Some(body.to_owned()),
            headers: std::iter::once(("Content-Type".to_owned(), kind.to_owned()))
                .chain(cookie.map(|cookie| ("Cookie".to_owned(), cookie.to_owned())))
                .collect(),
            signal: payload::Signal::InResponse,
        };
        let token = FormToken {
            token: "to+ken-12".to_owned(),
            cookies: vec!["_csrf=aa".to_owned(), "sid=visitor".to_owned()],
            field: Some("csrfToken".to_owned()),
        };
        let header = |attempt: &Attempt, wanted: &str| {
            attempt
                .headers
                .iter()
                .find(|(name, _)| name == wanted)
                .map(|(_, value)| value.clone())
        };
        let json = add_form_token(
            &attempt("application/json", "{\"a\":1}", Some("sid=user")),
            &token,
        );
        assert_eq!(header(&json, "X-CSRF-Token").as_deref(), Some("to+ken-12"));
        assert_eq!(
            header(&json, "Cookie").as_deref(),
            Some("sid=user; _csrf=aa")
        );
        assert_eq!(json.body.as_deref(), Some("{\"a\":1}"));
        let form = add_form_token(
            &attempt("application/x-www-form-urlencoded", "a=1", None),
            &token,
        );
        assert_eq!(
            form.body.as_deref(),
            Some("a=1&_csrf=to%2Bken%2D12&csrfToken=to%2Bken%2D12")
        );
        assert_eq!(
            header(&form, "Cookie").as_deref(),
            Some("_csrf=aa; sid=visitor")
        );
    }

    #[test]
    fn a_token_is_looked_for_on_the_pages_above_a_route_too() {
        assert_eq!(
            pages_above("/admin/products/new?x=1"),
            ["/admin/products/new", "/admin/products", "/admin"]
        );
        assert!(pages_above("/").is_empty());
    }
}

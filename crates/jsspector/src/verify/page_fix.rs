//! The change by rule for a request that chooses what a headless browser asks for.
//!
//! A browser goes on by itself from the address that it is given: to a redirect, a frame, a picture.
//! So a look at that address is not enough. The browser gets a small proxy of the program instead,
//! which connects to public addresses only, and `goto` only addresses of the web: no proxy sees
//! `file:`.
//!
//! What is refused becomes an empty page, not an error: many a handler has no `catch`, and would take
//! the program down with it.

use std::ops::Range;

use jss_core::{Finding, VulnClass};

use super::page_input::PageInput;
use super::recipe_runtime::{
    ADDED, PUBLIC_LOOKUP, call_arguments, leading_expression, object_tail_insertion, with_helper,
    with_plain_names,
};
use super::sink_binding::{expression_range, is_code_offset, line_col_offset};

/// Stands for what the library takes the address of the proxy as.
const GIVEN: &str = "GIVEN";

const PUBLIC_PROXY: &str = r"// A proxy for the browser that connects to public addresses only: a redirect, a frame or a picture of a
// page may lead anywhere, too.
let __jss_startedProxy«: Promise<any> | undefined»;
function __jss_publicProxy()«: Promise<any>» {
  if (__jss_startedProxy) return __jss_startedProxy;
  const proxy = __jss_http.createServer((request, response) => {
    const refuse = () => response.writeHead(403).end();
    let target;
    try {
      target = __jss_publicUrl(request.url);
    } catch (error) {
      refuse();
      return;
    }
    const { method, headers } = request;
    const options = { method, headers, agent: false, lookup: __jss_publicLookup };
    const onward = __jss_http.request(target, options, (answer) => {
      response.writeHead(answer.statusCode || 502, answer.headers);
      answer.on('error', () => response.destroy());
      answer.pipe(response);
    });
    onward.on('error', ({ message }) => {
      if (message === 'blocked address') refuse();
      else response.destroy();
    });
    request.pipe(onward);
  });
  // HTTPS and WebSockets.
  proxy.on('connect', (request, socket, head) => {
    let target;
    try {
      target = __jss_publicUrl(`https://${request.url}`);
    } catch (error) {
      socket.destroy();
      return;
    }
    const host = target.hostname.replace(/^\[|\]$/g, '');
    const port = Number(target.port) || 443;
    const onward = __jss_net.connect({ host, port, lookup: __jss_publicLookup }, () => {
      socket.write('HTTP/1.1 200 OK\r\n\r\n');
      onward.write(head);
      onward.pipe(socket).pipe(onward);
    });
    onward.on('error', () => socket.destroy());
    socket.on('error', () => onward.destroy());
  });
  proxy.unref();
  __jss_startedProxy = new Promise((resolve, reject) => {
    proxy.on('error', reject);
    proxy.listen(0, '127.0.0.1', () => {
      const { port } = proxy.address()« as __jss_net.AddressInfo»;
      resolve(GIVEN);
    });
  });
  return __jss_startedProxy;
}";

const WEB_URL: &str = r"// The address for `goto`: a browser opens files as well, and no proxy sees that.
function __jss_webUrl(raw«: any»)«: string» {
  const { protocol, href } = new URL(String(raw));
  return ['http:', 'https:'].includes(protocol) ? href : 'about:blank';
}";

/// The two families of libraries, by what they call the proxy.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Library {
    Puppeteer,
    Playwright,
}

/// The whole file with the change; `None` where the browser is started elsewhere, or in a way that is not
/// one of the plain ones.
pub(super) fn candidate(finding: &Finding, file: &str, original: &str) -> Option<String> {
    if finding.class != VulnClass::Ssrf {
        return None;
    }
    let input = PageInput::of(finding)?;
    if shows_pages_of_its_own(original) {
        return None;
    }
    let (open, library) = launch(original)?;
    let mut edits = vec![with_proxy(original, open, library)?];
    if input == PageInput::Address {
        let at = line_col_offset(original, finding.sink.line, finding.sink.col)?;
        let (start, end) = expression_range(original, at, &finding.sink.api)?;
        let call = original.get(start..end)?;
        let (address, _) = jss_frontend::call_arguments(call)?.into_iter().next()?;
        let value = call.get(address.clone())?;
        edits.push((
            start + address.start..start + address.end,
            format!("{ADDED}webUrl({value})"),
        ));
    }
    edits.sort_by_key(|(range, _)| std::cmp::Reverse(range.start));
    let mut changed = original.to_owned();
    for (range, text) in edits {
        changed.replace_range(range, &text);
    }
    let given = match library {
        Library::Puppeteer => {
            "[`--proxy-server=http://127.0.0.1:${port}`, '--proxy-bypass-list=<-loopback>']"
        }
        Library::Playwright => "{ server: `http://127.0.0.1:${port}` }",
    };
    let mut helper = format!("{PUBLIC_LOOKUP}\n\n{}", PUBLIC_PROXY.replace(GIVEN, given));
    if input == PageInput::Address {
        helper.push_str("\n\n");
        helper.push_str(WEB_URL);
    }
    let modules = ["dns", "http", "net"];
    let changed = with_helper(file, original, &changed, &modules, &helper);
    Some(with_plain_names(original, &changed))
}

/// Whether the program names a page of this computer, which its browser may have to show: that would not
/// come through.
fn shows_pages_of_its_own(source: &str) -> bool {
    let pages = [
        "http://localhost",
        "http://127.0.0.1",
        "http://0.0.0.0",
        "file://",
    ];
    // What it writes to its log, the base of the request's own address, and who may ask it.
    let others = [
        "console.",
        "log(",
        "log.",
        "logger",
        "listen(",
        "req.url",
        "request.url",
        "origin",
        "cors",
    ];
    source.lines().any(|line| {
        let code = line.trim_start().to_ascii_lowercase();
        pages.iter().any(|page| code.contains(page))
            && !code.starts_with(['/', '*'])
            && !others.iter().any(|word| code.contains(word))
    })
}

/// Where the arguments of the one call that starts the browser open: `await puppeteer.launch(`. Where
/// another file does that, a context of Playwright takes a proxy as well: `await browser.newContext(`.
fn launch(source: &str) -> Option<(usize, Library)> {
    let calls = |method: &'static str| {
        let calls = source.match_indices(method).map(|(at, _)| at);
        let calls = calls.filter(|at| is_code_offset(source, *at));
        calls.filter_map(|at| Some((at, library_of(source, receiver(source, at))?)))
    };
    // Another browser would not get the proxy.
    let others = [
        ".connect(",
        ".connectOverCDP(",
        ".launchPersistentContext(",
        ".launchServer(",
    ];
    if others.iter().any(|method| calls(method).next().is_some()) {
        return None;
    }
    let one = |mut calls: Vec<(usize, Library)>| calls.pop().filter(|_| calls.is_empty());
    let started: Vec<_> = calls(".launch(").collect();
    let (at, library, name) = if started.is_empty() {
        let contexts = source.match_indices(".newContext(").map(|(at, _)| at);
        let contexts = contexts.filter(|at| is_code_offset(source, *at));
        let contexts = contexts.map(|at| (at, Library::Playwright)).collect();
        one(contexts).map(|(at, library)| (at, library, ".newContext"))?
    } else {
        one(started).map(|(at, library)| (at, library, ".launch"))?
    };
    let before = source.get(..at - receiver(source, at).len())?;
    let waits = before.trim_end().ends_with("await");
    waits.then_some((at + name.len(), library))
}

/// The name before the `.` at `at`: `puppeteer`, `playwright.chromium`.
fn receiver(source: &str, at: usize) -> &str {
    let before = &source[..at];
    let part = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$' | '.');
    before.rfind(|ch| !part(ch)).map_or(before, |end| {
        before[end..].trim_start_matches(|ch| !part(ch))
    })
}

fn library_of(source: &str, name: &str) -> Option<Library> {
    let last = name.rsplit('.').next().unwrap_or_default();
    if ["chromium", "firefox", "webkit"].contains(&last) {
        return Some(Library::Playwright);
    }
    // `chromium.puppeteer` of `chrome-aws-lambda` is one as well.
    let puppeteer = last == "puppeteer" || is_imported(source, last, &["puppeteer"]);
    puppeteer.then_some(Library::Puppeteer)
}

/// Whether a line of `source` imports `name` from a package with one of these words in its name.
fn is_imported(source: &str, name: &str, packages: &[&str]) -> bool {
    let imports = |line: &str| {
        (line.contains("require(") || line.contains("import"))
            && contains_word(line, name)
            && packages.iter().any(|package| line.contains(package))
    };
    !name.is_empty() && source.lines().any(imports)
}

/// The change that hands the browser its proxy, in the call whose arguments open at `open`.
fn with_proxy(source: &str, open: usize, library: Library) -> Option<(Range<usize>, String)> {
    let proxy = format!("await {ADDED}publicProxy()");
    let field = match library {
        Library::Puppeteer => format!("args: {proxy}"),
        Library::Playwright => format!("proxy: {proxy}"),
    };
    let arguments = call_arguments(source, open)?;
    let [object] = arguments.as_slice() else {
        let none = arguments.is_empty();
        return none.then(|| (open + 1..open + 1, format!("{{ {field} }}")));
    };
    let written = source.get(object.clone())?;
    let dense: String = written.split_whitespace().collect();
    // What `...options` holds nobody sees here.
    if !written.starts_with('{')
        || written.contains("proxy")
        || dense.contains("{...")
        || dense.contains(",...") && !dense.contains("args:[")
    {
        return None;
    }
    if library == Library::Playwright || !contains_word(written, "args") {
        return object_tail_insertion(source, object, &field);
    }
    // The end of the list that is there: `args: ['--no-sandbox']`.
    let key = written.find("args:")?;
    let list = written[key + "args:".len()..].trim_start();
    let begins = object.start + written.len() - list.len();
    let list = leading_expression(list).trim_end();
    if !written[..key].trim_end().ends_with(['{', ',']) {
        return None;
    }
    let more = format!("...(await {ADDED}publicProxy())");
    // The list that comes with a browser for a serverless function.
    let packages = ["@sparticuz/chromium", "chrome-aws-lambda"];
    if let Some(name) = list.strip_suffix(".args")
        && is_imported(source, name, &packages)
    {
        return Some((begins..begins + list.len(), format!("[...{list}, {more}]")));
    }
    let items = list.strip_prefix('[')?.strip_suffix(']')?.trim_end();
    if items.lines().any(is_with_comment) {
        return None;
    }
    let more = match items {
        "" => more,
        items if items.ends_with(',') => format!(" {more}"),
        _ => format!(", {more}"),
    };
    let at = begins + 1 + items.len();
    Some((at..at, more))
}

fn contains_word(text: &str, word: &str) -> bool {
    let part = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$');
    text.match_indices(word)
        .any(|(at, _)| !text[..at].ends_with(part) && !text[at + word.len()..].starts_with(part))
}

/// Whether something of ours at the end of the line would be part of a comment.
fn is_with_comment(line: &str) -> bool {
    line.contains("// ") || line.contains("/*") || line.trim_start().starts_with("//")
}

/// What a model is told that repairs a finding at the page of a browser; `None` for any other.
pub(super) fn guidance(finding: &Finding) -> Option<String> {
    let input = PageInput::of(finding)?;
    let what = match input {
        PageInput::Address => {
            "The request chooses the address that a headless browser goes to. Let `goto` take `http:` \
             and `https:` only: a browser also reads `file:`."
        }
        PageInput::Markup { text: false } => {
            "The request gives the markup that a headless browser shows, and the browser asks for the \
             pictures, frames, styles and scripts in it by itself. Keep what an ordinary document \
             shows, also its pictures from public addresses."
        }
        PageInput::Markup { text: true } => {
            "A value of the request stands in the markup that a headless browser shows, and the \
             browser asks for the pictures and frames that the value brings along. Where the value is \
             text, write it as text: replace `&`, `<`, `>`, `\"` and `'` by their entities at every \
             place where a value of the request gets into the markup. That alone is the repair then."
        }
    };
    Some(format!(
        "\n{what}\nA look at an address before the browser gets it is not enough: the browser follows \
         redirects, loads frames and pictures, and looks up every name again. Hand it a proxy that \
         connects to public addresses only. This is a small server of `node:http` in this file, on \
         127.0.0.1 with a free port, `unref()`ed and started once: it answers plain requests, and \
         `CONNECT` for HTTPS, with `http.request` and `net.connect` whose `lookup` refuses a name \
         with an address that is not public, and it refuses such an address written as a literal, \
         for which no lookup is made. Block loopback, private, link-local, carrier-grade NAT, \
         multicast, reserved, IPv4-mapped IPv6 and IPv6 local ranges. What it refuses it answers with \
         403: a connection that is closed makes `goto` fail, and a handler without a `catch` then ends \
         the program. Puppeteer takes the proxy as \
         `args: ['--proxy-server=http://127.0.0.1:<port>', '--proxy-bypass-list=<-loopback>']` of \
         `launch`, Playwright as `proxy: {{ server }}`. Where another file starts the browser, give it \
         to a context of its own: `browser.newContext({{ proxy: {{ server }} }})` in Playwright, \
         `browser.createBrowserContext({{ proxyServer, proxyBypassList: ['<-loopback>'] }})` in \
         Puppeteer, and close that context with the page. `page.route` of Playwright is not called \
         for a redirect. Where the program has the sites that it shows in a list, compare the host \
         with that list as well. Do not take the feature away.\n"
    ))
}

/// A browser for a test: it has no page to show, but it asks for the same addresses as a real one.
const STAND_IN: &str = "function standIn(given) {
  // Stands for the browser: asks for each address itself, through the proxy that the code gives it.
  const ask = (address, proxy) => new Promise((resolve) => {
    const { host, hostname, port, pathname } = new URL(address);
    if (hostname === 'example.com') return resolve();
    const to = proxy ? new URL(proxy) : { hostname, port };
    const path = proxy ? address : pathname;
    const options = { host: to.hostname, port: to.port || 80, path, headers: { host } };
    http.get(options, (answer) => answer.resume().on('end', resolve)).on('error', resolve);
  });
  return async (options = {}) => {
    const argument = (options.args || []).find((text) => text.startsWith('--proxy-server='));
    const proxy = argument ? argument.split('=')[1] : options.proxy && options.proxy.server;
    const own = {
      goto: async (address) => { given.push(String(address)); await ask(address, proxy); },
      setContent: async (html) => {
        given.push(String(html));
        for (const [, address] of String(html).matchAll(/<(?:img|iframe)[^>]*src=\"([^\"]+)/g)) await ask(address, proxy);
      },
      title: async () => 'title',
      close: async () => undefined,
    };
    const other = async () => Buffer.from('image');
    // `then` would make a promise of the page.
    const page = new Proxy(own, { get: (own, name) => own[name] || (name === 'then' ? undefined : other) });
    const context = { newPage: async () => page, close: async () => undefined };
    return { ...context, newContext: async () => context, createBrowserContext: async () => context };
  };
}
";

/// What a model is told that writes the test for a finding at the page of a browser.
pub(super) fn test_guidance(finding: &Finding) -> Option<String> {
    let input = PageInput::of(finding)?;
    let normal = match input {
        PageInput::Address => {
            "In the normal case the request names `https://example.com/`, and the page is given it"
        }
        PageInput::Markup { text: false } => {
            "In the normal case the markup has a heading and no address, and the page is given it"
        }
        PageInput::Markup { text: true } => {
            "In the normal case the value is a plain word, and the markup that the page is given has it"
        }
    };
    Some(format!(
        "\nThe code drives a headless browser, and the computer that runs the test has none. Put a \
         stand-in in its place before the code is loaded. In CommonJS it is a module of its own, \
         because a library may be an ES module, whose exports cannot be changed: `const library = \
         require.resolve('puppeteer'); require.cache[library] = {{ id: library, filename: library, \
         loaded: true, exports: {{ launch: standIn(given) }} }};`, or `{{ chromium: {{ launch: \
         standIn(given) }} }}` for Playwright. For ES modules set `launch` of the object that the \
         library exports (`puppeteer`, `chromium`), load the code after that with `await import(…)`, \
         and put the old one back at the end. This stand-in works, with `http` imported and `given` as \
         a list of the test; leave out what the code does not call:\n<<<\n{STAND_IN}>>>\nIn the attack \
         cases a server of the test listens on 127.0.0.1 with a free port and notes its requests, the \
         request names it in several spellings, and the assertion is that it was not asked. \
         {normal}.\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::super::code_style::CodeStyle;
    use super::super::recipe_runtime::tests::run_in_node;
    use super::super::rule_fixes::tests::{changed, findings};
    use super::*;

    /// The changed code of a file whose one route has `body`, below the imports of `library`.
    fn fixed(file: &str, library: &str, body: &str) -> Option<String> {
        let source = format!(
            "import express from 'express';\n{library}\n\nconst app = express();\n\n\
             app.get('/shot', async (req, res) => {{\n{body}  res.send('ok');\n}});\n"
        );
        let mut all = changed(file, &source, VulnClass::Ssrf);
        assert!(all.len() < 2, "{source}");
        let changed = all.pop()?;
        assert!(is_code(file, &changed), "{changed}");
        assert!(
            !changed.contains(ADDED) && !changed.contains('«'),
            "{changed}"
        );
        Some(changed)
    }

    /// Whether `source` is without a mistake in its syntax, as the type that the name says.
    fn is_code(file: &str, source: &str) -> bool {
        let folder = tempfile::tempdir().unwrap();
        std::fs::write(folder.path().join(file), source).unwrap();
        let options = jss_core::DiscoverOptions::default();
        let files = jss_core::discover(folder.path(), &options).unwrap().files;
        let pool = jss_frontend::ParsePool::new(None).unwrap();
        let reports = pool.process(&files, jss_core::ClassSet::ALL);
        let clean = |status: &jss_frontend::FileStatus| {
            matches!(
                status,
                jss_frontend::FileStatus::Parsed {
                    syntax_errors: 0,
                    ..
                }
            )
        };
        reports.len() == 1 && reports.iter().all(|report| clean(&report.status))
    }

    const PUPPETEER: &str = "import puppeteer from 'puppeteer';";
    const PLAYWRIGHT: &str = "import { chromium } from 'playwright';";
    const GOTO: &str = "  const page = await browser.newPage();\n  await page.goto(req.query.url, { timeout: 9000 });\n";

    #[test]
    fn a_browser_that_a_request_sends_somewhere_gets_a_proxy() {
        let args = "args: await publicProxy()";
        for (library, launch, expected) in [
            (PUPPETEER, "puppeteer.launch()", format!("puppeteer.launch({{ {args} }})")),
            (
                PUPPETEER,
                "puppeteer.launch({ headless: true })",
                format!("puppeteer.launch({{ headless: true, {args} }})"),
            ),
            (
                PUPPETEER,
                "puppeteer.launch({ args: ['--no-sandbox', '--window-size=9,9'], headless: 'new' })",
                "puppeteer.launch({ args: ['--no-sandbox', '--window-size=9,9', ...(await publicProxy())], headless: 'new' })".to_owned(),
            ),
            (
                PUPPETEER,
                "puppeteer.launch({\n    args: [\n      '--no-sandbox',\n    ],\n  })",
                "puppeteer.launch({\n    args: [\n      '--no-sandbox', ...(await publicProxy())\n    ],\n  })".to_owned(),
            ),
            (
                PLAYWRIGHT,
                "chromium.launch()",
                "chromium.launch({ proxy: await publicProxy() })".to_owned(),
            ),
            (
                PLAYWRIGHT,
                "chromium.launch({ headless: true, args: chromiumArgs })",
                "chromium.launch({ headless: true, args: chromiumArgs, proxy: await publicProxy() })".to_owned(),
            ),
        ] {
            let body = format!("  const browser = await {launch};\n{GOTO}");
            for file in ["a.mjs", "a.ts"] {
                let changed = fixed(file, library, &body).unwrap_or_else(|| panic!("{launch}"));
                assert!(changed.contains(&expected), "{changed}");
                let goto = "page.goto(webUrl(req.query.url), { timeout: 9000 });";
                assert!(changed.contains(goto), "{changed}");
                let is_typed = changed.contains("function publicProxy(): Promise<any> {");
                assert_eq!(is_typed, file == "a.ts", "{changed}");
                let of_puppeteer = changed.contains("'--proxy-bypass-list=<-loopback>'");
                assert_eq!(of_puppeteer, library == PUPPETEER, "{changed}");
            }
        }
        // The browser of a serverless function brings its arguments.
        let body = format!(
            "  const browser = await puppeteer.launch({{\n    args: chromium.args,\n    \
             executablePath: await chromium.executablePath(),\n  }});\n{GOTO}"
        );
        let library =
            "import puppeteer from 'puppeteer-core';\nimport chromium from '@sparticuz/chromium';";
        let changed = fixed("a.mjs", library, &body).unwrap();
        let expected = "    args: [...chromium.args, ...(await publicProxy())],\n";
        assert!(changed.contains(expected), "{changed}");
        // Another file starts the browser.
        let body = "  const context = await browser.newContext({ locale: 'en' });\n  \
                    const page = await context.newPage();\n  await page.goto(req.query.url);\n  \
                    await page.screenshot();\n";
        let changed = fixed("a.mjs", "import { browser } from './browser.js';", body).unwrap();
        let expected = "browser.newContext({ locale: 'en', proxy: await publicProxy() });";
        assert!(changed.contains(expected), "{changed}");
        // A server that names itself in its log, and as the base of what it is asked for.
        let body = format!(
            "  const {{ search }} = new URL(req.url, 'http://localhost');\n  \
             console.log('http://localhost:3000', search);\n  \
             const browser = await puppeteer.launch();\n{GOTO}"
        );
        assert!(fixed("a.mjs", PUPPETEER, &body).is_some());
        // A letter that takes more than one byte in front of the call.
        let body = format!("  const é = puppeteer;\n  const browser = await é.launch();\n{GOTO}");
        assert_eq!(fixed("a.mjs", PUPPETEER, &body), None);
        // Markup has no address that could be looked at: what it asks for goes through the proxy.
        let body = "  const browser = await chromium.launch();\n  const page = await browser.newPage();\n  \
                    await page.setContent(req.query.html);\n";
        let changed = fixed("a.mjs", PLAYWRIGHT, body).unwrap();
        assert!(changed.contains("page.setContent(req.query.html);") && changed.contains("proxy:"));
        assert!(!changed.contains("webUrl"), "{changed}");
    }

    #[test]
    fn a_browser_that_is_started_in_another_way_is_left_to_a_model() {
        for (library, launch) in [
            // Elsewhere without a context, twice, without waiting, or over the network.
            ("import { browser } from './browser.js';", ""),
            (
                PUPPETEER,
                "const browser = await (big ? puppeteer.launch({ slowMo: 1 }) : puppeteer.launch());",
            ),
            (
                "import puppeteer from 'puppeteer';\nconst started = puppeteer.launch();",
                "const browser = await started;",
            ),
            (
                PLAYWRIGHT,
                "const browser = local ? await chromium.launch() : await chromium.connect(address);",
            ),
            // With options that nobody sees, or a proxy of its own.
            (
                PUPPETEER,
                "const browser = await puppeteer.launch(options);",
            ),
            (
                PUPPETEER,
                "const browser = await puppeteer.launch({ ...options });",
            ),
            (
                PUPPETEER,
                "const browser = await puppeteer.launch({ args: chromium.args });",
            ),
            (
                PLAYWRIGHT,
                "const browser = await chromium.launch({ proxy: { server: 'http://proxy' } });",
            ),
            // The browser also shows a page of the program itself.
            (
                PUPPETEER,
                "const browser = await puppeteer.launch();\n  const cover = await browser.newPage();\n  \
                 await cover.goto(`http://localhost:${port}/cover`);",
            ),
        ] {
            let body = format!("  {launch}\n{GOTO}");
            assert_eq!(fixed("a.mjs", library, &body), None, "{launch}");
        }
    }

    #[test]
    fn the_proxy_connects_to_public_addresses_only() {
        let helper = PUBLIC_PROXY.replace(GIVEN, "port");
        let helper = format!("{PUBLIC_LOOKUP}\n\n{helper}");
        let helper = CodeStyle::of("a.js", "a();\n").dressed(&helper);
        // This computer stands for the internet: a test has no other server.
        run_in_node(&format!(
            r#"const assert = require('assert');
const __jss_dns = require('dns');
const __jss_http = require('http');
const __jss_net = require('net');
{helper}
const addresses = {{ 'public.example': '127.0.0.1', 'private.example': '10.0.0.1' }};
__jss_dns.lookup = (name, options, callback) => callback(null, [{{ address: addresses[name], family: 4 }}]);
const refused = __jss_isPublic;
__jss_isPublic = (address) => address === '127.0.0.1' || refused(address);
const seen = [];
const site = __jss_http.createServer((request, response) => {{
  seen.push(`${{request.method}} ${{request.headers.host.split(':')[0]}}${{request.url}}`);
  response.writeHead(203, {{ 'X-Site': 'yes' }});
  request.pipe(response);
}});
const ask = (port, path, body) => new Promise((resolve) => {{
  const options = {{ host: '127.0.0.1', port, path, method: body ? 'POST' : 'GET', headers: {{ host: new URL(path).host }} }};
  const request = __jss_http.request(options, (answer) => {{
    let text = '';
    answer.on('data', (piece) => (text += piece));
    answer.on('end', () => resolve(`${{answer.statusCode}} ${{answer.headers['x-site']}} ${{text}}`));
  }});
  request.on('error', () => resolve('refused'));
  request.end(body);
}});
const through = (port, target) => new Promise((resolve) => {{
  const socket = __jss_net.connect(port, '127.0.0.1');
  let text = '';
  socket.on('connect', () => socket.write(`CONNECT ${{target}} HTTP/1.1\r\nHost: ${{target}}\r\n\r\n`));
  socket.on('data', (piece) => {{
    if (!text) socket.write('GET /tunnel HTTP/1.1\r\nHost: public.example\r\nConnection: close\r\n\r\n');
    text += piece;
  }});
  socket.on('error', () => undefined);
  socket.on('close', () => resolve(text.split('\r\n')[0] || 'refused'));
}});
site.listen(0, '127.0.0.1', async () => {{
  const at = site.address().port;
  const port = await __jss_publicProxy();
  assert.strictEqual(await __jss_publicProxy(), port);
  assert.strictEqual(await ask(port, `http://public.example:${{at}}/a?b=c`, 'text'), '203 yes text');
  assert.strictEqual(await ask(port, `http://private.example:${{at}}/`), '403 undefined ');
  // Nobody listens there: the browser is told so, as without a proxy.
  assert.strictEqual(await ask(port, 'http://public.example:1/'), 'refused');
  assert.strictEqual(await ask(port, 'http://169.254.169.254/latest/'), '403 undefined ');
  assert.strictEqual(await ask(port, 'http://[::1]/'), '403 undefined ');
  assert.strictEqual(await through(port, `public.example:${{at}}`), 'HTTP/1.1 200 OK');
  assert.strictEqual(await through(port, `private.example:${{at}}`), 'refused');
  assert.strictEqual(await through(port, '169.254.169.254:80'), 'refused');
  assert.deepStrictEqual(seen, ['POST public.example/a?b=c', 'GET public.example/tunnel']);
  process.exit(process.exitCode);
}});
process.on('unhandledRejection', (error) => {{ console.error(error); process.exit(1); }});
"#
        ));
    }

    #[test]
    fn the_stand_in_of_a_test_tells_an_open_browser_from_one_with_a_proxy() {
        for library in ["puppeteer", "playwright"] {
            let given = match library {
                "puppeteer" => "[`--proxy-server=http://127.0.0.1:${port}`]",
                _ => "{ server: `http://127.0.0.1:${port}` }",
            };
            let option = if library == "puppeteer" {
                "args"
            } else {
                "proxy"
            };
            let helper = format!("{PUBLIC_LOOKUP}\n\n{}", PUBLIC_PROXY.replace(GIVEN, given));
            let helper = CodeStyle::of("a.js", "a();\n").dressed(&helper);
            run_in_node(&format!(
                r#"const assert = require('assert');
const http = require('http');
const __jss_dns = require('dns');
const __jss_http = http;
const __jss_net = require('net');
{helper}
{STAND_IN}
const asked = [];
const server = http.createServer((request, response) => {{ asked.push(request.url); response.end(); }});
server.listen(0, '127.0.0.1', async () => {{
  const here = `http://127.0.0.1:${{server.address().port}}`;
  for (const [options, expected] of [[undefined, 2], [{{ {option}: await __jss_publicProxy() }}, 0]]) {{
    const given = [];
    const browser = await standIn(given)(options);
    const page = await (await browser.newContext()).newPage();
    await page.goto(`${{here}}/a`);
    await page.setContent(`<h1>Text</h1><img src="${{here}}/b">`);
    await page.goto('https://example.com/');
    assert.strictEqual(String(await page.screenshot()), 'image');
    assert.strictEqual(given.length, 3);
    assert.strictEqual(asked.splice(0).length, expected);
  }}
  process.exit(process.exitCode);
}});
process.on('unhandledRejection', (error) => {{ console.error(error); process.exit(1); }});
"#
            ));
        }
    }

    #[test]
    fn a_model_is_told_what_a_browser_does_by_itself() {
        let told = |sink: &str| {
            let source = format!(
                "const {{ chromium }} = require('playwright');\nconst app = require('express')();\n\
                 app.get('/shot', async (req, res) => {{\n  const browser = await chromium.launch();\n  \
                 const page = await browser.newPage();\n  {sink}\n}});\n"
            );
            let found = findings("a.js", &source);
            let finding = found
                .iter()
                .find(|finding| finding.class == VulnClass::Ssrf);
            let finding = finding.unwrap();
            (guidance(finding), test_guidance(finding))
        };
        for (sink, says) in [
            (
                "await page.goto(req.query.url);",
                "a browser also reads `file:`",
            ),
            (
                "await page.setContent(req.query.html);",
                "pictures from public addresses",
            ),
            (
                "await page.setContent(`<p>${req.query.name}</p>`);",
                "write it as text",
            ),
        ] {
            let (repair, test) = told(sink);
            let (repair, test) = (repair.unwrap(), test.unwrap());
            assert!(
                repair.contains(says) && repair.contains("proxy: { server }"),
                "{repair}"
            );
            assert!(
                test.contains(STAND_IN) && test.contains("In the normal case"),
                "{test}"
            );
            // No address of another computer, which a test may not have either.
            assert!(
                !test.contains("169.254") && !test.contains("10.0.0.1"),
                "{test}"
            );
        }
        assert_eq!(told("await fetch(req.query.url);"), (None, None));
    }

    #[test]
    fn a_page_goes_to_addresses_of_the_web_only() {
        let helper = CodeStyle::of("a.js", "a();\n").dressed(WEB_URL);
        run_in_node(&format!(
            r"const assert = require('assert');
{helper}
for (const [raw, expected] of [
  ['https://example.com', 'https://example.com/'],
  [new URL('http://example.com/a?b#c'), 'http://example.com/a?b#c'],
  ['file:///etc/hosts', 'about:blank'],
  [' fi\tle:///etc/hosts', 'about:blank'],
  ['view-source:file:///etc/hosts', 'about:blank'],
  ['data:text/html,x', 'about:blank'],
]) {{
  assert.strictEqual(__jss_webUrl(raw), expected);
}}
assert.throws(() => __jss_webUrl('example.com'));"
        ));
    }
}

//! The browser of an app that drives a headless one (Puppeteer, Playwright), for a finding at its page.
//!
//! The image of an app has no browser, and what the project would download is left out of it. The
//! verifier has one already: the headless Chromium of [`BROWSER_IMAGE`]. It is copied once, with
//! everything that it loads, into a volume that each such app gets at `/jss-browser`, read-only.
//! Nothing is downloaded for it, and an app without such a finding starts as if there were none.
//!
//! The container keeps its limits. One browser with one page needs about 70 of its 256 processes
//! and 60 MB of its memory, and starts within a second.

use super::*;
use crate::verify::page_input::PageInput;

const FILL_JS: &str = include_str!("page_browser_fill.js");
const HOOK_JS: &str = include_str!("page_browser_hook.js");
const LOADER_JS: &str = include_str!("page_browser_loader.mjs");

/// The hash of the public key in [`MARKER_CERT`], as Chromium wants it.
const MARKER_KEY_HASH: &str = "qQ/+yFcv2MqUdYrLexxdek6vhyoWJjZ4WKF5hvLaP7c=";

/// The names by which an app looks for a browser of its system. `@sparticuz/chromium` and
/// `chrome-aws-lambda` unpack or download one of their own unless the last one is there.
const LINKS: &str = "for name in /usr/bin/chromium /usr/bin/chromium-browser /usr/bin/google-chrome \
     /usr/bin/google-chrome-stable /opt/google/chrome/chrome /tmp/chromium; do \
     [ -e $name ] || { mkdir -p ${name%/*} && ln -s /jss-browser/chrome $name; }; done 2>/dev/null; ";

/// The settings by which the libraries, and many apps, are told of one.
const SETTINGS: [&str; 6] = [
    "PUPPETEER_EXECUTABLE_PATH=/jss-browser/chrome",
    "CHROME_PATH=/jss-browser/chrome",
    "CHROME_BIN=/jss-browser/chrome",
    "CHROMIUM_PATH=/jss-browser/chrome",
    // Playwright looks for the libraries of the browser that it would have downloaded.
    "PLAYWRIGHT_SKIP_VALIDATE_HOST_REQUIREMENTS=1",
    "PLAYWRIGHT_SKIP_VALIDATE_HOST_REQUIREMENTS_WARNING=1",
];

/// Loads the changes to `launch` and `connect` of the libraries.
pub(super) const HOOK: &str = "--require=/jss-page-browser-hook.js";

/// Seconds that a route may take to answer: it starts a browser, waits until a page is quiet, and
/// draws it.
const ANSWER_S: u64 = 60;
/// How long the browser may take from the call to its request.
const PAGE: Duration = Duration::from_secs(3);
/// How long after the answer a route may reach the call, when it has only noted the job.
const LATE_JOB: Duration = Duration::from_secs(8);
/// How many requests are waited for like that before an app has shown that it does so.
const WAITS: u32 = 3;

/// Lets the marker lead on to an address, as a page on the internet can: `/jss-to/<address in hex>`. The
/// address does not stand in that request as it is, or the marker would take it for the attack.
const LEADS_ON_JS: &str = "const http=require('http'),create=http.createServer;\
     http.createServer=(answer)=>create((req,res)=>{const to=/^\\/jss-to\\/([0-9a-f]+)$/.exec(req.url);\
     if(!to)return answer(req,res);res.writeHead(302,{Location:Buffer.from(to[1],'hex').toString()});res.end()});\
     require('/jss-marker.js');";

thread_local! {
    /// The volume for the app that is started now.
    static WANTED: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// The browser of an app, and what its requests have shown so far.
#[derive(Debug, Default)]
pub(super) struct PageBrowser {
    volume: String,
    /// How many requests were waited for in vain.
    waits: std::cell::Cell<u32>,
    /// The app answers before it comes to the page.
    late: std::cell::Cell<bool>,
}

/// Whether `finding` can only be shown by an app that has a browser.
pub fn needs_page_browser(finding: &jss_core::Finding) -> bool {
    PageInput::of(finding).is_some()
}

/// Runs `start`, which starts the app for `finding`: with a browser, if it takes one.
pub fn with_browser_for(
    finding: &jss_core::Finding,
    start: impl FnOnce() -> Result<Session, String>,
) -> Result<Session, String> {
    if !needs_page_browser(finding) {
        return start();
    }
    if local_runtime_requested() {
        // The app may have found one on this computer. If it has not, that is no word about the finding.
        let mut session = start()?;
        let missing = "the headless browser that the app drives (local verification gives it none)";
        session.unavailable_services.push(missing.to_owned());
        return Ok(session);
    }
    WANTED.set(Some(volume()?));
    let started = start();
    WANTED.set(None);
    started
}

/// The browser for the app that is started now, if it gets one.
pub(super) fn wanted() -> Option<PageBrowser> {
    let volume = WANTED.with_borrow(Clone::clone)?;
    Some(PageBrowser {
        volume,
        ..PageBrowser::default()
    })
}

/// The volume with the browser. The first call on a computer fills it, in a few seconds.
fn volume() -> Result<String, String> {
    use sha2::{Digest, Sha256};
    static FILLED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
    let mut filled = FILLED.lock().unwrap_or_else(|it| it.into_inner());
    if let Some(name) = &*filled {
        return Ok(name.clone());
    }
    let script = FILL_JS.replace("MARKER_KEY", MARKER_KEY_HASH);
    let hash = Sha256::digest(format!("{BROWSER_IMAGE}\n{script}"));
    let hash: String = (hash.iter().take(8))
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let name = format!("jsspector-browser-{hash}");
    if docker(&["image", "inspect", BROWSER_IMAGE]).is_ok() {
        let mount = format!("{name}:/jss-browser");
        // Two verifiers may begin at once: the second one waits, and finds it complete.
        let mut fill = vec!["run", "--rm", "--network", "none", "-v", &mount];
        fill.extend(["--entrypoint", "flock", BROWSER_IMAGE]);
        fill.extend(["/jss-browser/.lock", "node", "-e", &script]);
        docker(&fill).map_err(|error| {
            format!("could not prepare the browser that the app drives: {error}")
        })?;
    } else if docker(&["volume", "inspect", &name]).is_err() {
        return Err(format!(
            "the app drives a headless browser, and the image that it is taken from is not on this computer (`docker pull {BROWSER_IMAGE}`)"
        ));
    }
    *filled = Some(name.clone());
    Ok(name)
}

/// The driver of requests, with the time that a page takes. An answer that does not come within it is not
/// asked for again: each request starts a browser.
fn patient_driver() -> String {
    let limit = format!("timeout:{ANSWER_S}000");
    let gives_up = "': timeout');req.destroy();console.error(errors.join('; '));process.exit(0);";
    DRIVER_JS
        .replace("timeout:15000", &limit)
        .replace("': timeout');req.destroy();attempt();", gives_up)
}

impl Session {
    /// The options with which the container of the app gets the browser.
    pub(super) fn browser_options(&self) -> Vec<String> {
        let Some(browser) = &self.page_browser else {
            return Vec::new();
        };
        let mut options = vec![
            "-v".to_owned(),
            format!("{}:/jss-browser:ro", browser.volume),
        ];
        for setting in SETTINGS {
            options.extend(["-e".to_owned(), setting.to_owned()]);
        }
        options
    }

    /// The part of the start command that gives the browser the names under which apps look for one.
    pub(super) fn browser_links(&self) -> &'static str {
        self.page_browser.as_ref().map_or("", |_| LINKS)
    }

    /// Runs the container of the app with these options. One with a browser gets the verifier's files
    /// for it before it starts. They are not in the image: that is the same with and without.
    pub(super) fn start_app(&self, options: &[String]) -> Result<(), String> {
        let with = |begin: &[&str]| {
            let options = options.iter().map(String::as_str);
            let args: Vec<&str> = begin.iter().copied().chain(options).collect();
            docker(&args).map(drop)
        };
        if self.page_browser.is_none() {
            return with(&["run", "-d"]);
        }
        with(&["create"])?;
        let folder = tempfile::tempdir().map_err(|error| error.to_string())?;
        let driver = patient_driver();
        for (name, contents) in [
            ("jss-page-browser-hook.js", HOOK_JS),
            ("jss-page-browser-loader.mjs", LOADER_JS),
            ("jss-driver.js", driver.as_str()),
        ] {
            let file = folder.path().join(name);
            std::fs::write(&file, contents).map_err(|error| error.to_string())?;
            // Readable by the app whatever uid it runs as: the copy keeps the mode.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644))
                    .map_err(|error| error.to_string())?;
            }
            let target = format!("{}:/{name}", self.app);
            docker(&["cp", &file.display().to_string(), &target])?;
        }
        docker(&["start", &self.app]).map(drop)
    }

    /// Waits for the call after a route has answered with `status`: it has only noted the job, and gives
    /// an id for it. One that refuses the request comes to no call.
    pub(super) fn await_late_job(&self, marker_before: usize, status: Option<u16>) {
        let Some(browser) = &self.page_browser else {
            return;
        };
        if self.last_sink_hit.get() || status.is_some_and(|status| status >= 400) {
            return;
        }
        let proven = self.last_verified_attempt.borrow().is_some();
        let patience = match proven {
            // It answered after the call when the attack was proven. A fix may add a look at DNS.
            true if !browser.late.get() => Duration::from_secs(1),
            false if browser.waits.get() >= WAITS => return,
            _ => LATE_JOB,
        };
        let hit = awaited(patience, || {
            self.finish_sink_observation(marker_before);
            self.last_sink_hit.get().then_some(())
        });
        if hit.is_some() {
            browser.late.set(true);
        } else {
            browser.waits.set(browser.waits.get() + 1);
        }
    }

    /// Whether the marker was asked for `token` more than `before` times. The browser may still be on
    /// its way when the route has answered without waiting for the page.
    pub(super) fn asked_for(&self, token: &str, before: usize) -> bool {
        let on_its_way = self.page_browser.is_some() && self.last_sink_hit.get();
        let patience = if on_its_way { PAGE } else { Duration::ZERO };
        let more = || marker_hit_count(&self.tail_logs(&self.marker), token) > before;
        awaited(patience, || more().then_some(())).is_some()
    }

    /// How often to look, every 50 ms, for the request that a page makes. None for an app without one.
    pub(super) fn looks_for_a_page(&self) -> u128 {
        let looks = PAGE.as_millis() / 50;
        self.page_browser.as_ref().map_or(0, |_| looks)
    }

    /// `command` for a report, with the time that a page takes.
    pub(super) fn patient(&self, command: String) -> String {
        if self.page_browser.is_none() {
            return command;
        }
        command.replace("--max-time 15", &format!("--max-time {ANSWER_S}"))
    }

    /// An answer that is no text, as a report shows it: a picture or a document by its kind.
    pub(super) fn shown(&self, answer: &str, kind: Option<&str>) -> Option<String> {
        self.page_browser.as_ref()?;
        shown(answer, kind)
    }

    /// What the container of the marker runs.
    pub(super) fn marker_command(&self) -> Vec<String> {
        match &self.page_browser {
            Some(_) => vec!["-e".to_owned(), LEADS_ON_JS.to_owned()],
            None => vec!["/jss-marker.js".to_owned()],
        }
    }
}

/// The address of a public page that leads on to `address`.
pub(super) fn leading_on_to(address: &str) -> String {
    let hex: String = address.bytes().map(|byte| format!("{byte:02x}")).collect();
    format!("{BENIGN_SSRF_URL}jss-to/{hex}")
}

fn shown(answer: &str, kind: Option<&str>) -> Option<String> {
    if !answer.contains(['\0', char::REPLACEMENT_CHARACTER]) {
        return None;
    }
    // A command of a report prints the headers as well.
    let head = answer
        .find("\r\n\r\n")
        .filter(|_| answer.starts_with("HTTP/"));
    let head = head.map_or("", |end| &answer[..end + 4]);
    let kind = kind.filter(|kind| !kind.is_empty());
    Some(format!("{head}[{}]", kind.unwrap_or("binary data")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stands for Puppeteer in what matters here: one run of the browser that it is given for each page.
    const LIBRARY: &str = r#"const { execFile } = require('child_process');
const fs = require('fs');
const launch = async ({ executablePath, args = [] } = {}) => {
  if (!executablePath) throw new Error('Could not find Chrome');
  const run = (address) => new Promise((resolve, reject) => {
    execFile(executablePath, [...args, '--headless', '--virtual-time-budget=5000', '--dump-dom', address],
      (error, shown) => (error ? reject(error) : resolve(shown)));
  });
  return {
    connected: true,
    newPage: async () => ({
      goto: run,
      setContent: (html) => {
        fs.writeFileSync('/tmp/page.html', html);
        return run('file:///tmp/page.html');
      },
      screenshot: async () => Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 0, 0, 0]),
    }),
    close: async () => {},
  };
};
module.exports = { launch, connect: launch, defaultArgs: () => [] };
"#;

    /// A session with the app whose one route does `handler`, and what is found in it.
    fn started(handler: &str) -> Option<(tempfile::TempDir, jss_core::Finding, Session, Probe)> {
        if !available() || local_runtime_requested() {
            eprintln!("skipped: no Docker daemon is reachable");
            return None;
        }
        let folder = tempfile::tempdir().unwrap();
        let source = format!(
            "const http = require('http');\nconst puppeteer = require('puppeteer');\n\n\
             http.createServer(async (req, res) => {{\n  \
             const {{ searchParams }} = new URL(req.url, 'http://localhost');\n  \
             if (!searchParams.has('page')) return res.end('a service');\n  \
             try {{\n    \
             const browser = await puppeteer.launch({{ executablePath: '/opt/none' }});\n    \
             const page = await browser.newPage();\n    {handler}\n    \
             await browser.close();\n  \
             }} catch (error) {{\n    \
             res.writeHead(500).end('no page');\n  }}\n\
             }}).listen(process.env.PORT || 3000);\n"
        );
        let manifest = r#"{"name":"app","version":"1.0.0","scripts":{"start":"node server.js"},"dependencies":{"puppeteer":"file:./puppeteer"}}"#;
        std::fs::create_dir(folder.path().join("puppeteer")).unwrap();
        for (file, text) in [
            ("package.json", manifest),
            ("server.js", source.as_str()),
            (
                "puppeteer/package.json",
                r#"{"name":"puppeteer","version":"1.0.0"}"#,
            ),
            ("puppeteer/index.js", LIBRARY),
        ] {
            std::fs::write(folder.path().join(file), text).unwrap();
        }
        let options = jss_core::DiscoverOptions::default();
        let found = jss_core::discover(folder.path(), &options).unwrap();
        let pool = jss_frontend::ParsePool::new(None).unwrap();
        let mut reports = pool.scan(&found.files, jss_core::ClassSet::ALL);
        jss_frontend::attach_entries(&found.root, &mut reports);
        let mut found = reports.into_iter().flat_map(|report| report.findings);
        let finding = found
            .find(|finding| finding.class == jss_core::VulnClass::Ssrf)
            .expect("the page takes an address of the request");
        let probe = Probe::from_finding_with_source(&finding, Some(&source)).unwrap();
        let session = with_browser_for(&finding, || {
            Session::start_in(
                folder.path(),
                "".as_ref(),
                Some("server.js".as_ref()),
                &[],
                None,
            )
        });
        let mut session = session.expect("the app should start");
        session.activate_sink(&finding).unwrap();
        Some((folder, finding, session, probe))
    }

    #[test]
    fn a_page_that_goes_to_an_address_of_the_request_is_proven_in_docker() {
        let handler = "await page.goto(searchParams.get('page'));\n    \
                       res.writeHead(200, { 'Content-Type': 'image/png' }).end(await page.screenshot());";
        let Some((_folder, _, mut session, probe)) = started(handler) else {
            return;
        };
        let outcome = session.exercise(&probe);
        let benign = session.benign_status_and_value(&probe);
        let redirected = session.replay_ssrf_redirect_attempt(&probe);
        session.teardown();
        let Outcome::Verified { poc, .. } = &outcome else {
            panic!("the browser should ask for the address, got {outcome:?}");
        };
        assert_eq!(poc.response, "[image/png]");
        assert!(poc.command.contains("--max-time 60"), "{}", poc.command);
        let shown = poc.stdout.as_deref().unwrap_or_default();
        assert!(shown.starts_with("HTTP/1.1 200 OK") && shown.ends_with("[image/png]"));
        assert_eq!(benign, Some((200, true)));
        assert!(matches!(redirected, Some(Outcome::Verified { .. })));
    }

    #[test]
    fn markup_and_a_job_that_runs_after_the_answer_are_proven_in_docker() {
        let handler = "res.writeHead(202).end('{\"id\":7}');\n    \
                       await new Promise((done) => setTimeout(done, 1500));\n    \
                       await page.setContent(`<title>${searchParams.get('page')}</title>`);";
        let Some((_folder, _, mut session, probe)) = started(handler) else {
            return;
        };
        let outcome = session.exercise(&probe);
        let benign = session.benign_status_and_value(&probe);
        let rebound = session.replay_ssrf_rebinding_attempt(&probe);
        session.teardown();
        let Outcome::Verified { poc, .. } = &outcome else {
            panic!("the picture in the markup should be asked for, got {outcome:?}");
        };
        // The title holds no markup before it is closed.
        assert!(poc.target.contains("%3C%2Ftitle%3E"), "{}", poc.target);
        // An ordinary title names no address: it is enough that the page gets it.
        assert_eq!(benign, Some((202, true)));
        assert!(matches!(rebound, Some(Outcome::Verified { .. })));
    }

    #[test]
    fn a_page_behind_a_proxy_is_a_proven_fix_in_docker() {
        use super::super::super::fix::{self, FixOptions, FixOutcome};
        let handler = "await page.goto(searchParams.get('page'));\n    \
                       res.writeHead(200, { 'Content-Type': 'image/png' }).end(await page.screenshot());";
        let Some((folder, finding, mut session, probe)) = started(handler) else {
            return;
        };
        let outcome = session.exercise(&probe);
        let options = FixOptions {
            llm: false,
            ..FixOptions::default()
        };
        let target = fix::Target::Http {
            session: &mut session,
            probe: &probe,
        };
        let proven = fix::prove(target, &finding, folder.path(), &outcome, &options);
        session.teardown();
        let FixOutcome::Proven {
            strategy,
            proof_controls: controls,
            ..
        } = &proven
        else {
            panic!("the browser behind a proxy should not reach the marker, got {proven:?}");
        };
        assert_eq!(strategy, "rule:ssrf");
        for control in [
            "DNS-rebinding",
            "redirects the browser",
            "a benign request still keeps",
        ] {
            assert!(
                controls.iter().any(|said| said.contains(control)),
                "{control}: {controls:?}"
            );
        }
    }

    #[test]
    fn an_address_that_the_app_refuses_is_not_proven_in_docker() {
        let handler = "const { host } = new URL(searchParams.get('page'));\n    \
                       const known = new Set(['www.example.com']);\n    \
                       if (!known.has(host)) { res.writeHead(422).end('not ours'); return; }\n    \
                       await page.goto(searchParams.get('page'));\n    res.end('done');";
        let Some((_folder, _, mut session, probe)) = started(handler) else {
            return;
        };
        let outcome = session.exercise(&probe);
        session.teardown();
        assert!(!matches!(outcome, Outcome::Verified { .. }), "{outcome:?}");
    }

    #[test]
    fn the_driver_gives_a_page_its_time_and_asks_once() {
        let driver = patient_driver();
        assert!(driver.contains("timeout:60000") && !driver.contains("timeout:15000"));
        let on_timeout = driver.split("req.on('timeout'").nth(1).unwrap();
        let on_timeout = on_timeout.split("});").next().unwrap();
        assert!(on_timeout.contains("process.exit(0)") && !on_timeout.contains("attempt()"));
    }

    #[test]
    fn a_picture_is_shown_by_its_kind() {
        assert_eq!(shown("{\"id\":1}\n", Some("application/json")), None);
        let picture = String::from_utf8_lossy(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR");
        let as_image = shown(&picture, Some("image/png"));
        assert_eq!(as_image.as_deref(), Some("[image/png]"));
        assert_eq!(shown(&picture, None).as_deref(), Some("[binary data]"));
        let whole = format!("HTTP/1.1 200 OK\r\nETag: 1\r\n\r\n{picture}");
        let whole = shown(&whole, Some("image/png")).unwrap();
        assert_eq!(whole, "HTTP/1.1 200 OK\r\nETag: 1\r\n\r\n[image/png]");
    }

    #[test]
    fn the_address_that_a_page_leads_on_to_is_not_in_its_own() {
        let page = leading_on_to("http://jss-marker/abc-1");
        assert!(!page.contains("abc-1") && !page.contains("jss-marker"));
        assert!(page.starts_with("http://public.callback.satori.ci/jss-to/687474703a2f2f"));
    }
}

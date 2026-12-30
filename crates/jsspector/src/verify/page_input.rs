//! What a finding at the page of a headless browser takes: the address that the browser goes to
//! (`page.goto(url)`), or markup that it shows (`page.setContent(html)`) and that asks for the addresses
//! in it.

use jss_core::{Finding, VulnClass};
use jss_frontend::taint::models::{ArgRule, model};

/// What the browser gets of the value that a request chooses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageInput {
    Address,
    /// Markup. `text` where the program puts the value into markup of its own, as the title of a report:
    /// then an ordinary value has none.
    Markup {
        text: bool,
    },
}

/// Names of inputs that hold markup, also where the program puts its own around it.
const MARKUP: [&str; 9] = [
    "html", "markup", "dom", "body", "content", "template", "svg", "markdown", "document",
];

impl PageInput {
    /// `None` for a finding at anything else.
    pub fn of(finding: &Finding) -> Option<Self> {
        let method = finding.sink.api.rsplit('.').next()?;
        let mut sinks = model().object_sinks(method).iter();
        let (_, sink) = sinks.find(|(_, sink)| sink.class == finding.class)?;
        if finding.class != VulnClass::Ssrf {
            return None;
        }
        if sink
            .args
            .iter()
            .any(|rule| matches!(rule, ArgRule::UrlPrefix(_)))
        {
            return Some(Self::Address);
        }
        // What a function returns was put together there.
        let builds = ["interpolated into", "concatenated", "returned by"];
        let mut steps = finding.trace.iter();
        let built = steps.any(|step| builds.iter().any(|note| step.note.starts_with(note)));
        let inputs = finding.source.inputs.iter().flat_map(|input| &input.path);
        let mut names = inputs.map(|name| name.to_lowercase());
        let of_markup = names.any(|name| MARKUP.iter().any(|word| name.contains(word)));
        Some(Self::Markup {
            text: built && !of_markup,
        })
    }

    /// The values with which the browser asks for `url`, the likeliest first.
    pub fn attacks(self, url: &str) -> Vec<String> {
        if self == Self::Address {
            return vec![url.to_owned()];
        }
        let asks = asks_for(url);
        vec![
            asks.clone(),
            // Out of an attribute, a text without markup or a script of the program's own.
            format!("'\"></title></textarea></style></script>{asks}"),
            // An attribute that is an address: `<img src="${logo}">`.
            url.to_owned(),
            format!("![picture]({url})"),
        ]
    }

    /// Whether an ordinary value names an address that the browser asks for.
    pub fn names_an_address(self) -> bool {
        self != Self::Markup { text: true }
    }

    /// An ordinary value: one that names `url`, where ordinary values name an address.
    pub fn ordinary(self, url: &str) -> String {
        match self {
            Self::Address => url.to_owned(),
            Self::Markup { text: false } => format!("<h1>A report</h1>{}", asks_for(url)),
            Self::Markup { text: true } => "A report".to_owned(),
        }
    }
}

/// Gives the other fields of a request values that the library takes, where nothing in the code says
/// which: a route for pages hands their size, their format and a time to it, and a word in the place of
/// a number ends such a request, or the app. `source` is the file with the page.
pub fn give_options(fields: &mut [(String, String)], source: &str) {
    let prints = source.contains(".pdf(") && !source.contains(".screenshot(");
    for (name, value) in fields {
        if value != "jsspector" {
            continue;
        }
        let name = name.to_lowercase().replace(['_', '-'], "");
        let option = match name.trim_start_matches("viewport") {
            "width" | "w" => "800",
            "height" | "h" => "600",
            "quality" => "80",
            "scale" | "devicescalefactor" | "dpr" | "zoom" | "pixelratio" => "1",
            "timeout" | "navigationtimeout" => "30000",
            "delay" | "wait" | "waitfor" | "waittime" | "sleep" => "0",
            "waituntil" => "load",
            "selector" | "waitforselector" => "body",
            "fullpage" | "landscape" | "printbackground" | "omitbackground" => "true",
            "format" | "papersize" if prints => "A4",
            "format" | "type" | "filetype" | "imagetype" | "outputformat" => "png",
            _ => continue,
        };
        option.clone_into(value);
    }
}

/// Markup that shows a picture and a page from `url`. A repair that keeps one kind out lets the other in.
fn asks_for(url: &str) -> String {
    format!("<img src=\"{url}\"><iframe src=\"{url}\"></iframe>")
}

/// `text` with the address `url` instead of the address `of`, as it is or percent-encoded.
pub fn with_address(text: &str, of: &str, url: &str) -> String {
    let encoded = |text: &str| super::payload::encode(text);
    text.replace(of, url).replace(&encoded(of), &encoded(url))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scanned(sink: &str) -> Finding {
        let folder = tempfile::tempdir().unwrap();
        let source = format!(
            "const puppeteer = require('puppeteer');\nconst app = require('express')();\n\
             const invoice = (order) => '<h1>' + order.name + '</h1>';\n\
             app.post('/pdf', async (req, res) => {{\n  const browser = await puppeteer.launch();\n  const page = await browser.newPage();\n  {sink}\n  res.send(await page.pdf());\n}});\n"
        );
        std::fs::write(folder.path().join("app.js"), source).unwrap();
        let options = jss_core::DiscoverOptions::default();
        let found = jss_core::discover(folder.path(), &options).unwrap();
        let pool = jss_frontend::ParsePool::new(None).unwrap();
        let reports = pool.scan(&found.files, jss_core::ClassSet::ALL);
        let mut found = reports.into_iter().flat_map(|report| report.findings);
        found
            .find(|finding| finding.class == VulnClass::Ssrf)
            .unwrap()
    }

    #[test]
    fn a_finding_at_a_page_says_what_the_browser_gets() {
        for (sink, input) in [
            ("await page.goto(req.body.url);", PageInput::Address),
            (
                "await page.setContent(req.body.report);",
                PageInput::Markup { text: false },
            ),
            (
                "await page.setContent(`<body>${req.body.html}</body>`);",
                PageInput::Markup { text: false },
            ),
            (
                "await page.setContent(`<h1>${req.body.title}</h1>`);",
                PageInput::Markup { text: true },
            ),
            (
                "await page.setContent('<h1>' + req.body.title + '</h1>');",
                PageInput::Markup { text: true },
            ),
            (
                "await page.setContent(invoice(req.body));",
                PageInput::Markup { text: true },
            ),
        ] {
            assert_eq!(PageInput::of(&scanned(sink)), Some(input), "{sink}");
        }
        assert_eq!(PageInput::of(&scanned("await fetch(req.body.url);")), None);
    }

    #[test]
    fn the_other_fields_of_a_page_are_what_its_library_takes() {
        let given = |fields: &[(&str, &str)], source: &str| {
            let owned = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
            let mut fields: Vec<_> = fields.iter().map(owned).collect();
            give_options(&mut fields, source);
            let values = fields.into_iter().map(|(_, value)| value);
            values.collect::<Vec<_>>().join(" ")
        };
        let names = [
            "width",
            "viewport_height",
            "deviceScaleFactor",
            "format",
            "title",
        ];
        let fields = names.map(|name| (name, "jsspector"));
        assert_eq!(
            given(&fields, "page.screenshot({})"),
            "800 600 1 png jsspector"
        );
        assert_eq!(given(&fields, "page.pdf({})"), "800 600 1 A4 jsspector");
        // What the code says is known better.
        assert_eq!(given(&[("type", "jpeg"), ("width", "320")], ""), "jpeg 320");
    }

    #[test]
    fn markup_asks_for_an_address_wherever_it_stands() {
        let url = "http://jss-marker/abc-1";
        let markup = PageInput::Markup { text: true };
        assert_eq!(PageInput::Address.attacks(url), [url]);
        for attack in markup.attacks(url) {
            assert!(attack.contains(url), "{attack}");
        }
        assert!(!markup.names_an_address() && !markup.ordinary(url).contains(url));
        let whole = PageInput::Markup { text: false };
        let ordinary = whole.ordinary(url);
        assert!(whole.names_an_address() && ordinary.starts_with("<h1>"));
        assert!(ordinary.contains("<img src=\"http://jss-marker/abc-1\">"));
        for (text, changed) in [
            (
                "{\"html\":\"<img src=\\\"http://a/1\\\">\"}",
                "{\"html\":\"<img src=\\\"http://b/2\\\">\"}",
            ),
            (
                "/pdf?url=http%3A%2F%2Fa%2F1&x=1",
                "/pdf?url=http%3A%2F%2Fb%2F2&x=1",
            ),
        ] {
            assert_eq!(with_address(text, "http://a/1", "http://b/2"), changed);
        }
    }
}

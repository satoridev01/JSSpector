//! What the text of a delivered test may hold. The two other scanners have the same rule, and
//! `test_contents.json` has the examples that all of them check. It finds mistakes: against a
//! hostile text only a review helps.

use std::net::{IpAddr, Ipv4Addr};

const MAX_CHARS: usize = 20_000;

/// What tells the folder for temporary files of a machine, and the home folder.
const TEMPORARY: [&str; 9] = [
    "tmpdir()",
    "gettempdir()",
    "temp_dir()",
    "os.TempDir()",
    "java.io.tmpdir",
    "/tmp",
    "/var/tmp",
    "/private/tmp",
    "/dev/shm",
];
const HOME: [&str; 6] = [
    "homedir()",
    "Path.home()",
    "home_dir()",
    "os.UserHomeDir()",
    "user.home",
    "env.HOME",
];
const PERSONAL: &str = "the test names a file of the system or a personal folder";

/// Why `content` cannot be a test. The first line does not repeat what it may not hold; a second one
/// tells a model which address or path it is. `is_own` says whether the project names a path itself.
pub(super) fn problem(content: &str, is_own: impl Fn(&str) -> bool) -> Option<String> {
    let control = |ch: char| ch.is_control() && !['\n', '\t'].contains(&ch);
    let form = if content.trim().is_empty() {
        "the test is empty"
    } else if content.chars().count() > MAX_CHARS {
        "the test is longer than 20,000 characters"
    } else if content.contains(control) {
        "the test has control characters"
    } else if !content.ends_with('\n') {
        "the test does not end with a line feed"
    } else {
        let mut text = without_go_imports(content);
        // As it stands, and percent-decoded up to two times.
        return (0..3).find_map(|_| {
            let decoded = percent_decoded(&text);
            let text = std::mem::replace(&mut text, decoded);
            let mut homes = joined_places(&text, &HOME);
            let mut places = fixed_places(&text).chain(joined_places(&text, &TEMPORARY));
            names_the_outside(&text)
                .or_else(|| {
                    let place = homes.find(|place| !is_own(place))?;
                    Some(format!("{PERSONAL}\n`{place}`"))
                })
                .or_else(|| {
                    let place = places.find(|place| !is_own(place))?;
                    Some(format!(
                        "the test names a fixed place for temporary files, where a file of another \
                         run may be\n`{place}`"
                    ))
                })
        });
    };
    Some(form.to_owned())
}

fn names_the_outside(text: &str) -> Option<String> {
    let hosts = hosts_of_urls(text).filter(|host| is_outside(host));
    let names = words(text, "_-.").filter_map(|(before, word, after)| {
        let word = if after.starts_with(['"', '\'', '`']) {
            word.strip_suffix('.').unwrap_or(word)
        } else {
            word
        };
        let ends = |ch: char| ch.is_whitespace() || "\"'`/:".contains(ch);
        let (name, zone) = word.rsplit_once('.').unwrap_or_default();
        let public = ["com", "net", "org"].contains(&zone.to_ascii_lowercase().as_str())
            && !name.split('.').any(str::is_empty)
            && !before.ends_with(['@', '/'])
            && (after.is_empty() || after.starts_with(ends))
            && !is_for_examples(word)
            && in_a_text(before);
        public.then_some(word)
    });
    let addresses = words(text, "_.").map(|(_, word, _)| word);
    let addresses = addresses.filter(|word| address_in(word));
    if let Some(found) = hosts.chain(names).chain(addresses).next() {
        return Some(format!(
            "the test names an address on the internet or in somebody's network\nIt is `{found}`."
        ));
    }
    names_system_file(&text.to_lowercase()).then(|| PERSONAL.to_owned())
}

/// The files and folders with a fixed name among the temporary ones of a machine. A name that ends
/// with something of the run (`/tmp/x-${process.pid}`) is none.
fn fixed_places(text: &str) -> impl Iterator<Item = &str> {
    let folders = ["/tmp/", "/var/tmp/", "/private/tmp/", "/dev/shm/"];
    folders.into_iter().flat_map(move |folder| {
        text.match_indices(folder).filter_map(move |(at, _)| {
            let (before, path) = text.split_at_checked(at)?;
            // Not a folder `tmp` of the project.
            let inside = |ch: char| ch.is_alphanumeric() || "_./-~@$})".contains(ch);
            let starts = before.ends_with("://") || !before.ends_with(inside);
            let part = |ch: char| ch.is_alphanumeric() || "_.-".contains(ch);
            let name = path.strip_prefix(folder)?;
            let length = name.find(|ch| !part(ch)).unwrap_or(name.len());
            let (path, after) = path.split_at_checked(folder.len() + length)?;
            let fixed =
                path.ends_with(char::is_alphanumeric) && !after.starts_with(['{', '$', '%']);
            (starts && fixed).then_some(path)
        })
    })
}

/// The places that a text joins of one of `folders` and a fixed name: `join(tmpdir(), 'ran')`. A new
/// folder is none, however its name starts.
fn joined_places<'a>(text: &'a str, folders: &'a [&str]) -> impl Iterator<Item = &'a str> {
    folders.iter().flat_map(move |folder| {
        text.match_indices(folder).filter_map(move |(at, _)| {
            let (before, place) = text.split_at_checked(at)?;
            let quotes = ['"', '\'', '`'];
            let starts = match folder.starts_with('/') {
                true => before.ends_with(quotes),
                false => !before.ends_with(|ch: char| ch.is_alphanumeric() || ch == '_'),
            };
            // Inside of its call, which is still open here.
            let new = before.rfind("mkdtemp").is_some_and(|at| {
                let mut depth = 0;
                !before[at..].chars().any(|ch| {
                    depth += i32::from(ch == '(') - i32::from(ch == ')');
                    ch == ')' && depth == 0
                })
            });
            let end_of = |start: usize, part: fn(char) -> bool| {
                let length = place[start..].find(|ch| !part(ch));
                length.map_or(place.len(), |length| start + length)
            };
            let between = |ch: char| ch.is_whitespace() || "()\"'`},+/".contains(ch);
            let mut name = end_of(folder.len(), between);
            let mut methods = [".join(", ".joinpath(", ".resolve("].iter();
            if let Some(method) = methods.find(|method| place[name..].starts_with(**method)) {
                name = end_of(name + method.len(), between);
            }
            let end = end_of(name, |ch| ch.is_alphanumeric() || "_.-".contains(ch));
            let joint = &place[folder.len()..name];
            let joined = joint.contains([',', '+', '/', '.']);
            let after = &place[end..];
            let fixed = match joint.trim_end_matches('/') {
                joint if joint.ends_with(quotes) => {
                    after.starts_with(quotes) || after.starts_with('/')
                }
                // `${os.tmpdir()}/ran`
                joint => joint.ends_with('}') && !after.starts_with(['{', '$', '%']),
            };
            let fixed = fixed && place[..end].ends_with(char::is_alphanumeric);
            (starts && !new && joined && fixed).then(|| &place[..end])
        })
    })
}

/// Whether a text or a comment is still open at the end of `code`, which is in any language.
fn in_a_text(code: &str) -> bool {
    let kinds = [
        ("\"\"\"", "\"\"\""),
        ("'''", "'''"),
        ("\"", "\""),
        ("'", "'"),
        ("`", "`"),
        ("//", "\n"),
        ("/*", "*/"),
        ("#", "\n"),
    ];
    let mut open: Option<&str> = None;
    let mut rest = code;
    while let Some(ch) = rest.chars().next() {
        let (next, length) = match open {
            // A plain text ends with its line, so one quote too many is no harm to the next.
            Some("\"" | "'") if ch == '\n' => (None, 1),
            Some(_) if ch == '\\' => (open, 1 + rest[1..].chars().next().map_or(0, char::len_utf8)),
            Some(end) if rest.starts_with(end) => (None, end.len()),
            None => match kinds.iter().find(|(start, _)| rest.starts_with(start)) {
                Some((start, end)) => (Some(*end), start.len()),
                None => (None, ch.len_utf8()),
            },
            _ => (open, ch.len_utf8()),
        };
        (open, rest) = (next, &rest[length..]);
    }
    open.is_some()
}

/// The runs of letters, digits and `others` in a text, with what is before and after each.
fn words<'a>(text: &'a str, others: &'a str) -> impl Iterator<Item = (&'a str, &'a str, &'a str)> {
    let part = move |ch: char| ch.is_alphanumeric() || others.contains(ch);
    let mut at = 0;
    std::iter::from_fn(move || {
        let start = at + text[at..].find(part)?;
        let length = text[start..].find(|ch| !part(ch));
        at = length.map_or(text.len(), |length| start + length);
        Some((&text[..start], &text[start..at], &text[at..]))
    })
}

/// The hosts after `//` in a URL or at the start of a string.
fn hosts_of_urls(text: &str) -> impl Iterator<Item = &str> {
    text.match_indices("//").filter_map(|(at, slashes)| {
        let rest = &text[at + slashes.len()..];
        let quoted = |ch: char| ch.is_whitespace() || "/\"'`".contains(ch);
        let host = |rest: &'_ str| {
            let bracket = rest.strip_prefix('[').and_then(|rest| rest.find(']'));
            let end = bracket.map(|length| length + 2);
            end.or_else(|| rest.find(|ch| quoted(ch) || ":?#\\)>,;&".contains(ch)))
                .unwrap_or(rest.len())
        };
        let user = rest.find(|ch| quoted(ch) || ch == '@');
        let after_user = user.and_then(|end| rest[end..].strip_prefix('@'));
        let rest = after_user.filter(|rest| host(rest) > 0).unwrap_or(rest);
        let starts = text[..at].ends_with([':', '=', '"', '\'', '`']);
        starts.then(|| &rest[..host(rest)])
    })
}

/// Whether a request to the host of a URL leaves the machine. A host with a variable of the test,
/// or a short name with a number, is none that the test itself gives away.
fn is_outside(host: &str) -> bool {
    if host.is_empty() || host.contains(['{', '$', '%']) {
        return false;
    }
    let name = host.trim_matches(['[', ']']);
    match address(name) {
        Some(ip) => !is_reserved(ip),
        None => {
            !name.ends_with(|ch: char| ch.is_ascii_digit() || ch == ':') && !is_for_examples(name)
        }
    }
}

/// The address that a host is, in every spelling that a program understands: as one number, with
/// octal or hexadecimal parts, with fewer than four parts, or inside an IPv6 address.
fn address(host: &str) -> Option<IpAddr> {
    let name = host.strip_suffix('.').unwrap_or(host);
    let number = |part: &str| {
        let hexadecimal = part.strip_prefix("0x").or(part.strip_prefix("0X"));
        let radix = if part.starts_with('0') { 8 } else { 10 };
        let (digits, radix) = hexadecimal.map_or((part, radix), |digits| (digits, 16));
        let number = u32::from_str_radix(digits, radix).ok();
        number.filter(|_| !digits.starts_with('+'))
    };
    let parts = name.split('.').map(number).collect::<Option<Vec<_>>>();
    if let Some([first @ .., last]) = parts.as_deref()
        && first.len() < 4
    {
        // The last part has all the bytes that are left.
        let mut bytes = last.to_be_bytes();
        for (byte, part) in bytes.iter_mut().zip(first) {
            *byte = u8::try_from(*part).ok().filter(|_| *byte == 0)?;
        }
        return Some(bytes.into());
    }
    name.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// Names that nobody can own, a name space that nobody asks for, and the app in a test client.
fn is_for_examples(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let name = host.strip_suffix('.').unwrap_or(&host);
    let reserved = [
        "localhost",
        "test",
        "example",
        "invalid",
        "example.com",
        "example.net",
        "example.org",
    ];
    let ends = |zone: &&str| {
        name.strip_suffix(zone)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    };
    ["www.w3.org", "testserver"].contains(&host.as_str()) || reserved.iter().any(ends)
}

/// This machine, and the addresses for documentation.
fn is_reserved(ip: IpAddr) -> bool {
    ip.is_loopback()
        || ip.is_unspecified()
        || match ip {
            IpAddr::V4(ip) => ip.is_documentation(),
            IpAddr::V6(ip) => ip.segments().starts_with(&[0x2001, 0xdb8]),
        }
}

/// Whether a word is an IPv4 address outside of the private networks, or the one at which a cloud
/// machine finds its credentials.
fn address_in(word: &str) -> bool {
    let end = word
        .match_indices('.')
        .nth(2)
        .map(|(dot, _)| {
            let last = &word[dot + 1..];
            let length = last.find(|ch: char| !ch.is_ascii_digit());
            dot + 1 + length.unwrap_or(last.len())
        })
        .filter(|end| !word[*end..].contains(|ch: char| ch.is_ascii_digit()));
    let ip = end.and_then(|end| word[..end].parse::<Ipv4Addr>().ok());
    ip.is_some_and(|ip| {
        let [a, b, c, _] = ip.octets();
        let private = ip.is_private()
            || a == 0
            || a >= 240
            || (a, b, c) == (192, 0, 0)
            || (a == 198 && (b == 18 || b == 19));
        !is_reserved(IpAddr::V4(ip)) && !private
    })
}

/// Files of the system, and files of a person that start with a dot, in a text in small letters.
fn names_system_file(text: &str) -> bool {
    let word = |ch: char| ch.is_alphanumeric() || ch == '_';
    let system = ["/etc/", "/proc/"].iter().any(|folder| {
        text.match_indices(folder).any(|(at, _)| {
            !text[..at].ends_with(word) && text[at + folder.len()..].starts_with(word)
        })
    });
    let settings = text.match_indices("win.ini").any(|(at, name)| {
        !text[..at].ends_with(word) && !text[at + name.len()..].starts_with(word)
    });
    let personal = text.match_indices("/.").any(|(at, _)| {
        let (folder, file) = (&text[..at], &text[at + 2..]);
        let of_a_user = folder.rsplit_once('/').is_some_and(|(parent, name)| {
            let plain = !name.is_empty()
                && !name.contains(|ch: char| ch.is_whitespace() || "\"'`".contains(ch));
            plain && (parent.ends_with("/home") || parent.ends_with("/users"))
        });
        let home = folder.ends_with('~') || folder.ends_with("/root") || of_a_user;
        let secret = ["ssh/", "aws/", "gnupg/", "kube/"];
        (home && file.starts_with(word)) || secret.iter().any(|folder| file.starts_with(folder))
    });
    system || settings || personal
}

/// The imports of Go name a package, not a host. JavaScript's `import('https://…')` is a request.
fn without_go_imports(text: &str) -> String {
    let mut kept = String::new();
    let mut in_block = false;
    for line in text.split_inclusive('\n') {
        let code = line.trim_end_matches('\n');
        let quoted = code
            .strip_prefix("import ")
            .and_then(|rest| rest.split_once('"'));
        let one = quoted.is_some_and(|(name, module)| {
            let name = name.strip_suffix(' ').unwrap_or(name);
            name.chars().all(|ch| ch.is_alphanumeric() || ch == '_')
                && (module.strip_suffix('"')).is_some_and(|module| !module.contains('"'))
        });
        in_block |= code == "import (";
        if !(in_block || one) {
            kept.push_str(line);
        }
        in_block &= code != ")";
    }
    kept
}

pub(super) fn percent_decoded(text: &str) -> String {
    let mut bytes = Vec::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('%') {
        bytes.extend(before.bytes());
        let code = after.get(..2).filter(|code| !code.starts_with('+'));
        match code.and_then(|code| u8::from_str_radix(code, 16).ok()) {
            Some(byte) => {
                bytes.push(byte);
                rest = &after[2..];
            }
            None => {
                bytes.push(b'%');
                rest = after;
            }
        }
    }
    bytes.extend(rest.bytes());
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rule_agrees_with_the_examples_of_all_scanners() {
        #[derive(serde::Deserialize)]
        struct Example {
            accepted: bool,
            text: String,
            why: String,
        }
        let examples = include_str!("test_contents.json");
        let examples: Vec<Example> = serde_json::from_str(examples).unwrap();
        assert_eq!(examples.len(), 108);
        for Example {
            accepted,
            text,
            why,
        } in examples
        {
            let problem = problem(&format!("{text}\n"), |_| false);
            assert_eq!(problem.is_none(), accepted, "{why}: {text}");
        }
    }

    #[test]
    fn a_test_is_a_plain_text_of_a_limited_length() {
        assert_eq!(problem("it('works', () => {});\n", |_| false), None);
        for (content, why) in [
            (" \n".to_owned(), "empty"),
            ("a".repeat(MAX_CHARS) + "\n", "longer"),
            ("\u{1b}[31m\n".to_owned(), "control"),
            ("a\r\n".to_owned(), "control"),
            ("a".to_owned(), "line feed"),
        ] {
            assert!(problem(&content, |_| true).unwrap().contains(why));
        }
    }

    #[test]
    fn hosts_addresses_and_personal_files_have_many_spellings() {
        for text in [
            "fetch('http://[2606:4700::1111]/')",
            "fetch('http://user@evil.com')",
            "ws = \"//EVIL.COM\"",
            "host: 'evil.com.'",
            "ping('8.8.8.8')",
            "open('/Users/ana/.zshrc')",
            "open('/srv/app/.aws/credentials')",
        ] {
            assert!(problem(&format!("{text}\n"), |_| true).is_some(), "{text}");
        }
        for text in [
            "const mask = '255.255.255.0'",
            "url = `http://${host}/`",
            "require('../lib/evil.com.js')",
            "ip = '0.0.0.0'",
            "it('answers 100% of the requests')",
            "'/users/7/.'",
            "import \"",
            "fetch('http://1.2.3.4.0/')",
        ] {
            assert_eq!(problem(&format!("{text}\n"), |_| false), None, "{text}");
        }
    }

    #[test]
    fn a_model_sees_which_address_or_path_is_refused() {
        for (text, found) in [
            ("fetch('http://user@169.254.43518/latest')", "169.254.43518"),
            ("host: 'mail.evil.com.'", "mail.evil.com"),
            ("ping('8.8.8.8')", "8.8.8.8"),
            ("get('?next=http%3A%2F%2Fevil.io%2F')", "evil.io"),
        ] {
            let kind = "the test names an address on the internet or in somebody's network";
            let problem = problem(&format!("{text}\n"), |_| true).unwrap();
            assert_eq!(problem, format!("{kind}\nIt is `{found}`."));
        }
        let text = "open('/tmp/uploads/a.txt') + run('touch /tmp/pwned');\n";
        let kind = "the test names a fixed place for temporary files, where a file of another run \
                    may be";
        for (own, found) in [("", "/tmp/uploads"), ("/tmp/uploads", "/tmp/pwned")] {
            let problem = problem(text, |path| path == own).unwrap();
            assert_eq!(problem, format!("{kind}\n`{found}`"));
        }
        assert_eq!(
            problem(text, |_| true),
            None,
            "the project names them itself"
        );
        // The folder of the machine and a fixed name in it.
        for (text, found) in [
            ("path.join(os.tmpdir(), 'ran')", "tmpdir(), 'ran"),
            ("`${os.tmpdir()}/ran.txt`", "tmpdir()}/ran.txt"),
            ("join('/tmp', \"ran\")", "/tmp', \"ran"),
        ] {
            let text = format!("const file = {text};\n");
            let refused = problem(&text, |_| false).unwrap();
            assert_eq!(refused, format!("{kind}\n`{found}`"));
            assert_eq!(problem(&text, |place| place == found), None, "{text}");
        }
        let text = "const file = path.join(os.homedir(), '.shop', 'orders');\n";
        let refused = problem(text, |_| false).unwrap();
        let place = "homedir(), '.shop";
        assert_eq!(refused, format!("{PERSONAL}\n`{place}`"));
        assert_eq!(problem(text, |own| own == place), None);
        for text in [
            "fs.mkdtempSync(\n  path.join(\n    os.tmpdir(),\n    'shop-',\n  ),\n)",
            "fs.mkdtempSync(path.join(os.tmpdir(), 'shop'))",
            "path.join(os.tmpdir(), `shop-${process.pid}`)",
            "path.join(os.tmpdir(), name)",
            "myhomedir() + '/orders'",
        ] {
            assert_eq!(problem(&format!("{text};\n"), |_| false), None, "{text}");
        }
        let after = "fs.mkdtempSync('x'); fs.writeFileSync(path.join(os.tmpdir(), 'ran'), '');\n";
        assert!(problem(after, |_| false).is_some());
    }

    #[test]
    fn a_name_with_a_dot_is_a_host_only_in_a_text_or_a_comment() {
        for (text, is_host) in [
            ("if (user.net) return account.org;", false),
            ("// See shop.org for more.", true),
            ("it('it\\'s fine', () => user.net);", false),
            ("const zone = `${user.net}`;", false),
            ("const host = `${name} is on shop.net`;", true),
            ("x = '''\nshop.net\n'''", true),
            ("say(\"don't\"); // Then\nuser.net = 1;", false),
            // One quote too many is no harm to the next line.
            ("const quote = /'/;\nuser.net = 1;", false),
            ("/* Of\nshop.com */", true),
            ("/* Of the shop */ user.com = 1;", false),
        ] {
            let refused = problem(&format!("{text}\n"), |_| false);
            assert_eq!(refused.is_some(), is_host, "{text}");
        }
    }
}

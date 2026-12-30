//! Which input of a request a value is: the part it was read from, and the names under which the
//! code read it there.
//!
//! The walk sees every name on the value's way anyway (`const { dir } = req.query`, a helper that
//! reads `options.dir`, `param(req, 'dir')`), so it keeps them. A finding then says where a request
//! has to carry the value, and nobody has to look for it in the text a second time.

use std::sync::Arc;

use jss_core::InputLoc;

/// Most inputs that one value remembers (`req.query.q || req.body.q`).
const MAX_INPUTS: usize = 4;
/// Most names of one input. What is deeper is a tree that the code walks, not a field.
const MAX_STEPS: usize = 6;

/// The members of a `URL`.
const URL_PARTS: [&str; 10] = [
    "hash",
    "host",
    "hostname",
    "href",
    "origin",
    "pathname",
    "port",
    "protocol",
    "search",
    "searchParams",
];

/// A part of a request, or of what a client sends without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The request object itself (`@Req() req`).
    Request,
    Query,
    Body,
    Params,
    Headers,
    Cookies,
    Files,
    /// The address, or its path.
    Url,
    /// The data of a socket event, or the arguments of a tool.
    Message,
}

impl Part {
    /// The part that a property of a request object holds.
    pub fn of_property(name: &str) -> Option<Self> {
        Some(match name {
            "query" => Self::Query,
            "body" | "payload" => Self::Body,
            "params" => Self::Params,
            "headers" => Self::Headers,
            "cookies" | "signedCookies" => Self::Cookies,
            "file" | "files" => Self::Files,
            "url" | "originalUrl" | "path" => Self::Url,
            _ => return None,
        })
    }

    /// The part that a method of a request object reads: `req.get('x')`, `c.req.param('id')`,
    /// `await request.json()`.
    pub fn of_method(name: &str) -> Option<Self> {
        Some(match name {
            "get" | "header" => Self::Headers,
            "param" => Self::Params,
            "query" => Self::Query,
            "json" | "text" | "formData" | "parseBody" => Self::Body,
            _ => return None,
        })
    }

    /// The part that a parameter decorator of a controller hands in: `@Query('x')`, `@Body()`.
    pub fn of_decorator(name: &str) -> Option<Self> {
        Some(match name {
            "Query" | "QueryParam" | "QueryParams" => Self::Query,
            "Body" | "BodyParam" => Self::Body,
            "Param" | "Params" => Self::Params,
            "Headers" | "HeaderParam" | "HeaderParams" => Self::Headers,
            "CookieParam" | "CookieParams" => Self::Cookies,
            "UploadedFile" | "UploadedFiles" => Self::Files,
            "Req" => Self::Request,
            "MessageBody" => Self::Message,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Query => "query",
            Self::Body => "body",
            Self::Params => "params",
            Self::Headers => "headers",
            Self::Cookies => "cookies",
            Self::Files => "files",
            Self::Url => "url",
            Self::Message => "message",
        }
    }
}

/// One step from a value to a part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A member by its name, `o.name` or `o.get('name')`.
    Name(String),
    /// The name that the function takes as its argument of this index (`req.query[name]`).
    Argument(usize),
    /// An element of a list by its number.
    Index(u32),
    /// Any element of a list.
    Element,
    /// The object that a text spells out (`JSON.parse(req.query.filter)`).
    Parsed,
    /// Only the host of an address: `base` in `new URL('/login', base)`.
    Host,
    /// A name that only the running code knows.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Root {
    Part(Part),
    /// Summary pass: the parameter (or the field of one) whose value starts at this offset, as in
    /// [`super::Origin::contributors`].
    Param(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Input {
    root: Root,
    path: Vec<Step>,
    /// The value is a text by now: what is read of it by name was parsed out of it first.
    text: bool,
    /// How many objects or lists the code itself has put around the value (`{ dir: value }`).
    boxed: u8,
}

impl Input {
    fn whole(root: Root) -> Self {
        Self {
            root,
            path: Vec::new(),
            text: false,
            boxed: 0,
        }
    }

    fn at(part: Part, name: &str) -> Self {
        Self {
            path: vec![Step::Name(name.to_owned())],
            ..Self::whole(Root::Part(part))
        }
    }

    /// The whole address of the request.
    fn address(&self) -> bool {
        self.root == Root::Part(Part::Url) && self.path.is_empty()
    }

    /// The input that is `step` below this one; `None` when that is no input (`req.user`).
    fn below(&self, step: &Step) -> Option<Self> {
        let mut input = self.clone();
        if input.boxed > 0 {
            input.boxed -= 1;
            return Some(input);
        }
        let name = match step {
            Step::Name(name) if name == "length" => return Some(input),
            Step::Host => {
                match input.root {
                    // What it is of the caller's value, the caller knows.
                    Root::Param(_) => input.push(Step::Host),
                    Root::Part(_) if input.address() => return Some(Self::at(Part::Url, "host")),
                    Root::Part(_) => input.text = true,
                }
                return Some(input);
            }
            // `new URL(req.query.to).href`: a part of that very text.
            Step::Name(name)
                if input.text && URL_PARTS.contains(&name.as_str()) && !input.address() =>
            {
                return Some(input);
            }
            Step::Name(name) => Some(name.as_str()),
            // `req.params[0]` is the first wildcard of the route.
            Step::Index(index)
                if input.root == Root::Part(Part::Params) && input.path.is_empty() =>
            {
                return Some(Self::at(Part::Params, &index.to_string()));
            }
            _ => None,
        };
        match (input.root, input.path.as_slice(), name) {
            (Root::Part(Part::Request), [], Some(name)) => {
                return Part::of_property(name).map(|part| Self::whole(Root::Part(part)));
            }
            (Root::Part(Part::Request), [], None) => return None,
            // `new URL(req.url).searchParams`, `url.parse(req.url).query`: the query. The path is the
            // address still; the host is the one that the client asked for. Any other name is one
            // that `querystring.parse(...)` found in the address.
            (Root::Part(Part::Url), [], Some(name)) => {
                return Some(match name {
                    "searchParams" | "search" | "query" => Self::whole(Root::Part(Part::Query)),
                    "pathname" | "path" | "href" | "url" => input,
                    "host" | "hostname" | "origin" | "port" | "protocol" => {
                        Self::at(Part::Url, "host")
                    }
                    _ => Self::at(Part::Query, name),
                });
            }
            // `cookie.parse(req.headers.cookie).session`
            (Root::Part(Part::Headers), [Step::Name(header)], Some(name))
                if header.eq_ignore_ascii_case("cookie") =>
            {
                return Some(Self::at(Part::Cookies, name));
            }
            _ => {}
        }
        match step {
            // The words of a text, not the elements of a list.
            Step::Element | Step::Index(_) | Step::Unknown | Step::Argument(_) if input.text => {}
            Step::Parsed => {
                input.text = false;
                input.push(Step::Parsed);
            }
            step => {
                if input.text {
                    input.text = false;
                    input.push(Step::Parsed);
                }
                input.push(step.clone());
            }
        }
        Some(input)
    }

    fn push(&mut self, step: Step) {
        // The body, the query and a message are read from a text in any case.
        let read = matches!(self.root, Root::Part(_)) && self.path.is_empty();
        if step == Step::Parsed && read {
            return;
        }
        if self.path.len() < MAX_STEPS {
            self.path.push(step);
        } else if let Some(last) = self.path.last_mut() {
            *last = Step::Unknown;
        }
    }
}

/// The inputs that a value carries, the likeliest first. Empty: the walk does not know them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inputs(Option<Arc<[Input]>>);

impl Inputs {
    pub fn part(part: Option<Part>) -> Self {
        Self::from(
            part.map(|part| Input::whole(Root::Part(part)))
                .into_iter()
                .collect(),
        )
    }

    /// The parameter whose value starts at the offset `at`.
    pub fn param(at: u32) -> Self {
        Self::from(vec![Input::whole(Root::Param(at))])
    }

    fn from(inputs: Vec<Input>) -> Self {
        Self((!inputs.is_empty()).then(|| inputs.into()))
    }

    fn list(&self) -> &[Input] {
        self.0.as_deref().unwrap_or_default()
    }

    fn map(&self, change: impl Fn(&mut Input)) -> Self {
        Self::from(
            self.list()
                .iter()
                .cloned()
                .map(|mut input| {
                    change(&mut input);
                    input
                })
                .collect(),
        )
    }

    /// What `step` reads of the value.
    pub fn below(&self, step: &Step) -> Self {
        Self::from(self.list().iter().filter_map(|i| i.below(step)).collect())
    }

    pub fn named(&self, name: &str) -> Self {
        self.below(&Step::Name(name.to_owned()))
    }

    /// The value as a text.
    pub fn text(&self) -> Self {
        self.map(|input| input.text = true)
    }

    /// The object or list that the code makes around the value.
    pub fn boxed(&self) -> Self {
        self.map(|input| input.boxed = input.boxed.saturating_add(1))
    }

    /// These, and the inputs of a value that this one was put together with.
    pub fn and(&self, other: &Self) -> Self {
        if self.0.is_none() || self == other {
            return other.clone();
        }
        let mut all = self.list().to_vec();
        for input in other.list() {
            if all.len() < MAX_INPUTS && !all.contains(input) {
                all.push(input.clone());
            }
        }
        if all.len() == self.list().len() {
            return self.clone();
        }
        Self::from(all)
    }

    /// Whether the value is the parameter that starts at `at`, and nothing that was made of it or
    /// read from it. What the walk does not know counts as such.
    pub fn is_param(&self, at: u32) -> bool {
        match self.list() {
            [] => true,
            [only] => *only == Input::whole(Root::Param(at)),
            _ => false,
        }
    }

    /// The field of a parameter that is read at `to`, where the parameter starts at `from`.
    pub fn moved(&self, from: u32, to: u32) -> Self {
        self.map(|input| {
            if input.root == Root::Param(from) {
                input.root = Root::Param(to);
            }
        })
    }

    /// Whether nothing but the host that the request was sent to is in the value. A browser that
    /// follows a link to the app sends the app's own.
    pub fn own_host(&self) -> bool {
        let host = |input: &Input| match (input.root, input.path.as_slice()) {
            (Root::Part(Part::Url | Part::Headers), [Step::Name(name)]) => {
                name.eq_ignore_ascii_case("host")
            }
            _ => false,
        };
        !self.list().is_empty() && self.list().iter().all(host)
    }

    /// For a summary: the inputs that come from the parameter at `at`.
    pub fn of_param(&self, at: u32) -> Self {
        let own = |input: &&Input| input.root == Root::Param(at);
        Self::from(self.list().iter().filter(own).cloned().collect())
    }

    /// The one field of its parameter that a function goes on with (`const { dir } = options`), when
    /// it is one: a caller that writes the object out hands in that field only.
    pub fn field(&self) -> Option<&str> {
        let field = |input: &'_ Input| match input.path.first() {
            Some(Step::Name(name)) => Some(name.clone()),
            _ => None,
        };
        let list = self.list();
        let first = list.first().and_then(field)?;
        // A full list may have left some out.
        let one = list.len() < MAX_INPUTS && list.iter().all(|i| field(i).as_ref() == Some(&first));
        match list.first()?.path.first()? {
            Step::Name(name) if one => Some(name),
            _ => None,
        }
    }

    /// For the summary of a function that returns client data itself.
    pub fn of_request(&self) -> Self {
        let own = |input: &&Input| matches!(input.root, Root::Part(_));
        Self::from(self.list().iter().filter(own).cloned().collect())
    }

    /// The inputs of an argument, where a function goes on with what `summary` reads of its
    /// parameter. `field` is the field that the argument stands for already, `given` what the call
    /// has for the names that the function takes.
    pub fn through(&self, summary: &Self, field: Option<&str>, given: &[Step]) -> Self {
        if summary.0.is_none() {
            return self.clone();
        }
        let mut all: Vec<Input> = Vec::new();
        for inner in summary.list() {
            let path = match (field, inner.path.as_slice()) {
                (Some(field), [Step::Name(first), rest @ ..]) if first == field => rest,
                (_, path) => path,
            };
            for outer in self.list() {
                if let Some(input) = reached(outer.clone(), path, inner, given)
                    && all.len() < MAX_INPUTS
                    && !all.contains(&input)
                {
                    all.push(input);
                }
            }
        }
        Self::from(all)
    }

    /// What a function returns of the request, with the names that the call gives it.
    pub fn returned(&self, given: &[Step]) -> Self {
        let named = |input: &Input| reached(Input::whole(input.root), &input.path, input, given);
        Self::from(self.list().iter().filter_map(named).collect())
    }

    /// For the report: the parts of a request and the names in them.
    pub fn located(&self) -> Vec<InputLoc> {
        self.list()
            .iter()
            .filter_map(|input| match input.root {
                Root::Part(part) => Some(InputLoc {
                    part: part.name(),
                    path: input
                        .path
                        .iter()
                        .map(|step| match step {
                            Step::Name(name) => name.clone(),
                            Step::Host => "host".to_owned(),
                            Step::Element | Step::Index(_) => "[]".to_owned(),
                            Step::Parsed => "{}".to_owned(),
                            Step::Argument(_) | Step::Unknown => "*".to_owned(),
                        })
                        .collect(),
                }),
                Root::Param(_) => None,
            })
            .collect()
    }
}

/// `start` followed along `path`, and what the function did to `inner` at the end of it.
fn reached(start: Input, path: &[Step], inner: &Input, given: &[Step]) -> Option<Input> {
    let mut input = path.iter().try_fold(start, |input, step| match step {
        Step::Argument(index) => input.below(given.get(*index).unwrap_or(&Step::Unknown)),
        other => input.below(other),
    })?;
    input.text |= inner.text;
    input.boxed = input.boxed.saturating_add(inner.boxed);
    Some(input)
}

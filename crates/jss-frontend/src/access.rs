//! Records of somebody else: `GET /notes/:id` gives the note of that id to whoever is signed in.
//!
//! The walk finds the lookup of a record by an id of the request (the sinks of `packs/access.yaml`).
//! That alone is no flaw. It is one where the route wants a session, the project itself gives a caller
//! only the records of its own elsewhere (`Note.find({ user: req.user.id })`), and no function on the way
//! asks whose the record is. The three are looked for here, in the text of the functions: a check has too
//! many forms for a list of calls, and one that is missed is a false alarm in every app that has it. So
//! any sign of a check counts as one.

use std::collections::BTreeMap;
use std::path::Path;

use jss_core::{Auth, VulnClass};

use crate::ScanReport;

/// Names for whose something is, lower case without underscores.
const OWNERS: [&str; 24] = [
    "userid",
    "user",
    "uid",
    "ownerid",
    "owner",
    "authorid",
    "author",
    "createdby",
    "createdbyid",
    "creatorid",
    "creator",
    "accountid",
    "account",
    "organizationid",
    "organisationid",
    "orgid",
    "teamid",
    "workspaceid",
    "tenantid",
    "companyid",
    "clerkid",
    "customerid",
    "memberid",
    "userref",
];

/// What an account is known by: `req.user.id`, `session.user.email`.
const KNOWN_BY: [&str; 8] = [
    "id", "_id", "uid", "uuid", "sub", "username", "email", "login",
];

/// Words that only a check of rights has, lower case.
const CHECKS: [&str; 24] = [
    "forbidden",
    "403",
    "not allowed",
    "not own",
    "permission",
    "permit",
    "access denied",
    "accessdenied",
    "owner(",
    "ownership",
    "belongs",
    "belong to",
    "hasaccess",
    "checkaccess",
    "verifyaccess",
    "authorize",
    "member",
    "ability",
    "deny",
    "policy",
    "policies",
    "visibility",
    "public",
    "role",
];

/// Whether `name` says whose something is: `userId`, `created_by`, `owner`.
pub(crate) fn owner_name(name: &str) -> bool {
    let plain: String = name
        .chars()
        .filter(|c| *c != '_' && *c != '$')
        .flat_map(char::to_lowercase)
        .collect();
    OWNERS.contains(&plain.as_str())
}

/// Whether `name` is the key of a record's id: `id`, `_id`, `uuid`, `noteId`.
pub(crate) fn id_name(name: &str) -> bool {
    !owner_name(name)
        && (matches!(name, "id" | "_id" | "uuid" | "ID" | "publicId")
            || name.ends_with("Id")
            || name.ends_with("_id")
            || name.ends_with("ID"))
}

/// A chain of names in a text: `req.user?.id`.
struct Chain<'a> {
    start: usize,
    end: usize,
    parts: Vec<&'a str>,
}

/// The chains of names of `text`, in their order.
fn chains(text: &str) -> Vec<Chain<'_>> {
    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$');
    let mut all = Vec::new();
    let mut at = 0;
    while let Some(start) = text
        .get(at..)
        .and_then(|rest| rest.find(name))
        .map(|found| at + found)
    {
        let rest = text.get(start..).unwrap_or_default();
        let end = rest
            .find(|c: char| !(name(c) || matches!(c, '.' | '?' | '!')))
            .unwrap_or(rest.len());
        let whole = rest.get(..end).unwrap_or_default();
        // `a ? b : c` and `a.b != c` are no chains of names.
        let whole = whole.trim_end_matches(['?', '!', '.']);
        all.push(Chain {
            start,
            end: start + whole.len(),
            parts: whole
                .split(['.', '?', '!'])
                .filter(|part| !part.is_empty())
                .collect(),
        });
        at = start + whole.len().max(1);
    }
    all
}

impl Chain<'_> {
    /// Whether it stands for an account: `userId`, `note.author`, `req.user.id`, and `note.user.equals`,
    /// which is called on one.
    fn is_of_an_account(&self) -> bool {
        let calls = ["equals", "toString", "includes", "some", "toHexString"];
        let parts = match self.parts.split_last() {
            Some((last, rest)) if calls.contains(last) => rest,
            _ => self.parts.as_slice(),
        };
        let Some((last, rest)) = parts.split_last() else {
            return false;
        };
        owner_name(last) && !matches!(parts, ["req" | "request" | "ctx" | "session", "user"])
            || KNOWN_BY.contains(last) && rest.iter().any(|part| owner_name(part))
            || matches!(*last, "username" | "email") && !rest.is_empty() && rest != ["req", "body"]
    }
}

/// Whether a function with this text may ask whose a record is. The caller's own account has to come from
/// somewhere (`const userId = session.user.id`), and its presence is asked for (`if (!userId)`): that is a
/// check of the login. Every other use of an account may be the check.
pub(crate) fn asks_whose(text: &str) -> bool {
    let lower = text.to_ascii_lowercase().replace("unauthorized", "");
    if CHECKS.iter().any(|sign| lower.contains(sign)) {
        return true;
    }
    chains(text)
        .iter()
        .filter(|chain| chain.is_of_an_account())
        .any(|chain| {
            let before = text.get(..chain.start).unwrap_or_default().trim_end();
            let after = text.get(chain.end..).unwrap_or_default();
            let next = after.trim_start();
            let compared = ["=", "!="].iter().any(|sign| next.starts_with(sign));
            let presence = before.ends_with('!') && !compared && !next.starts_with('(')
                || before.ends_with("typeof")
                || before.ends_with("if (") && next.starts_with(')');
            let named = |text: &str| {
                let kinds = ["const", "let", "var"];
                kinds.iter().any(|kind| text.ends_with(kind))
            };
            // `const userId =`, `const { userId } =`
            let inside = before
                .rsplit_once('{')
                .is_some_and(|(head, names)| named(head.trim_end()) && !names.contains('}'));
            let declared = named(before) && next.starts_with('=') || inside;
            // `= session.user.id;`
            let given = before.ends_with('=')
                && !before.ends_with("==")
                && !before.ends_with("!=")
                && (after.is_empty() || after.starts_with([';', '\n', '\r', '?', ',']));
            !(presence || declared || given)
        })
}

/// What a lookup is made on: `note` of `prisma.note.findUnique`, `Note` of `Note.findById`, `notes` of
/// `.where(eq(notes.id, id))`.
fn model_of(api: &str, argument: &str) -> Option<String> {
    let object = api.rsplit_once('.').map_or("", |(object, _)| object);
    let last = object.rsplit(['.', '(', ')']).find(|part| !part.is_empty());
    let named = last.filter(|name| !matches!(*name, "this" | "db" | "prisma" | "tx" | "client"));
    let of_the_column = || {
        let column = argument.split_once("eq(")?.1.split(',').next()?;
        let (table, _) = column.trim().rsplit_once('.')?;
        table.rsplit('.').next().filter(|name| !name.is_empty())
    };
    named.or_else(of_the_column).map(str::to_owned)
}

/// Whether `word` names the model `short`: `Note`, `notes`, `noteModel`, `NoteRepository`.
fn names_the_model(word: &str, short: &str) -> bool {
    let start = word.get(..short.len());
    let ending = word.get(short.len()..).unwrap_or_default();
    start.is_some_and(|start| start.eq_ignore_ascii_case(short))
        && matches!(
            ending,
            "" | "s" | "Model" | "Repository" | "Repo" | "Collection" | "Table" | "sTable"
        )
}

/// Whether the project gives a caller only its own records of `model` somewhere: it looks for several of
/// them by the caller's account. A field for an owner alone says less: the author's name on a page that
/// everybody may read.
fn listed_by_owner(texts: &BTreeMap<String, String>, model: &str) -> bool {
    const REACH: usize = 420;
    const SEVERAL: [&str; 9] = [
        "find",
        "findMany",
        "findAll",
        "findAndCount",
        "findAndCountAll",
        "paginate",
        "count",
        "countDocuments",
        "where",
    ];
    let plain = model.trim_start_matches('_');
    let short = ["Model", "Repository", "Repo", "Collection", "Table"]
        .iter()
        .find_map(|ending| plain.strip_suffix(ending))
        .filter(|name| !name.is_empty())
        .unwrap_or(plain);
    texts.values().any(|text| {
        chains(text).iter().any(|chain| {
            let mut to = (chain.end + REACH).min(text.len());
            while !text.is_char_boundary(to) {
                to -= 1;
            }
            let near = text.get(chain.end..to).unwrap_or_default();
            let near = near.split(";\n").next().unwrap_or(near);
            // `Note.find(…)`, `prisma.note.findMany(…)`
            let on_the_model = chain.parts.split_last().is_some_and(|(call, object)| {
                SEVERAL.contains(call)
                    && object
                        .last()
                        .is_some_and(|name| names_the_model(name, short))
            });
            // `.from(notes).where(…)`
            let from_the_table = chain
                .parts
                .last()
                .is_some_and(|name| names_the_model(name, short))
                && near
                    .trim_start_matches(')')
                    .trim_start()
                    .starts_with(".where(");
            (on_the_model || from_the_table) && by_the_caller(near)
        })
    })
}

/// Whether a query names an owner and gives it the caller: `{ userId: session.user.id }`, `{ userId }`,
/// `eq(notes.userId, user.id)`.
fn by_the_caller(query: &str) -> bool {
    chains(query).iter().any(|chain| {
        if !chain.parts.last().is_some_and(|name| owner_name(name)) {
            return false;
        }
        let after = query.get(chain.end..).unwrap_or_default().trim_start();
        let Some(value) = after.strip_prefix([':', ',']) else {
            // `{ where: { userId } }`
            return after.starts_with('}');
        };
        let value = value.trim_start();
        let value = value
            .split(['\n', ',', '}', ')'])
            .next()
            .unwrap_or_default();
        let value = value.to_ascii_lowercase();
        let caller = [
            "user", "session", "auth", "uid", "decoded", "payload", "token",
        ];
        caller.iter().any(|word| value.contains(word))
    })
}

/// Keeps of the lookups by an id those that are a flaw: see the module's text.
pub fn settle(root: &Path, reports: &mut [ScanReport]) {
    let of_the_class = |report: &ScanReport| {
        let mut found = report.findings.iter();
        found.any(|finding| finding.class == VulnClass::BrokenAccessControl)
    };
    if !reports.iter().any(of_the_class) {
        return;
    }
    let read = |report: &ScanReport| {
        let file = report.module.file.clone();
        let text = std::fs::read_to_string(root.join(&file)).ok()?;
        Some((file, text))
    };
    let texts: BTreeMap<String, String> = reports.iter().filter_map(read).collect();
    let mut private: BTreeMap<String, bool> = BTreeMap::new();
    for report in reports {
        report.findings.retain(|finding| {
            if finding.class != VulnClass::BrokenAccessControl {
                return true;
            }
            let entry = finding.entry.as_deref().unwrap_or_default();
            let of_one_record = entry.contains('{') && entry.contains('/');
            let for_staff = [entry, finding.file.as_str()]
                .iter()
                .any(|text| text.to_ascii_lowercase().contains("admin"));
            let model = model_of(&finding.sink.api, &finding.sink.arg);
            finding.auth == Auth::User
                && of_one_record
                && !for_staff
                && model.is_some_and(|model| {
                    !owner_name(&model)
                        && *private
                            .entry(model.clone())
                            .or_insert_with(|| listed_by_owner(&texts, &model))
                })
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_login_check_does_not_ask_whose_a_record_is() {
        for text in [
            "async (req, res) => { const note = await Note.findById(req.params.id); res.json(note); }",
            "async (req, res) => { if (!req.user) return res.status(401).end(); res.json(await Note.findById(req.params.id)); }",
            "async function GET(req, { params }) { const session = await auth(); if (!session?.user?.id) return no(); return Response.json(await prisma.note.findUnique({ where: { id: params.id } })); }",
            "async (req, res) => { const userId = req.user.id; if (!userId) return res.sendStatus(401); await Note.findByIdAndDelete(req.params.id); }",
            "async (c) => { const { userId } = await auth(); if (!userId) throw new Error('Unauthorized'); return c.json(await get(c.req.param('id'))); }",
        ] {
            assert!(!asks_whose(text), "{text}");
        }
    }

    #[test]
    fn every_other_use_of_the_account_may_be_the_check() {
        for text in [
            "async (req, res) => { const note = await Note.findById(req.params.id); if (note.userId !== req.user.id) return res.status(404).end(); res.json(note); }",
            "async (req, res) => { const note = await Note.findOne({ _id: req.params.id, user: req.user._id }); res.json(note); }",
            "async (req, res) => { const note = await notes.get(req.params.id, req.user.id); res.json(note); }",
            "async (req, res) => { const note = await Note.findById(req.params.id); if (!note.author.equals(me)) throw no; res.json(note); }",
            "async (req, res) => { if (!(await requireOwner(req))) return; await Note.findByIdAndDelete(req.params.id); }",
            "async (req, res) => { const userId = req.user.id; const note = await load(req.params.id); if (note.createdBy === userId) res.json(note); }",
            "async (req, res) => { const item = await Item.findById(req.params.id); if (req.session.user.username !== item.username) return res.status(500).end(); res.json(item); }",
            "async (req, res) => { const no = await denyUnlessMember(req); if (no) return res.end(); res.json(await Book.findOne({ bookID: req.params.id })); }",
        ] {
            assert!(asks_whose(text), "{text}");
        }
    }

    #[test]
    fn records_are_private_where_the_project_lists_them_by_the_caller() {
        let listed = |text: &str, model: &str| {
            let texts = BTreeMap::from([("a.ts".to_owned(), text.to_owned())]);
            listed_by_owner(&texts, model)
        };
        for (text, model) in [
            (
                "res.json(await Note.find({ user: req.user.id }).sort('-at'));",
                "Note",
            ),
            (
                "return prisma.note.findMany({\n  where: { userId: session.user.id },\n});",
                "note",
            ),
            (
                "const mine = await this.noteModel.find({ userId });",
                "noteModel",
            ),
            (
                "db.select().from(notes).where(eq(notes.userId, user.id));",
                "notes",
            ),
        ] {
            assert!(listed(text, model), "{text}");
        }
        for text in [
            "res.json(await Note.find({}).populate('user'));",
            "const Note = model('Note', new Schema({ user: { type: ObjectId, ref: 'User' } }));",
            "await Note.create({ title, user: req.user.id });",
            "await Post.find({ user: req.user.id });",
        ] {
            assert!(!listed(text, "Note"), "{text}");
        }
    }

    #[test]
    fn the_names_of_owners_ids_and_models() {
        let owners = ["userId", "user_id", "createdBy", "owner", "workspaceId"];
        assert!(owners.iter().all(|name| owner_name(name)));
        assert!(
            ["id", "_id", "noteId", "note_id"]
                .iter()
                .all(|name| id_name(name))
        );
        assert!(
            !["title", "userId", "valid"]
                .iter()
                .any(|name| id_name(name))
        );
        let model = |api: &str, argument: &str| model_of(api, argument).unwrap_or_default();
        assert_eq!(model("prisma.note.findUnique", ""), "note");
        assert_eq!(model("Note.findById", ""), "Note");
        assert_eq!(model(".where", "eq(schema.notes.id, id)"), "notes");
    }
}

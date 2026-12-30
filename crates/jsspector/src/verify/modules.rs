//! Which files of a project load each other.

use super::sink_binding::is_code_offset;
use jss_core::resolve::{Workspace, resolve};
use std::collections::BTreeSet;
use std::path::Path;

pub(super) struct Modules<'a> {
    pub(super) files: BTreeSet<String>,
    workspace: Workspace,
    /// Gives a file as it was scanned.
    pub(super) read: &'a dyn Fn(&str) -> Option<String>,
}

impl<'a> Modules<'a> {
    pub(super) fn new(
        root: &Path,
        files: impl IntoIterator<Item = String>,
        read: &'a dyn Fn(&str) -> Option<String>,
    ) -> Self {
        Self {
            files: files.into_iter().collect(),
            workspace: Workspace::load(root),
            read,
        }
    }

    /// The file of the project that `module` is in the file `from`.
    pub(super) fn file(&self, from: &str, module: &str) -> Option<String> {
        resolve(from, module, &self.files)
            .or_else(|| (self.workspace).resolve_typescript(from, module, &self.files))
            .or_else(|| self.workspace.resolve_alias(from, module, &self.files))
    }

    /// The files of the project that `file` loads.
    pub(super) fn loaded(&self, file: &str) -> Vec<String> {
        let source = (self.read)(file).unwrap_or_default();
        let words = ["require(", "import(", "import ", "from "].into_iter();
        let modules = words.flat_map(|word| source.match_indices(word));
        let modules = modules.filter_map(|(at, word)| {
            let module = source.get(at + word.len()..)?.strip_prefix(['\'', '"'])?;
            let module = self.file(file, module.split(['\'', '"']).next()?)?;
            is_code_offset(&source, at).then_some(module)
        });
        modules.collect()
    }

    /// Whether the file `from` is the file `to`, or loads it, itself or through others.
    pub(super) fn reaches(&self, from: &str, to: &str) -> bool {
        let mut open = vec![from.to_owned()];
        let mut seen = BTreeSet::new();
        while let Some(file) = open.pop() {
            if file == to {
                return true;
            }
            if seen.insert(file.clone()) {
                open.extend(self.loaded(&file));
            }
        }
        false
    }
}

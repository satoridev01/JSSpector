//! Private, previously verified data-only library probes.
//!
//! A recipe records the input shape, not a verdict or an oracle. It is written only after the
//! verifier has observed the selected sink, prototype pollution, a clean control, and a direct
//! product replay. A later checkout must independently pass all of those checks again. Exact
//! fixture contents stay in the user's data directory, never in the public exploit recipe corpus.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use jss_core::{Finding, VulnClass};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::library::LibraryProbe;

const SCHEMA_VERSION: u8 = 1;
const MAX_RECIPE_BYTES: u64 = 256 * 1024;
const MAX_FILES_TO_INSPECT: usize = 32;
const MAX_MATCHES: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    schema_version: u8,
    signature: String,
    id: String,
    origin_fingerprint: String,
    probe: LibraryProbe,
}

pub(super) struct Matched {
    pub id: String,
    pub origin_fingerprint: String,
    pub origin_module: String,
    pub origin_export: String,
    pub probe: LibraryProbe,
}

pub(super) struct Book {
    root: Option<PathBuf>,
}

impl Book {
    pub fn new(root: Option<&Path>) -> Self {
        Self {
            root: root.map(Path::to_path_buf),
        }
    }

    pub fn lookup(&self, root: &Path, finding: &Finding) -> Vec<Matched> {
        let Some(store) = &self.root else {
            return Vec::new();
        };
        let Some(signature) = signature(finding) else {
            return Vec::new();
        };
        let Ok(entries) = fs::read_dir(store.join(&signature)) else {
            return Vec::new();
        };
        let mut paths: Vec<_> = entries
            .flatten()
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
            .map(|entry| entry.path())
            .collect();
        paths.sort();
        paths
            .into_iter()
            .take(MAX_FILES_TO_INSPECT)
            .filter_map(|path| read(&path))
            .filter(|stored| stored.signature == signature && valid(stored))
            .filter_map(|stored| {
                bind(root, finding, &stored.probe).map(|probe| Matched {
                    // This stable path is relative to the private user-data directory. Reports
                    // identify the exact learned record without exposing the user's home path.
                    id: format!("library-recipes/{signature}/{}.json", stored.id),
                    origin_fingerprint: stored.origin_fingerprint,
                    origin_module: stored.probe.module,
                    origin_export: stored.probe.export,
                    probe,
                })
            })
            .take(MAX_MATCHES)
            .collect()
    }

    pub fn record_verified(&self, finding: &Finding, probe: &LibraryProbe) -> Result<(), String> {
        let Some(store) = &self.root else {
            return Ok(());
        };
        let Some(signature) = signature(finding) else {
            return Err(
                "only dynamic-key prototype-pollution library probes can be learned".into(),
            );
        };
        let id = recipe_id(&signature, &finding.fingerprint, probe);
        let stored = Stored {
            schema_version: SCHEMA_VERSION,
            signature: signature.clone(),
            id: id.clone(),
            origin_fingerprint: finding.fingerprint.clone(),
            probe: probe.clone(),
        };
        let bytes = serde_json::to_vec(&stored).map_err(|error| error.to_string())?;
        if bytes.len() as u64 > MAX_RECIPE_BYTES {
            return Err("verified library probe exceeds private recipe limit".into());
        }
        let directory = store.join(signature);
        fs::create_dir_all(&directory)
            .map_err(|error| format!("cannot create private library recipe directory: {error}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                .map_err(|error| format!("cannot protect private library recipes: {error}"))?;
        }
        let path = directory.join(format!("{id}.json"));
        if path.exists() {
            return if read(&path).is_some_and(|existing| existing == stored) {
                Ok(())
            } else {
                Err("private library recipe ID collides with a different record".into())
            };
        }
        let mut temporary = tempfile::NamedTempFile::new_in(&directory)
            .map_err(|error| format!("cannot stage private library recipe: {error}"))?;
        temporary
            .write_all(&bytes)
            .map_err(|error| format!("cannot write private library recipe: {error}"))?;
        temporary
            .persist_noclobber(&path)
            .map_err(|error| format!("cannot save private library recipe: {error}"))?;
        Ok(())
    }
}

impl PartialEq for Stored {
    fn eq(&self, other: &Self) -> bool {
        self.schema_version == other.schema_version
            && self.signature == other.signature
            && self.id == other.id
            && self.origin_fingerprint == other.origin_fingerprint
            && self.probe == other.probe
    }
}

fn read(path: &Path) -> Option<Stored> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_RECIPE_BYTES {
        return None;
    }
    serde_json::from_slice(&fs::read(path).ok()?).ok()
}

fn valid(stored: &Stored) -> bool {
    stored.schema_version == SCHEMA_VERSION
        && stored.id == recipe_id(&stored.signature, &stored.origin_fingerprint, &stored.probe)
        && stored.origin_fingerprint.len() == 16
        && stored
            .origin_fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        && stored.signature.len() == 64
        && stored
            .signature
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
}

fn bind(root: &Path, finding: &Finding, original: &LibraryProbe) -> Option<LibraryProbe> {
    // The selected sink itself identifies the generated packaging. The Odoo adapter verifies its
    // exact module wrapper in LibraryProbe::validate; a copied fixture never gets to select an
    // arbitrary generated target or change the trusted oracle.
    if original.export == "load" {
        let mut generated = original.clone();
        generated.module = finding
            .sink
            .file
            .as_deref()
            .unwrap_or(&finding.file)
            .to_owned();
        generated.adapter = "odoo_define_file_map".to_owned();
        if generated.validate(root, finding).is_ok() {
            return Some(generated);
        }
    }
    original
        .validate(root, finding)
        .ok()
        .map(|()| original.clone())
}

fn signature(finding: &Finding) -> Option<String> {
    if finding.class != VulnClass::PrototypePollution || finding.source.kind != "dynamic-key" {
        return None;
    }
    let shape = serde_json::to_vec(&(
        "library-probe-recipe-v1",
        finding.class.name(),
        finding.function.as_str(),
        finding.source.kind,
        finding.source.expr.as_str(),
        finding.sink.api.as_str(),
        finding.sink.arg.as_str(),
    ))
    .ok()?;
    Some(digest(&shape))
}

fn recipe_id(signature: &str, origin_fingerprint: &str, probe: &LibraryProbe) -> String {
    let mut hasher = Sha256::new();
    hasher.update(signature.as_bytes());
    hasher.update(origin_fingerprint.as_bytes());
    // Plain data always serializes; without it the identifier would only be less specific.
    hasher.update(serde_json::to_vec(probe).unwrap_or_default());
    format!("{:x}", hasher.finalize())
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use jss_core::{Auth, Severity, SinkLoc, SourceLoc};
    use std::collections::BTreeMap;

    fn finding(file: &str) -> Finding {
        Finding {
            file: file.into(),
            sink: SinkLoc {
                file: None,
                api: "deconstructedSheets[key][property] =".into(),
                arg: "sheet.id".into(),
                line: 10,
                col: 1,
            },
            class: VulnClass::PrototypePollution,
            severity: Severity::Low,
            confidence: "heuristic",
            auth: Auth::NoneDetected,
            function: "deconstructSheets".into(),
            entry: None,
            entry_at: None,
            source: SourceLoc {
                kind: "dynamic-key",
                expr: "sheet.id".into(),
                line: 10,
                col: 4,
                inputs: Vec::new(),
            },
            stored_by: None,
            trace: Vec::new(),
            key: "synthetic".into(),
            fingerprint: "0123456789abcdef".into(),
        }
    }

    fn probe() -> LibraryProbe {
        LibraryProbe {
            module: "src/migrations/data.ts".into(),
            export: "load".into(),
            adapter: "object_argument".into(),
            attack_fixture: super::super::library::FileFixture {
                files: BTreeMap::from([("part.xml".into(), "attack".into())]),
            },
            control_fixture: super::super::library::FileFixture {
                files: BTreeMap::from([("part.xml".into(), "benign".into())]),
            },
        }
    }

    #[test]
    fn verified_probe_rebinds_to_recognized_bundle_without_a_plan() {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        let store = tempfile::tempdir().unwrap();
        fs::create_dir_all(source.path().join("src/migrations")).unwrap();
        fs::write(
            source.path().join("src/migrations/data.ts"),
            "export function load() {}\n",
        )
        .unwrap();
        let bundle = "addons/spreadsheet/static/src/o_spreadsheet/o_spreadsheet.js";
        fs::create_dir_all(
            target
                .path()
                .join("addons/spreadsheet/static/src/o_spreadsheet"),
        )
        .unwrap();
        fs::write(
            target.path().join(bundle),
            "// @odoo-module ignore\n/** This file is generated by o-spreadsheet build tools. */\nodoo.define('@spreadsheet/o_spreadsheet/o_spreadsheet', ['@odoo/owl'], function (require) {\nreturn { load(files) { return files; } };\n});\n",
        )
        .unwrap();
        let book = Book::new(Some(store.path()));
        let upstream = finding("src/xlsx/conversion/table_conversion.ts");
        assert!(probe().validate(source.path(), &upstream).is_ok());
        book.record_verified(&upstream, &probe()).unwrap();
        let matched = book.lookup(target.path(), &finding(bundle));
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].origin_fingerprint, "0123456789abcdef");
        assert!(matched[0].id.starts_with("library-recipes/"));
        assert_eq!(matched[0].probe.module, bundle);
        assert_eq!(matched[0].probe.adapter, "odoo_define_file_map");
        assert_eq!(matched[0].probe.attack_fixture, probe().attack_fixture);
    }
}

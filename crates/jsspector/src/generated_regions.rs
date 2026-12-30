//! Recover analyzable units from large, region-marked generated JavaScript bundles.
//!
//! A generated bundle can be larger than the frontend's safe parser limit while each
//! `//#region` emitted by the bundler is small. Every original line belongs to exactly one
//! virtual unit: region bodies go to numbered files and all other lines (including marker
//! comments) go to a wrapper file. No virtual file is allowed past the ordinary parser cap.
//! Full coverage here means every partition parsed and its walker finished. Splitting the
//! bundle's shared lexical scope into virtual files can lose some cross-region call links;
//! findings that depend on those links still need upstream source analysis. In particular, a
//! clean region scan cannot prove the absence of cross-region flows. Recovery is limited to the
//! recognized Odoo spreadsheet AOT/Rolldown bundle shape, with marker comments at the generated
//! factory scope. The shape and lexical checks reject unsupported marker layouts.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;

use jss_core::{ClassSet, FileClass, Finding, SourceFile, SourceKind, content};
use jss_frontend::{ParsePool, ScanReport, ScanStatus};

const MAX_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REGIONS: usize = 2_048;

#[derive(Debug)]
struct Unit {
    name: String,
    text: String,
    /// One original, one-based line number for each virtual line.
    lines: Vec<u32>,
}

impl Unit {
    fn new(name: String) -> Self {
        Self {
            name,
            text: String::new(),
            lines: Vec::new(),
        }
    }

    fn push_line(&mut self, text: &str, line: u32) -> Result<(), String> {
        if self.text.len().saturating_add(text.len()) > content::MAX_FILE_BYTES as usize {
            return Err(format!("{} exceeds the parser size limit", self.name));
        }
        self.text.push_str(text);
        self.lines.push(line);
        Ok(())
    }

    fn original_line(&self, virtual_line: u32) -> Result<u32, String> {
        let offset = virtual_line
            .checked_sub(1)
            .and_then(|line| usize::try_from(line).ok())
            .ok_or_else(|| format!("invalid line {virtual_line} in {}", self.name))?;
        self.lines
            .get(offset)
            .copied()
            .ok_or_else(|| format!("unmapped line {virtual_line} in {}", self.name))
    }
}

/// `None` means there were no region markers. Malformed markers fail closed.
fn split(text: &str) -> Result<Option<Vec<Unit>>, String> {
    let mut wrapper = Unit::new("wrapper.js".to_owned());
    let mut regions = Vec::new();
    let mut active: Option<Unit> = None;
    let mut saw_marker = false;
    let mut covered = 0usize;

    for (index, line) in text.split_inclusive('\n').enumerate() {
        let original_line = u32::try_from(index + 1).map_err(|_| "too many lines")?;
        let marker = line.trim_end();
        if marker.starts_with("//#region") {
            saw_marker = true;
            if active.is_some() {
                return Err(format!("nested region at line {original_line}"));
            }
            let Some(name) = marker.strip_prefix("//#region ") else {
                return Err(format!("malformed region marker at line {original_line}"));
            };
            if name.trim().is_empty() {
                return Err(format!("empty region marker at line {original_line}"));
            }
            if regions.len() >= MAX_REGIONS {
                return Err(format!("more than {MAX_REGIONS} regions"));
            }
            wrapper.push_line(line, original_line)?;
            active = Some(Unit::new(format!("region_{:04}.js", regions.len())));
        } else if marker.starts_with("//#endregion") {
            saw_marker = true;
            if marker != "//#endregion" {
                return Err(format!(
                    "malformed endregion marker at line {original_line}"
                ));
            }
            let Some(region) = active.take() else {
                return Err(format!("unmatched endregion at line {original_line}"));
            };
            if region.text.trim().is_empty() {
                return Err(format!("empty region ending at line {original_line}"));
            }
            regions.push(region);
            wrapper.push_line(line, original_line)?;
        } else if let Some(region) = &mut active {
            region.push_line(line, original_line)?;
        } else {
            wrapper.push_line(line, original_line)?;
        }
        covered += line.len();
    }
    if !saw_marker {
        return Ok(None);
    }
    if active.is_some() {
        return Err("unclosed region at end of file".to_owned());
    }
    if regions.is_empty() || covered != text.len() {
        return Err("region partition does not cover the entire file".to_owned());
    }
    let mut units = Vec::with_capacity(regions.len() + 1);
    units.push(wrapper);
    units.extend(regions);
    if units.iter().map(|unit| unit.text.len()).sum::<usize>() != text.len() {
        return Err("region partition lost source bytes".to_owned());
    }
    Ok(Some(units))
}

fn map_line(units: &BTreeMap<String, Unit>, path: &str, line: u32) -> Result<u32, String> {
    units
        .get(path)
        .ok_or_else(|| format!("unknown virtual file {path}"))?
        .original_line(line)
}

fn remap(
    finding: &mut Finding,
    units: &BTreeMap<String, Unit>,
    bundle: &str,
) -> Result<(), String> {
    let origin = finding.file.clone();
    let page_label = format!("PAGE {origin}");
    if finding.entry.as_deref() == Some(page_label.as_str()) {
        finding.entry = Some(format!("PAGE {bundle}"));
    }
    finding.source.line = map_line(units, &origin, finding.source.line)?;
    let sink_file = finding.sink.file.as_deref().unwrap_or(&origin);
    finding.sink.line = map_line(units, sink_file, finding.sink.line)?;
    if finding.sink.file.is_some() {
        finding.sink.file = Some(bundle.to_owned());
    }
    for step in &mut finding.trace {
        let file = step.file.as_deref().unwrap_or(&origin);
        step.line = map_line(units, file, step.line)?;
        if step.file.is_some() {
            step.file = Some(bundle.to_owned());
        }
    }
    if let Some(entry) = &mut finding.entry_at {
        entry.line = map_line(units, &entry.file, entry.line)?;
        entry.file = bundle.to_owned();
    }
    if let Some(stored) = &mut finding.stored_by {
        stored.line = map_line(units, &stored.file, stored.line)?;
        stored.file = bundle.to_owned();
    }
    finding.file = bundle.to_owned();
    Ok(())
}

fn read_bounded(file: &SourceFile) -> Result<Vec<u8>, String> {
    let input = fs::File::open(&file.abs_path).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    input
        .take(MAX_BUNDLE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > MAX_BUNDLE_BYTES {
        return Err(format!(
            "bundle exceeds the {MAX_BUNDLE_BYTES}-byte recovery limit"
        ));
    }
    if bytes.len() as u64 != file.size {
        return Err("bundle changed size during analysis".to_owned());
    }
    Ok(bytes)
}

fn supported_bundle(text: &str) -> bool {
    const HEADER: &str = "// @odoo-module ignore\n// Transpiled AOT with https://github.com/rrahir/spreadsheet-tools\n/**\n* This file is generated by o-spreadsheet build tools. Do not edit it.\n";
    const DEFINE: &str = "odoo.define('@spreadsheet/o_spreadsheet/o_spreadsheet', ['@odoo/owl'], function (require) {";
    const RUNTIME: &str = "//#region \\0rolldown/runtime.js";
    text.starts_with(HEADER)
        && text.lines().take(16).any(|line| line == DEFINE)
        && text.lines().find(|line| line.starts_with("//#region")) == Some(RUNTIME)
        && text.trim_end().ends_with("});")
        && text
            .rsplit_once("//#endregion")
            .is_some_and(|(_, tail)| tail.contains("return __exports;"))
}

fn validate_marker_placement(text: &str) -> Result<(), String> {
    let mut offsets = Vec::new();
    let mut line_numbers = Vec::new();
    let mut offset = 0usize;
    for (index, line) in text.split_inclusive('\n').enumerate() {
        if line.starts_with("//#region") || line.starts_with("//#endregion") {
            offsets.push(offset);
            line_numbers.push(index + 1);
        }
        offset += line.len();
    }
    for (line, depth) in line_numbers
        .into_iter()
        .zip(content::code_brace_depths(text.as_bytes(), &offsets))
    {
        if depth != Some(1) {
            return Err(format!(
                "region marker at line {line} is outside the Odoo module boundary"
            ));
        }
    }
    Ok(())
}

fn scan_bundle(
    pool: &ParsePool,
    file: &SourceFile,
    selection: ClassSet,
) -> Result<Option<(Vec<Finding>, bool)>, String> {
    let bytes = read_bounded(file)?;
    if !selection.contains(jss_core::classify::with_header(file.path_class, &bytes)) {
        return Ok(None);
    }
    let text = std::str::from_utf8(&bytes).map_err(|error| error.to_string())?;
    if !supported_bundle(text) {
        if text.contains("//#region") || text.contains("//#endregion") {
            return Err(
                "region markers do not match the supported Odoo generated bundle".to_owned(),
            );
        }
        return Ok(None);
    }
    validate_marker_placement(text)?;
    let Some(units) = split(text)? else {
        return Ok(None);
    };
    let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
    let mut sources = Vec::with_capacity(units.len());
    let mut maps = BTreeMap::new();
    for unit in units {
        let path = directory.path().join(&unit.name);
        fs::write(&path, &unit.text).map_err(|error| error.to_string())?;
        sources.push(SourceFile {
            rel_path: unit.name.clone(),
            rel_path_os: unit.name.clone().into(),
            abs_path: path,
            kind: SourceKind::Js,
            path_class: FileClass::Source,
            package_type: file.package_type,
            size: unit.text.len() as u64,
        });
        maps.insert(unit.name.clone(), unit);
    }
    let mut reports = pool.scan(&sources, ClassSet::ALL);
    jss_frontend::attach_entries(directory.path(), &mut reports);
    let mut findings = Vec::new();
    let mut truncated = false;
    let mut errors = Vec::new();
    if reports.len() != sources.len() {
        errors.push(format!(
            "only {} of {} virtual units produced reports",
            reports.len(),
            sources.len()
        ));
    }
    for ScanReport {
        rel_path,
        status,
        truncated: unit_truncated,
        findings: mut unit_findings,
        ..
    } in reports
    {
        match status {
            ScanStatus::Scanned => {}
            ScanStatus::Skipped(reason) | ScanStatus::Panicked(reason) => {
                errors.push(format!("{rel_path}: {reason}"));
            }
        }
        truncated |= unit_truncated;
        for finding in &mut unit_findings {
            remap(finding, &maps, &file.rel_path)?;
        }
        findings.extend(unit_findings);
    }
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(Some((findings, truncated)))
}

/// Replace an oversized file's skip only if all of its region units were analyzed.
pub(crate) fn recover(
    pool: &ParsePool,
    files: &[SourceFile],
    selection: ClassSet,
    reports: &mut [ScanReport],
) {
    for report in reports {
        let Some(file) = files.iter().find(|file| {
            file.rel_path == report.rel_path
                && file.kind == SourceKind::Js
                && file.size > content::MAX_FILE_BYTES
                && file.size <= MAX_BUNDLE_BYTES
        }) else {
            continue;
        };
        if !matches!(report.status, ScanStatus::Skipped(_)) {
            continue;
        }
        match scan_bundle(pool, file, selection) {
            Ok(Some((findings, truncated))) => {
                report.status = ScanStatus::Scanned;
                report.findings = findings;
                report.truncated = truncated;
            }
            Ok(None) => {}
            Err(error) => {
                if let ScanStatus::Skipped(reason) = &mut report.status {
                    reason.push_str("; generated region recovery failed: ");
                    reason.push_str(&error);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::split;

    #[test]
    fn partition_maps_every_line_and_byte() {
        let text = "first();\n//#region src/a.js\nsecond();\n//#endregion\nthird();\n//#region x\nfourth();\n//#endregion\nlast();\n";
        let units = split(text).unwrap().unwrap();
        assert_eq!(
            units.iter().map(|unit| unit.text.len()).sum::<usize>(),
            text.len()
        );
        assert_eq!(units[0].lines, [1, 2, 4, 5, 6, 8, 9]);
        assert_eq!(units[1].lines, [3]);
        assert_eq!(units[2].lines, [7]);
        assert!(units[0].text.contains("first();"));
        assert!(units[0].text.contains("last();"));
    }

    #[test]
    fn malformed_markers_never_claim_complete_coverage() {
        for source in [
            "//#region x\nfoo();\n",
            "//#endregion\nfoo();\n",
            "//#region x\n//#region y\nfoo();\n//#endregion\n//#endregion\n",
            "//#region x\nfoo();\n//#endregion extra\n",
            "//#region\nfoo();\n//#endregion\n",
            "//#region x\n//#endregion\n",
        ] {
            assert!(split(source).is_err(), "unexpectedly accepted {source:?}");
        }
    }

    #[test]
    fn marker_names_are_never_used_as_output_paths() {
        let units = split("//#region ../../outside.js\nconst x = 1;\n//#endregion\n")
            .unwrap()
            .unwrap();
        assert_eq!(units[1].name, "region_0000.js");
    }
}

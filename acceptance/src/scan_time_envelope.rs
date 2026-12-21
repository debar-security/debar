use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::{Outcome, workspace_root};

pub const INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 35;
pub const MOST_WORK_DONE_FOR_THE_WORK_CHARGED: u64 = 2;
pub const EVENT_SITES_PROVEN_BY_PICTURES: &[(&str, &str)] = &[(
    "crates/formats/src/picture_fingerprint.rs",
    "PictureFingerprint",
)];
const TENTHS: u64 = 10;
const PRODUCT_CRATES: &str = "crates";
const SOURCE_DIRECTORY: &str = "src";
const WORK_METER: &str = "crates/matching/src/work_meter.rs";
const EVENT_KIND_PATH: &str = "SetupWork::";
const TEST_MODULE_START: &str = "#[cfg(test)]\nmod ";
const TEST_MODULE_FILE: &str = "tests.rs";

#[must_use]
pub fn most_instructions_for(units_charged: u64) -> u64 {
    most_instructions_at_tenths(
        units_charged,
        MOST_WORK_DONE_FOR_THE_WORK_CHARGED.saturating_mul(TENTHS),
    )
}

#[must_use]
pub fn most_instructions_at_tenths(units_charged: u64, tenths_of_the_charge: u64) -> u64 {
    units_charged
        .saturating_mul(INSTRUCTIONS_A_UNIT_STANDS_FOR)
        .saturating_mul(tenths_of_the_charge)
        / TENTHS
}

pub fn fixed_cost_event_sites() -> Outcome<BTreeSet<(String, String)>> {
    let root = workspace_root();
    let mut sites = BTreeSet::new();
    for crate_directory in fs::read_dir(root.join(PRODUCT_CRATES))? {
        let source = crate_directory?.path().join(SOURCE_DIRECTORY);
        if source.is_dir() {
            add_event_sites_under(&root, &source, &mut sites)?;
        }
    }
    Ok(sites)
}

fn add_event_sites_under(
    root: &Path,
    directory: &Path,
    sites: &mut BTreeSet<(String, String)>,
) -> Outcome<()> {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        if path.is_dir() {
            add_event_sites_under(root, &path, sites)?;
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        let is_product_source = path.extension().is_some_and(|extension| extension == "rs")
            && path.file_name().is_none_or(|name| name != TEST_MODULE_FILE)
            && relative != WORK_METER;
        if !is_product_source {
            continue;
        }
        let text = fs::read_to_string(&path)?;
        for kind in event_kinds_charged_in(product_code(&text)) {
            sites.insert((relative.clone(), kind));
        }
    }
    Ok(())
}

fn event_kinds_charged_in(code: &str) -> impl Iterator<Item = String> + '_ {
    code.match_indices(EVENT_KIND_PATH).map(|(at, _)| {
        code.get(at.saturating_add(EVENT_KIND_PATH.len())..)
            .unwrap_or_default()
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect()
    })
}

fn product_code(text: &str) -> &str {
    let Some(start) = text.rfind(TEST_MODULE_START) else {
        return text;
    };
    let (before, module) = text.split_at(start);
    match module.find(['{', ';']).and_then(|at| module.get(at..)) {
        Some(rest) if rest.starts_with(';') || closes_at_the_end(rest) => before,
        Some(_) | None => text,
    }
}

fn closes_at_the_end(braced: &str) -> bool {
    let mut depth = 0usize;
    for (at, character) in braced.char_indices() {
        match character {
            '{' => depth = depth.saturating_add(1),
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return braced
                        .get(at.saturating_add(1)..)
                        .is_some_and(|rest| rest.trim().is_empty());
                }
            }
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{fixed_cost_event_sites, most_instructions_at_tenths, most_instructions_for};
    use crate::Outcome;

    #[test]
    fn the_event_sites_are_read_from_the_product_code() -> Outcome<()> {
        let sites = fixed_cost_event_sites()?;
        let site = |file: &str, kind: &str| (file.to_owned(), kind.to_owned());
        assert!(
            sites.contains(&site("crates/formats/src/codec_input.rs", "InflatedBlock")),
            "{sites:?}"
        );
        assert!(
            sites.contains(&site("crates/formats/src/rar/rar3_tables.rs", "RarBlock")),
            "{sites:?}"
        );
        assert!(
            !sites.contains(&site("crates/formats/src/pdf/filters.rs", "InflatedBlock")),
            "a charge in a test module is not a site: {sites:?}"
        );
        Ok(())
    }

    #[test]
    fn the_bound_is_twice_the_instructions_charged() {
        assert_eq!(most_instructions_for(10), 700);
        assert_eq!(most_instructions_at_tenths(10, 28), 980);
    }
}

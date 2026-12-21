use crate::requirements::TextFile;

pub const ALLOWED_CHARGE_SITES: [&str; 99] = [
    "crates/formats/src/aspack_packed_executables.rs",
    "crates/formats/src/aspack_packed_executables/blocks.rs",
    "crates/formats/src/authenticode/digests.rs",
    "crates/formats/src/authenticode/encoded_elements.rs",
    "crates/formats/src/authenticode/rsa.rs",
    "crates/formats/src/authenticode/trust_store.rs",
    "crates/formats/src/bzip2/written_out.rs",
    "crates/formats/src/bzip2_stream.rs",
    "crates/formats/src/cabinet/files.rs",
    "crates/formats/src/cabinet/lzx.rs",
    "crates/formats/src/cabinet/lzx_codes.rs",
    "crates/formats/src/cabinet/lzx_folder.rs",
    "crates/formats/src/cabinet/mszip.rs",
    "crates/formats/src/context.rs",
    "crates/formats/src/deflate_decoder.rs",
    "crates/formats/src/executable_layout.rs",
    "crates/formats/src/executable_layout/version_information.rs",
    "crates/formats/src/executable_layout/version_information/resource_pages.rs",
    "crates/formats/src/executable_layout/windows_executable_icons/icon_metrics.rs",
    "crates/formats/src/filtered_history.rs",
    "crates/formats/src/flash/child_output.rs",
    "crates/formats/src/gzip/decompressed.rs",
    "crates/formats/src/held_bytes.rs",
    "crates/formats/src/html.rs",
    "crates/formats/src/html/kept_text.rs",
    "crates/formats/src/inflater.rs",
    "crates/formats/src/lzma_history.rs",
    "crates/formats/src/mail/typed_bounces.rs",
    "crates/formats/src/mew_packed_executables/lzma_blocks.rs",
    "crates/formats/src/nspack_packed_executables/decoder.rs",
    "crates/formats/src/object.rs",
    "crates/formats/src/ole2/compressed_container.rs",
    "crates/formats/src/ole2/sectors.rs",
    "crates/formats/src/ole2/zlib_stream.rs",
    "crates/formats/src/packed_executables/tag_bit_stream.rs",
    "crates/formats/src/packed_executables/working_image.rs",
    "crates/formats/src/pdf/document.rs",
    "crates/formats/src/pdf/document_parts.rs",
    "crates/formats/src/pdf/extraction.rs",
    "crates/formats/src/pdf/filters.rs",
    "crates/formats/src/pespin_packed_executables.rs",
    "crates/formats/src/pespin_packed_executables/layers.rs",
    "crates/formats/src/petite_packed_executables/original_entry.rs",
    "crates/formats/src/picture_fingerprint.rs",
    "crates/formats/src/prefix_codes.rs",
    "crates/formats/src/rar/entries.rs",
    "crates/formats/src/rar/entry_production.rs",
    "crates/formats/src/rar/present.rs",
    "crates/formats/src/rar/rar15_decoder.rs",
    "crates/formats/src/rar/rar20_tables.rs",
    "crates/formats/src/rar/rar3_decoder.rs",
    "crates/formats/src/rar/rar3_files.rs",
    "crates/formats/src/rar/rar3_ppmd.rs",
    "crates/formats/src/rar/rar3_releases.rs",
    "crates/formats/src/rar/rar3_tables.rs",
    "crates/formats/src/rar/rar4_stream.rs",
    "crates/formats/src/rar/rar5_decoder.rs",
    "crates/formats/src/rar/rar5_files.rs",
    "crates/formats/src/rar/rar5_output.rs",
    "crates/formats/src/rar/rar_codes.rs",
    "crates/formats/src/rtf.rs",
    "crates/formats/src/rtf/package.rs",
    "crates/formats/src/seven_zip/coder_bytes.rs",
    "crates/formats/src/seven_zip/entries.rs",
    "crates/formats/src/seven_zip/folder_on_demand.rs",
    "crates/formats/src/seven_zip/four_streams.rs",
    "crates/formats/src/seven_zip/opening.rs",
    "crates/formats/src/seven_zip/ppmd_stream.rs",
    "crates/formats/src/signature_program.rs",
    "crates/formats/src/signature_program/host_calls.rs",
    "crates/formats/src/signature_program/memory.rs",
    "crates/formats/src/upack_packed_executables/call_fixups.rs",
    "crates/formats/src/upack_packed_executables/decoder.rs",
    "crates/formats/src/upack_packed_executables/entry_walk.rs",
    "crates/formats/src/upack_packed_executables/locations.rs",
    "crates/formats/src/upx_packed_executables.rs",
    "crates/formats/src/upx_packed_executables/rebuilt_image.rs",
    "crates/formats/src/windows_executable_signatures.rs",
    "crates/formats/src/wwpack_packed_executables.rs",
    "crates/formats/src/wwpack_packed_executables/records.rs",
    "crates/formats/src/xz/unpacked.rs",
    "crates/formats/src/yc_packed_executables/emulator.rs",
    "crates/formats/src/zip/decoded.rs",
    "crates/formats/src/zip/deflate64.rs",
    "crates/formats/src/zip/members.rs",
    "crates/image-decoding/src/tiff_pictures.rs",
    "crates/matching/src/backtracking_search.rs",
    "crates/matching/src/digests.rs",
    "crates/matching/src/executable_icons.rs",
    "crates/matching/src/pattern_scan.rs",
    "crates/matching/src/searched_work.rs",
    "crates/matching/src/verification.rs",
    "crates/matching/src/whole_object.rs",
    "crates/matching/src/work_meter.rs",
    "crates/scan/src/byte_store.rs",
    "crates/scan/src/byte_store/tests.rs",
    "crates/scan/src/carried_bytes.rs",
    "crates/scan/src/own_bytes.rs",
    "crates/scan/src/scan.rs",
];

const ALLOWED_CHARGE_SITES_HOME: &str = "xtask/src/charge_sites.rs";
const CHARGE_CALLS: [&str; 3] = [".charge(", "SetupWork::", "uncharged_while"];
const CHARGE_PREFIX: &str = "charge_";

#[must_use]
pub fn is_product_source(path: &str) -> bool {
    let mut parts = path.split('/');
    parts.next() == Some("crates")
        && parts.next().is_some_and(|name| !name.is_empty())
        && parts.next() == Some("src")
        && std::path::Path::new(path)
            .extension()
            .is_some_and(|extension| extension == "rs")
}

#[must_use]
pub fn charges_the_scan_time_limit(text: &str) -> bool {
    CHARGE_CALLS.iter().any(|call| text.contains(call)) || names_a_charge(text)
}

fn names_a_charge(text: &str) -> bool {
    text.match_indices(CHARGE_PREFIX).any(|(at, _)| {
        let starts_a_name = text
            .get(..at)
            .and_then(|before| before.chars().next_back())
            .is_none_or(|previous| !(previous.is_ascii_alphanumeric() || previous == '_'));
        let continues_a_name = text
            .get(at.saturating_add(CHARGE_PREFIX.len())..)
            .and_then(|after| after.chars().next())
            .is_some_and(|next| next.is_ascii_lowercase() || next == '_');
        starts_a_name && continues_a_name
    })
}

#[must_use]
pub fn charge_site_findings(sources: &[TextFile], allowed: &[&str]) -> Vec<String> {
    let charging: Vec<&str> = sources
        .iter()
        .filter(|source| is_product_source(&source.path))
        .filter(|source| charges_the_scan_time_limit(&source.text))
        .map(|source| source.path.as_str())
        .collect();
    let unlisted = charging
        .iter()
        .filter(|path| !allowed.contains(path))
        .map(|path| {
            format!(
                "{path} charges the scan time limit, but only the files {ALLOWED_CHARGE_SITES_HOME} lists may; charge through one of them"
            )
        });
    let no_longer_charging = allowed
        .iter()
        .filter(|path| !charging.contains(path))
        .map(|path| {
            format!(
                "{path} is listed in {ALLOWED_CHARGE_SITES_HOME} as charging the scan time limit, but no longer does; remove it from the list"
            )
        });
    unlisted.chain(no_longer_charging).collect()
}

#[cfg(test)]
mod tests {
    use super::{charge_site_findings, charges_the_scan_time_limit, is_product_source};
    use crate::requirements::TextFile;

    fn source(path: &str, text: &str) -> TextFile {
        TextFile {
            path: path.to_owned(),
            text: text.to_owned(),
        }
    }

    #[test]
    fn each_kind_of_charge_call_is_found() {
        for text in [
            "work.charge(ByteWork::Read, 4)?;",
            "work.charge_setup(SetupWork::InflatedBlock);",
            "let kind = SetupWork::LzxBlock;",
            "meter.charge_bytes_within_the_budget(ByteWork::Decoded, 9)?;",
            "uncharged_while(|| decode())",
            "fn charge_rebuild(&self) {}",
        ] {
            assert!(charges_the_scan_time_limit(text), "{text}");
        }
    }

    #[test]
    fn names_that_only_contain_charge_are_not_charge_calls() {
        for text in [
            "let recharge_at = 4;",
            "const UNITS_CHARGED: u64 = 1;",
            "let charged = meter.spent();",
            "discharge_(x)",
        ] {
            assert!(!charges_the_scan_time_limit(text), "{text}");
        }
    }

    #[test]
    fn only_product_sources_are_checked() {
        assert!(is_product_source("crates/formats/src/gzip/decompressed.rs"));
        assert!(!is_product_source("crates/formats/tests/rar5_decoding.rs"));
        assert!(!is_product_source("acceptance/src/lib.rs"));
        assert!(!is_product_source("fuzz/fuzz_targets/gzip.rs"));
    }

    #[test]
    fn a_file_charging_outside_the_list_is_a_finding() {
        let findings = charge_site_findings(
            &[
                source(
                    "crates/formats/src/listed.rs",
                    "work.charge(ByteWork::Read, 1)?;",
                ),
                source(
                    "crates/formats/src/new_decoder.rs",
                    "work.charge_setup(SetupWork::RarBlock);",
                ),
                source(
                    "crates/formats/tests/decoder.rs",
                    "work.charge(ByteWork::Read, 1)?;",
                ),
            ],
            &["crates/formats/src/listed.rs"],
        );
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(
            findings[0].starts_with("crates/formats/src/new_decoder.rs charges"),
            "{findings:?}"
        );
    }

    #[test]
    fn a_listed_file_that_no_longer_charges_is_a_finding() {
        let findings = charge_site_findings(
            &[source("crates/formats/src/listed.rs", "fn decode() {}")],
            &[
                "crates/formats/src/listed.rs",
                "crates/formats/src/removed.rs",
            ],
        );
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(
            findings
                .iter()
                .all(|finding| finding.contains("no longer does")),
            "{findings:?}"
        );
    }
}

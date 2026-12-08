use debar_clamav_signatures::{
    Account, FileAccount, LineOutcome, ProgramAccount, ProgramNeed, ProgramReadiness,
};
use debar_image::{
    Image, ImageError, Provenance, RecordedForm, SectionExtent, SectionKind, SignatureGroup,
    SignaturePrograms,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

pub fn account_report(account: &Account, image: &[u8]) -> Result<Value, ImageError> {
    let opened = Image::open(image)?;
    let recognition_group = opened
        .object_kinds()?
        .and_then(|kinds| kinds.typing_rules().recognition_group);
    let sections: Vec<Value> = opened
        .sections()
        .iter()
        .map(|section| section_report(&opened, section, recognition_group))
        .collect::<Result<_, _>>()?;
    let databases: Vec<Value> = opened
        .databases()?
        .iter()
        .map(|database| {
            json!({
                "name": database.name,
                "version": database.version,
                "declared_signatures": database.declared_signature_count,
                "functionality_level": database.functionality_level,
                "provenance": match database.provenance {
                    Provenance::DetachedSignatureVerified => "signed container, detached signature verified",
                    Provenance::HeaderSignatureVerified => "signed container, header signature verified",
                    Provenance::IndexSignatureVerified => "signed container, index signature verified",
                    Provenance::UnsignedContainer => "unsigned container",
                },
            })
        })
        .collect();
    let files: Vec<Value> = account.files.iter().map(file_report).collect();
    let totals: serde_json::Map<String, Value> = LineOutcome::ALL
        .iter()
        .map(|outcome| {
            let count: usize = account.files.iter().map(|file| file.count(*outcome)).sum();
            (outcome_name(*outcome).to_owned(), json!(count))
        })
        .collect();
    Ok(json!({
        "signature_programs": programs_report(
            &account.programs,
            &programs_carrying_code(opened.signature_programs()?)?,
        ),
        "image": {
            "bytes": image.len(),
            "sha256": lowercase_hex(&Sha256::digest(image)),
            "sections": sections,
        },
        "databases": databases,
        "line_totals": totals,
        "files": files,
        "not_databases": account.not_databases,
    }))
}

fn section_report(
    opened: &Image<'_>,
    section: &SectionExtent,
    recognition_group: Option<SignatureGroup>,
) -> Result<Value, ImageError> {
    let recognises_types = section.kind == SectionKind::PatternGroup
        && recognition_group.is_some_and(|group| group.0 == section.qualifier);
    let window_overlap = if section.kind == SectionKind::PatternGroup {
        opened
            .pattern_group(SignatureGroup(section.qualifier))
            .ok()
            .flatten()
            .and_then(|group| group.report_windows())
            .map(|windows| windows.overlap)
    } else {
        None
    };
    let logical = if section.kind == SectionKind::LogicalGroup {
        opened
            .logical_group(SignatureGroup(section.qualifier))
            .ok()
            .flatten()
            .map(|group| {
                json!({
                    "subsignatures": group.subsignature_count(),
                    "counted_subsignatures": group.counted_subsignature_count(),
                    "counted_matches_at_most": group.counted_matches_at_most(),
                    "second_pass_subsignatures": group.second_pass_subsignature_count(),
                })
            })
    } else {
        None
    };
    let plug_ins = (section.kind == SectionKind::PlugInSubsignatures)
        .then(|| plug_in_report(opened, SignatureGroup(section.qualifier)))
        .flatten();
    let triggered_programs = if section.kind == SectionKind::SignaturePrograms {
        triggered_program_count(opened.signature_programs()?)?
    } else {
        None
    };
    Ok(json!({
        "triggered_programs": triggered_programs,
        "plug_in_subsignatures": plug_ins,
        "window_overlap": window_overlap,
        "logical": logical,
        "kind": if recognises_types {
            "type recognition signatures"
        } else {
            section_kind_name(section.kind)
        },
        "qualifier": format!("{:#08x}", section.qualifier),
        "bytes": section.range.len(),
        "items": section.item_count,
    }))
}

fn program_record_unreadable() -> ImageError {
    ImageError::CarriedSectionMalformed(SectionKind::SignaturePrograms)
}

fn triggered_program_count(
    programs: Option<SignaturePrograms<'_>>,
) -> Result<Option<usize>, ImageError> {
    let Some(programs) = programs else {
        return Ok(None);
    };
    let mut triggered = 0usize;
    for program in programs.programs() {
        if program.map_err(|_| program_record_unreadable())?.triggered {
            triggered = triggered.saturating_add(1);
        }
    }
    Ok(Some(triggered))
}

fn programs_carrying_code(
    programs: Option<SignaturePrograms<'_>>,
) -> Result<Vec<bool>, ImageError> {
    let Some(programs) = programs else {
        return Ok(Vec::new());
    };
    programs
        .programs()
        .map(|program| {
            program
                .map(|program| program.body.is_some())
                .map_err(|_| program_record_unreadable())
        })
        .collect()
}

fn programs_report(programs: &[ProgramAccount], carrying_code: &[bool]) -> Value {
    let code_in_image = |program: &ProgramAccount| {
        usize::try_from(program.image_program.0)
            .ok()
            .and_then(|record| carrying_code.get(record))
            .copied()
            .unwrap_or(false)
    };
    let runnable = programs
        .iter()
        .filter(|program| program.readiness == ProgramReadiness::Runnable)
        .count();
    let listed: Vec<Value> = programs
        .iter()
        .map(|program| match &program.readiness {
            ProgramReadiness::Runnable => json!({
                "container": program.container,
                "identifier": program.identifier,
                "state": "runnable",
                "code_in_image": code_in_image(program),
            }),
            ProgramReadiness::NotYetRunnable(needs) => json!({
                "container": program.container,
                "identifier": program.identifier,
                "state": "not yet runnable",
                "awaits": needs.iter().map(|need| need_name(*need)).collect::<Vec<_>>(),
                "code_in_image": code_in_image(program),
            }),
        })
        .collect();
    json!({
        "runnable": runnable,
        "not_yet_runnable": programs.len().saturating_sub(runnable),
        "programs": listed,
    })
}

fn need_name(need: ProgramNeed) -> String {
    match need {
        ProgramNeed::HookPoint(kind) => format!("hook point: {kind:?}"),
        ProgramNeed::HostCall(name) => format!("host call: {name}"),
        ProgramNeed::ExecutableFacts => "executable facts".to_owned(),
        ProgramNeed::Operation(name) => format!("operation: {name}"),
        ProgramNeed::LayoutBeyondForm => "a layout the program form cannot hold".to_owned(),
    }
}

fn plug_in_report(image: &Image<'_>, group: SignatureGroup) -> Option<Value> {
    let plug_ins = image.plug_in_subsignatures(group).ok().flatten()?;
    let form_count = |wanted: fn(&RecordedForm<'_>) -> bool| {
        plug_ins
            .expressions()
            .filter(|record| record.as_ref().is_ok_and(|record| wanted(&record.form)))
            .count()
    };
    let in_image = form_count(|form| matches!(form, RecordedForm::Automata { .. }));
    let backtracking = form_count(|form| matches!(form, RecordedForm::Backtracking(_)));
    Some(json!({
        "regular_expressions": plug_ins.expression_count(),
        "regular_expressions_with_automata_in_image": in_image,
        "regular_expressions_needing_backtracking": backtracking,
        "automata_bytes": plug_ins.automata_bytes(),
        "byte_comparisons": plug_ins.comparison_count(),
        "image_hashes": plug_ins.image_hash_count(),
    }))
}

fn file_report(file: &FileAccount) -> Value {
    let counts: serde_json::Map<String, Value> = LineOutcome::ALL
        .iter()
        .map(|outcome| {
            (
                outcome_name(*outcome).to_owned(),
                json!(file.count(*outcome)),
            )
        })
        .collect();
    let listed: Vec<Value> = file
        .lines
        .iter()
        .zip(1usize..)
        .filter(|(outcome, _)| {
            matches!(
                outcome,
                LineOutcome::OutsideFunctionalityLevel
                    | LineOutcome::Ignored
                    | LineOutcome::NotYetCompiled
            )
        })
        .map(|(outcome, line)| json!({ "line": line, "outcome": outcome_name(*outcome) }))
        .collect();
    json!({
        "file": file.file,
        "member": file.member,
        "kind": file.kind,
        "lines": file.lines.len(),
        "outcomes": counts,
        "lines_not_compiled": listed,
    })
}

fn outcome_name(outcome: LineOutcome) -> &'static str {
    match outcome {
        LineOutcome::Compiled => "compiled",
        LineOutcome::OutsideFunctionalityLevel => "outside_functionality_level",
        LineOutcome::Ignored => "ignored",
        LineOutcome::Comment => "comment",
        LineOutcome::NotASignature => "not_a_signature",
        LineOutcome::TargetNotLoaded => "target_not_loaded",
        LineOutcome::NotLoaded => "not_loaded",
        LineOutcome::NeverReports => "never_reports",
        LineOutcome::ShadowedByDuplicate => "shadowed_by_duplicate",
        LineOutcome::NotYetCompiled => "not_yet_compiled",
    }
}

fn section_kind_name(kind: SectionKind) -> &'static str {
    match kind {
        SectionKind::Databases => "databases",
        SectionKind::HashSizes => "hash sizes",
        SectionKind::HashFilter => "hash filter",
        SectionKind::HashEntries => "hash entries",
        SectionKind::PatternGroup => "pattern signatures",
        SectionKind::Names => "names",
        SectionKind::ObjectKinds => "object kinds",
        SectionKind::TypeMagic => "type magic",
        SectionKind::LogicalGroup => "logical signatures",
        SectionKind::UnwantedCategories => "categories of potentially unwanted signatures",
        SectionKind::SelectionFilters => "filters of the signature groups each kind selects",
        SectionKind::PlugInSubsignatures => {
            "regular expressions, byte comparisons and image hashes"
        }
        SectionKind::ContainerSignatures => "container signatures",
        SectionKind::EngineFeatures => "engine features",
        SectionKind::CertificateRules => "certificate rules",
        SectionKind::IconSignatures => "icon signatures",
        SectionKind::UrlRules => "URL rules",
        SectionKind::SignaturePrograms => "signature programs",
        SectionKind::EngineAlerts => "names of the alerts the engine raises",
    }
}

fn lowercase_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        use std::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
        text
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing, clippy::unwrap_used)]

    use super::{programs_carrying_code, programs_report};
    use debar_clamav_signatures::{ProgramAccount, ProgramNeed, ProgramReadiness};
    use debar_image::{
        ImageError, PointerNumbering, ProgramKind, ProgramRules, SectionKind, SignatureProgram,
        SignatureProgramId, SignaturePrograms, build_program_section,
    };

    fn rules() -> ProgramRules {
        ProgramRules {
            pointers: PointerNumbering {
                globals: 7,
                first_buffer: 8,
                first_frame: -1,
                frame_step: -1,
                renumbered_on_return: true,
            },
            facts: Vec::new(),
            most_active_frames: 1,
            largest_frame: 8,
        }
    }

    #[test]
    fn a_program_record_that_does_not_decode_fails_the_account() {
        let program = SignatureProgram {
            identifier: "x.cbc".to_owned(),
            kind: ProgramKind::Logical,
            from_signed_container: false,
            triggered: true,
            body: None,
        };
        let section = build_program_section(&rules(), &[program]).unwrap();
        let read = SignaturePrograms::read(&section).unwrap();
        assert_eq!(programs_carrying_code(Some(read)).unwrap(), [false]);

        let mut damaged = section;
        damaged.push(0);
        let rules_record =
            usize::try_from(u32::from_le_bytes(damaged[4..8].try_into().unwrap())).unwrap();
        let length_at = rules_record.checked_add(8).unwrap();
        let length_bytes = length_at..length_at.checked_add(4).unwrap();
        let length = u32::from_le_bytes(damaged[length_bytes.clone()].try_into().unwrap());
        damaged[length_bytes].copy_from_slice(&length.checked_add(1).unwrap().to_le_bytes());
        let read = SignaturePrograms::read(&damaged).unwrap();
        assert!(matches!(
            programs_carrying_code(Some(read)),
            Err(ImageError::CarriedSectionMalformed(
                SectionKind::SignaturePrograms
            ))
        ));
        assert_eq!(programs_carrying_code(None).unwrap(), Vec::<bool>::new());
    }

    #[test]
    fn programs_sharing_a_member_name_are_told_apart_by_their_image_record() {
        let account = |container: &str, record, readiness| ProgramAccount {
            container: container.to_owned(),
            identifier: "x.cbc".to_owned(),
            image_program: SignatureProgramId(record),
            readiness,
        };
        let programs = [
            account(
                "first.cvd",
                0,
                ProgramReadiness::NotYetRunnable(vec![ProgramNeed::ExecutableFacts]),
            ),
            account("second.cvd", 1, ProgramReadiness::Runnable),
        ];
        let report = programs_report(&programs, &[false, true]);
        let listed = &report["programs"];
        assert_eq!(listed[0]["container"], "first.cvd");
        assert_eq!(listed[0]["code_in_image"], false);
        assert_eq!(listed[1]["container"], "second.cvd");
        assert_eq!(listed[1]["code_in_image"], true);
    }
}

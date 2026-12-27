use debar_clamav_signatures::{
    Account, BeyondThisDebar, FileAccount, LineOutcome, ProgramAccount, ProgramNeed,
    ProgramReadiness,
};
use debar_image::{
    Image, ImageError, LeftOutBecause, PatternSignatureId, ProgramKind, Provenance, RecordedForm,
    RecordedOutcome, SectionExtent, SectionKind, SignatureGroup, SignaturePrograms,
    WhenSwitchedOff,
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

pub fn account_report(account: &Account, image: &[u8]) -> Result<Value, ImageError> {
    let opened = Image::open(image)?;
    let typing = opened.object_kinds()?.map(|kinds| kinds.typing_rules());
    let recognition = Recognition {
        from_the_databases: typing.and_then(|typing| typing.recognition_group),
        entries_beyond_the_reference: typing
            .map_or(0, |typing| u64::from(typing.entries_beyond_the_reference)),
        beyond_the_reference: typing.and_then(|typing| typing.recognition_beyond_the_reference),
    };
    let sections: Vec<Value> = opened
        .sections()
        .iter()
        .map(|section| section_report(&opened, section, recognition))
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
    let left_out: Vec<Value> = account
        .signatures_left_out()
        .iter()
        .map(|left_out| {
            json!({
                "file": left_out.file,
                "member": left_out.member,
                "holds": left_out.holds,
                "needs": left_out.needs,
                "lines": left_out.lines,
                "signed_by_the_publisher": left_out.signed_by_the_publisher,
                "switched_off": left_out.because == LeftOutBecause::SwitchedOff,
                "damaged": left_out.because == LeftOutBecause::Damaged,
            })
        })
        .collect();
    let switched_off: Vec<Value> = account
        .switched_off
        .iter()
        .map(|switched| {
            json!({
                "switch": switched.feature.name(),
                "debar": match switched.debar {
                    WhenSwitchedOff::ScansLess => "scans-less",
                    WhenSwitchedOff::MatchesDifferently => "matches-differently",
                },
                "file": switched.file,
                "member": switched.member,
                "line": switched.line,
            })
        })
        .collect();
    Ok(json!({
        "signature_programs": programs_report(
            &account.programs,
            &programs_carrying_code(program_section(&opened)?)?,
        ),
        "image": {
            "bytes": image.len(),
            "sha256": lowercase_hex(&Sha256::digest(image)),
            "sections": sections,
        },
        "databases": databases,
        "line_totals": totals,
        "files": files,
        "default_file_types": {
            "used": account.uses_the_default_file_types(),
            "types": account.default_file_types.len(),
        },
        "signatures_left_out": left_out,
        "switched_off": switched_off,
        "damaged": damaged(account),
        "without_a_hash": account.without_a_hash,
        "allowed_with_an_expired_certificate": allowed_out_of_date(account),
        "not_databases": account.not_databases,
    }))
}

fn damaged(account: &Account) -> Vec<Value> {
    account
        .damaged
        .iter()
        .map(|document| {
            json!({
                "file": document.file,
                "member": document.member,
                "line": document.line,
                "damage": document.damage.to_string(),
            })
        })
        .collect()
}

fn allowed_out_of_date(account: &Account) -> Vec<Value> {
    account
        .allowed_out_of_date
        .iter()
        .map(|allowed| {
            json!({
                "file": allowed.file,
                "why": allowed.certificate.to_string(),
            })
        })
        .collect()
}

#[derive(Clone, Copy)]
struct Recognition {
    from_the_databases: Option<SignatureGroup>,
    entries_beyond_the_reference: u64,
    beyond_the_reference: Option<SignatureGroup>,
}

fn section_report(
    opened: &Image<'_>,
    section: &SectionExtent,
    recognition: Recognition,
) -> Result<Value, ImageError> {
    let is = |group: Option<SignatureGroup>| {
        section.kind == SectionKind::PatternGroup
            && group.is_some_and(|group| group.0 == section.qualifier)
    };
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
        triggered_program_count(program_section(opened)?)?
    } else {
        None
    };
    let recognises_types = is(recognition.from_the_databases);
    let holds_kinds_beyond_the_reference = recognises_types || is(recognition.beyond_the_reference);
    let beyond_the_reference = if recognises_types {
        recognition.entries_beyond_the_reference
    } else if holds_kinds_beyond_the_reference {
        types_sought_by(opened, SignatureGroup(section.qualifier))?
    } else {
        0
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
        "items": section.item_count.saturating_sub(beyond_the_reference),
        "items_beyond_the_reference": holds_kinds_beyond_the_reference
            .then_some(beyond_the_reference),
    }))
}

fn types_sought_by(image: &Image<'_>, group: SignatureGroup) -> Result<u64, ImageError> {
    let unreadable = || ImageError::CarriedSectionMalformed(SectionKind::PatternGroup);
    let Some(group) = image.pattern_group(group)? else {
        return Ok(0);
    };
    let mut sought = 0u64;
    for index in 0..group.signature_count() {
        let id = u32::try_from(index).map_err(|_| unreadable())?;
        let signature = group
            .signature(PatternSignatureId(id))
            .map_err(|_| unreadable())?;
        if matches!(signature.outcome, RecordedOutcome::TypeFound(_)) {
            sought = sought.saturating_add(1);
        }
    }
    Ok(sought)
}

fn program_record_unreadable() -> ImageError {
    ImageError::CarriedSectionMalformed(SectionKind::SignaturePrograms)
}

fn program_section<'m>(image: &Image<'m>) -> Result<Option<SignaturePrograms<'m>>, ImageError> {
    let Some(programs) = image.signature_programs()? else {
        return Ok(None);
    };
    let listed = image
        .sections()
        .iter()
        .find(|section| section.kind == SectionKind::SignaturePrograms)
        .map(|section| section.item_count);
    if listed != Some(u64::from(programs.count())) {
        return Err(program_record_unreadable());
    }
    Ok(Some(programs))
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
        program
            .image_program
            .and_then(|id| usize::try_from(id.0).ok())
            .and_then(|record| carrying_code.get(record))
            .copied()
            .unwrap_or(false)
    };
    let in_state = |state: fn(&ProgramReadiness) -> bool| {
        programs
            .iter()
            .filter(|program| state(&program.readiness))
            .count()
    };
    let runnable = in_state(|readiness| *readiness == ProgramReadiness::Runnable);
    let inert = in_state(|readiness| *readiness == ProgramReadiness::Inert);
    let not_yet_runnable =
        in_state(|readiness| matches!(readiness, ProgramReadiness::NotYetRunnable(_)));
    let never_runs = in_state(|readiness| *readiness == ProgramReadiness::NeverRuns);
    let not_obeyed = in_state(|readiness| *readiness == ProgramReadiness::NotObeyed);
    let left_alone = |program: &ProgramAccount, state: &str, kind: ProgramKind| {
        json!({
            "container": program.container,
            "identifier": program.identifier,
            "state": state,
            "place": place_name(kind),
            "code_in_image": code_in_image(program),
        })
    };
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
                "awaits": needs.iter().map(what_is_awaited).collect::<Vec<_>>(),
                "code_in_image": code_in_image(program),
            }),
            ProgramReadiness::Inert => json!({
                "container": program.container,
                "identifier": program.identifier,
                "state": "inert",
                "code_in_image": code_in_image(program),
            }),
            ProgramReadiness::NeverRuns => {
                left_alone(program, "never runs", ProgramKind::BeforeClassification)
            }
            ProgramReadiness::NotObeyed => left_alone(program, "not obeyed", ProgramKind::Startup),
        })
        .collect();
    json!({
        "runnable": runnable,
        "not_yet_runnable": not_yet_runnable,
        "inert": inert,
        "never_runs": never_runs,
        "not_obeyed": not_obeyed,
        "programs": listed,
    })
}

fn what_is_awaited(need: &ProgramNeed) -> Value {
    let (kind, name) = match need {
        ProgramNeed::HookPoint(kind) => ("place", place_name(*kind).to_owned()),
        ProgramNeed::HostCall(name) => ("call", (*name).to_owned()),
        ProgramNeed::Operation(name) => ("operation", (*name).to_owned()),
        ProgramNeed::LayoutBeyondForm => ("layout", "larger than a program may have".to_owned()),
        ProgramNeed::TriggerForm => ("trigger", "of a form not matched yet".to_owned()),
        ProgramNeed::BeyondThisDebar(beyond) => (
            match beyond {
                BeyondThisDebar::FormatLevel(_) => "format",
                BeyondThisDebar::CallsUpTo(_) => "call",
                BeyondThisDebar::EngineValuesUpTo(_) => "engine-value",
            },
            beyond.to_string(),
        ),
    };
    json!({ "kind": kind, "name": name })
}

const fn place_name(kind: ProgramKind) -> &'static str {
    match kind {
        ProgramKind::Logical => "trigger",
        ProgramKind::ExecutableUnpacker => "packed-windows-executable",
        ProgramKind::Pdf => "pdf",
        ProgramKind::EveryExecutable => "windows-executable",
        ProgramKind::BeforeClassification => "metadata",
        ProgramKind::ElfUnpacker => "elf",
        ProgramKind::MachOUnpacker => "mach-o",
        ProgramKind::Startup => "start-up",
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
                    | LineOutcome::NeverReports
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
        LineOutcome::SwitchedOff => "switched_off",
        LineOutcome::PastDamage => "past_damage",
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
        SectionKind::SignaturesLeftOut => "files whose signatures are left out",
        SectionKind::SwitchedOff => "parts of a scan the databases switch off",
        SectionKind::TopLevelDomains => "top-level domains",
        SectionKind::MacroSubsignatures => "macro subsignatures",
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

    use std::ops::Range;

    use super::{account_report, programs_report};
    use debar_clamav_signatures::{Account, ProgramAccount, ProgramNeed, ProgramReadiness};
    use debar_image::{
        HookRules, Image, ImageBuilder, ImageError, Indicator, NameClasses, PointerNumbering,
        ProgramKind, ProgramRules, SectionKind, SectionRecord, SignatureProgram,
        SignatureProgramId, X86InstructionRecord,
    };

    fn rules() -> ProgramRules {
        ProgramRules {
            hooks: HookRules::default(),
            pointers: PointerNumbering {
                globals: 7,
                first_buffer: 8,
                first_frame: -1,
                frame_step: -1,
                renumbered_on_return: true,
            },
            facts: Vec::new(),
            section_record: SectionRecord::default(),
            instruction_record: X86InstructionRecord::default(),
            largest_buffer: 1 << 30,
            most_active_frames: 1,
            largest_frame: 8,
            name_classes: NameClasses {
                by_prefix: Vec::new(),
                otherwise: Indicator::Strong,
            },
        }
    }

    fn image_with_one_program() -> Vec<u8> {
        let mut builder = ImageBuilder::new();
        builder.set_program_rules(rules());
        builder
            .add_signature_program(SignatureProgram {
                identifier: "x.cbc".to_owned(),
                kind: ProgramKind::Logical,
                from_signed_container: false,
                triggered: true,
                proven_inert: false,
                body: None,
            })
            .unwrap();
        builder.finish().unwrap()
    }

    fn program_section_range(image: &[u8]) -> Range<usize> {
        Image::open(image)
            .unwrap()
            .sections()
            .iter()
            .find(|section| section.kind == SectionKind::SignaturePrograms)
            .unwrap()
            .range
            .clone()
    }

    fn word_at(image: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(image[at..at.checked_add(4).unwrap()].try_into().unwrap())
    }

    fn set_word(image: &mut [u8], at: usize, value: u32) {
        image[at..at.checked_add(4).unwrap()].copy_from_slice(&value.to_le_bytes());
    }

    fn refused(image: &[u8]) -> bool {
        matches!(
            account_report(&Account::default(), image),
            Err(ImageError::CarriedSectionMalformed(
                SectionKind::SignaturePrograms
            ))
        )
    }

    #[test]
    fn an_unreadable_program_section_fails_the_account() {
        let image = image_with_one_program();
        let report = account_report(&Account::default(), &image).unwrap();
        let listed = report["image"]["sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|section| section["kind"] == "signature programs")
            .cloned()
            .unwrap();
        assert_eq!(listed["triggered_programs"], 1);

        let section = program_section_range(&image);
        let mut miscounted = image.clone();
        set_word(&mut miscounted, section.start, 1);
        assert!(
            refused(&miscounted),
            "a record count the directory disagrees with"
        );

        let rules_length =
            usize::try_from(word_at(&image, section.start.checked_add(4).unwrap())).unwrap();
        let program_length_at = section
            .start
            .checked_add(8)
            .unwrap()
            .checked_add(rules_length)
            .unwrap();
        let mut damaged = image;
        let program_length = word_at(&damaged, program_length_at);
        set_word(
            &mut damaged,
            program_length_at,
            program_length.checked_sub(1).unwrap(),
        );
        assert!(refused(&damaged), "a program record that does not decode");

        let without_programs = ImageBuilder::new().finish().unwrap();
        assert!(account_report(&Account::default(), &without_programs).is_ok());
    }

    #[test]
    fn programs_sharing_a_member_name_are_told_apart_by_their_image_record() {
        let account = |container: &str, record, readiness| ProgramAccount {
            container: container.to_owned(),
            identifier: "x.cbc".to_owned(),
            image_program: Some(SignatureProgramId(record)),
            readiness,
        };
        let programs = [
            account(
                "first.cvd",
                0,
                ProgramReadiness::NotYetRunnable(vec![ProgramNeed::HostCall("disasm_x86")]),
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

    #[test]
    fn a_program_not_yet_runnable_is_listed_with_the_kind_and_name_of_each_thing_it_awaits() {
        let program = ProgramAccount {
            container: "bytecode.cvd".to_owned(),
            identifier: "new.cbc".to_owned(),
            image_program: None,
            readiness: ProgramReadiness::NotYetRunnable(vec![
                ProgramNeed::HookPoint(ProgramKind::MachOUnpacker),
                ProgramNeed::HostCall("a_call_of_no_known_name"),
                ProgramNeed::TriggerForm,
            ]),
        };
        let report = programs_report(&[program], &[]);
        assert_eq!(report["not_yet_runnable"], 1);
        assert_eq!(
            report["programs"],
            serde_json::json!([{
                "container": "bytecode.cvd",
                "identifier": "new.cbc",
                "state": "not yet runnable",
                "awaits": [
                    { "kind": "place", "name": "mach-o" },
                    { "kind": "call", "name": "a_call_of_no_known_name" },
                    { "kind": "trigger", "name": "of a form not matched yet" },
                ],
                "code_in_image": false,
            }])
        );
    }

    #[test]
    fn a_program_proven_inert_is_counted_and_listed_as_inert() {
        let account = |record, readiness| ProgramAccount {
            container: "bytecode.cvd".to_owned(),
            identifier: format!("{record}.cbc"),
            image_program: Some(SignatureProgramId(record)),
            readiness,
        };
        let programs = [
            account(0, ProgramReadiness::Runnable),
            account(
                1,
                ProgramReadiness::NotYetRunnable(vec![ProgramNeed::HookPoint(ProgramKind::Pdf)]),
            ),
            account(2, ProgramReadiness::Inert),
        ];
        let report = programs_report(&programs, &[true, false, false]);
        assert_eq!(report["runnable"], 1);
        assert_eq!(report["not_yet_runnable"], 1);
        assert_eq!(report["inert"], 1);
        assert_eq!(report["programs"][2]["state"], "inert");
    }
}

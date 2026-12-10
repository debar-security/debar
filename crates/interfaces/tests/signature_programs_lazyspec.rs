#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use debar::for_the_crates_own_tests::file_result;
use debar::{FileResult, Provenance, json_line, text_line};
use debar_image::{
    ByteSet, Category, ContentSubsignature, Expression, Image, ImageBuilder, Indicator,
    KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature, MagicTable, MaskedByte,
    NameClasses, ObjectKind, OwnBytes, PartMemory, Pattern, PatternElement, PatternOutcome,
    PatternSignature, Placement, PointerNumbering, ProgramKind, ProgramRules, RecognitionRank,
    SignatureGroup, SignatureProgram, Subsignature, TypeFinding, TypingRules,
};
use debar_scan::{ScanSettings, Unobserved, Verdict, scan};
use serde_json::{Value, json};

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const RETYPING_MARK: &[u8] = b"<html>";
const INERT_TRIGGERED_PROGRAM: &str = "inert-triggered.cbc";
const INERT_TRIGGER_MARK: &[u8] = b"INERT-RUN-MARK";
const TRIGGERED_PROGRAM: &str = "3986187.cbc";
const HOOK_PROGRAM: &str = "pdf-hook.cbc";
const TRIGGER_MARK: &[u8] = b"PROGRAM-TRIGGER-MARK";
const HOOK_MARK: &[u8] = b"HOOK-PROGRAM-MARK";
const EVERY_OBJECT_HOOK_PROGRAM: &str = "before-classification-hook.cbc";
const EVERY_OBJECT_HOOK_MARK: &[u8] = b"EVERY-OBJECT-HOOK-MARK";
const UNRELATED_TEXT: &[u8] = b"text no signature looks for\n";
const PDF_MAGIC: &[u8] = b"%PDF-";
const TRIGGERLESS_HOOK_PROGRAM: &str = "3986206.cbc";
const INERT_HOOK_PROGRAM: &str = "3986212.cbc";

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
        most_active_frames: 10_001,
        largest_frame: 65_535,
        name_classes: NameClasses {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        },
    }
}

fn program(identifier: &str, kind: ProgramKind) -> SignatureProgram {
    SignatureProgram {
        identifier: identifier.to_owned(),
        kind,
        from_signed_container: false,
        triggered: true,
        proven_inert: false,
        body: None,
    }
}

fn triggerless(identifier: &str, proven_inert: bool) -> SignatureProgram {
    SignatureProgram {
        triggered: false,
        proven_inert,
        ..program(identifier, ProgramKind::Pdf)
    }
}

fn exact(text: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: text
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    }
}

fn content(text: &[u8]) -> Subsignature {
    Subsignature::Content(ContentSubsignature {
        placement: Placement::Anywhere,
        patterns: vec![exact(text)],
    })
}

fn add_trigger(builder: &mut ImageBuilder, outcome: LogicalOutcome, mark: &[u8]) {
    builder
        .add_logical_signature(&LogicalSignature {
            outcome,
            group: GENERIC,
            category: Category::Malware,
            name: "Test.Trigger",
            indicator: Indicator::Strong,
            expression: &Expression::Subsignature {
                index: 0,
                count: None,
            },
            subsignatures: &[content(mark)],
            conditions: &LogicalConditions::default(),
        })
        .unwrap();
}

fn image() -> Vec<u8> {
    image_with(&[])
}

fn image_with(triggerless_hooks: &[SignatureProgram]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 0,
        entries_beyond_the_reference: 0,
    });
    builder.add_type_magic(MagicTable::Files, 0, PDF_MAGIC, ObjectKind::Pdf);
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(RETYPING_MARK),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::Html,
                required: None,
            }),
        })
        .unwrap();
    for (kind, recognising_types, retypes) in [
        (ObjectKind::Pdf, true, Vec::new()),
        (ObjectKind::Html, false, vec![ObjectKind::Pdf]),
        (ObjectKind::Text, false, Vec::new()),
        (ObjectKind::BinaryData, false, Vec::new()),
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![GENERIC],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: retypes,
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    builder.set_program_rules(rules());
    let triggered = builder
        .add_signature_program(program(TRIGGERED_PROGRAM, ProgramKind::Logical))
        .unwrap();
    let hook = builder
        .add_signature_program(program(HOOK_PROGRAM, ProgramKind::Pdf))
        .unwrap();
    add_trigger(
        &mut builder,
        LogicalOutcome::RunProgram(triggered),
        TRIGGER_MARK,
    );
    add_trigger(&mut builder, LogicalOutcome::HookTriggered(hook), HOOK_MARK);
    let every_object_hook = builder
        .add_signature_program(program(
            EVERY_OBJECT_HOOK_PROGRAM,
            ProgramKind::BeforeClassification,
        ))
        .unwrap();
    add_trigger(
        &mut builder,
        LogicalOutcome::HookTriggered(every_object_hook),
        EVERY_OBJECT_HOOK_MARK,
    );
    let inert_triggered = builder
        .add_signature_program(SignatureProgram {
            proven_inert: true,
            ..program(INERT_TRIGGERED_PROGRAM, ProgramKind::Logical)
        })
        .unwrap();
    add_trigger(
        &mut builder,
        LogicalOutcome::RunProgram(inert_triggered),
        INERT_TRIGGER_MARK,
    );
    for hook in triggerless_hooks {
        builder.add_signature_program(hook.clone()).unwrap();
    }
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

struct Scanned {
    verdict: Verdict,
    result: FileResult,
}

impl Scanned {
    fn of(image: &Image<'_>, file: &[u8]) -> Self {
        let report = scan(image, &file, &ScanSettings::default(), &mut Unobserved);
        Self {
            verdict: report.verdict,
            result: file_result(PathBuf::from("scanned"), report),
        }
    }

    fn native_line(&self) -> Value {
        serde_json::from_str(&json_line(&self.result, &provenance())).unwrap()
    }

    fn text(&self) -> String {
        text_line(&self.result, &provenance())
    }
}

fn provenance() -> Provenance {
    Provenance {
        image: String::new(),
        settings: String::new(),
        confinement: debar_platform::process::ConfinementInForce::Unconfined,
        newer_image_refused: None,
    }
}

fn pdf_holding(marks: &[&[u8]]) -> Vec<u8> {
    let mut file = b"%PDF-1.4\n".to_vec();
    file.extend_from_slice(&file_holding(marks));
    file.extend_from_slice(b"%%EOF\n");
    file
}

fn file_holding(marks: &[&[u8]]) -> Vec<u8> {
    let mut file = UNRELATED_TEXT.to_vec();
    for mark in marks {
        file.extend_from_slice(mark);
        file.extend_from_slice(UNRELATED_TEXT);
    }
    file
}

fn a_pdf_hook_program_is_named_when_its_trigger_matches_on_a_pdf(
    image: &Image<'_>,
    requirement: &str,
) {
    let pdf_hook_finding = json!({
        "kind": "not-scanned",
        "what": "signature-program",
        "program": HOOK_PROGRAM,
        "cause": "not-built",
    });
    let scanned = Scanned::of(image, &pdf_holding(&[HOOK_MARK]));
    let line = scanned.native_line();
    assert_eq!(
        scanned.verdict,
        Verdict::NotWhollyScanned,
        "{requirement}: a PDF hook program's trigger matches on a PDF"
    );
    assert_eq!(
        line["findings"],
        json!([pdf_hook_finding]),
        "{requirement}: a PDF hook program's trigger matches on a PDF: {line}"
    );
}

#[test]
fn a_triggered_signature_program_that_does_not_run_leaves_the_file_incomplete_naming_the_program() {
    let requirement = "A Triggered Signature Program That Does Not Run Leaves The File Incomplete, Naming The Program";
    let image = image();
    let image = Image::open(&image).unwrap();
    let program_finding = json!({
        "kind": "not-scanned",
        "what": "signature-program",
        "program": TRIGGERED_PROGRAM,
        "cause": "not-built",
    });

    for (case, marks) in [
        ("its trigger matches once", vec![TRIGGER_MARK]),
        (
            "its trigger matches more than once",
            vec![TRIGGER_MARK, TRIGGER_MARK],
        ),
        (
            "its trigger matches beside a hook program's",
            vec![HOOK_MARK, TRIGGER_MARK],
        ),
    ] {
        let scanned = Scanned::of(&image, &file_holding(&marks));
        let line = scanned.native_line();
        assert_eq!(
            scanned.verdict,
            Verdict::NotWhollyScanned,
            "{requirement}: {case}"
        );
        assert_eq!(
            line["verdict"], "incomplete",
            "{requirement}: {case}: {line}"
        );
        assert_eq!(
            line["detections"],
            json!([]),
            "{requirement}: {case}: {line}"
        );
        assert_eq!(
            line["findings"],
            json!([program_finding]),
            "{requirement}: {case}: {line}"
        );
        assert!(
            scanned.text().starts_with(&format!(
                "\"scanned\": incomplete (not scanned: signature-program {TRIGGERED_PROGRAM})"
            )),
            "{requirement}: {case}: {}",
            scanned.text()
        );
    }

    let hook_finding = json!({
        "kind": "not-scanned",
        "what": "signature-program",
        "program": EVERY_OBJECT_HOOK_PROGRAM,
        "cause": "not-built",
    });
    let scanned = Scanned::of(&image, &file_holding(&[EVERY_OBJECT_HOOK_MARK]));
    let line = scanned.native_line();
    assert_eq!(
        scanned.verdict,
        Verdict::NotWhollyScanned,
        "{requirement}: a hook program's trigger matches on an object of its hook's kind"
    );
    assert_eq!(
        line["findings"],
        json!([hook_finding]),
        "{requirement}: a hook program's trigger matches on an object of its hook's kind: {line}"
    );

    a_pdf_hook_program_is_named_when_its_trigger_matches_on_a_pdf(&image, requirement);

    for (case, marks) in [
        ("no trigger matches", vec![]),
        (
            "the trigger of a program proven inert matches",
            vec![INERT_TRIGGER_MARK],
        ),
        (
            "a hook program's logical signature matches on an object not of its hook's kind",
            vec![HOOK_MARK],
        ),
    ] {
        let scanned = Scanned::of(&image, &file_holding(&marks));
        let line = scanned.native_line();
        assert_eq!(
            scanned.verdict,
            Verdict::NothingFound,
            "{requirement}: {case}"
        );
        assert_eq!(line["verdict"], "clean", "{requirement}: {case}: {line}");
        assert_eq!(line["findings"], json!([]), "{requirement}: {case}: {line}");
    }
}

#[test]
fn a_hook_program_with_no_trigger_leaves_every_object_of_its_hooks_kind_incomplete_naming_the_program_unless_it_is_inert()
 {
    let requirement = "A Hook Program With No Trigger Leaves Every Object Of Its Hook's Kind Incomplete, Naming The Program, Unless It Is Inert";
    let image = image_with(&[
        triggerless(TRIGGERLESS_HOOK_PROGRAM, false),
        triggerless(INERT_HOOK_PROGRAM, true),
    ]);
    let image = Image::open(&image).unwrap();
    let triggerless_finding = json!({
        "kind": "not-scanned",
        "what": "signature-program",
        "program": TRIGGERLESS_HOOK_PROGRAM,
        "cause": "not-built",
    });

    let scanned = Scanned::of(&image, &pdf_holding(&[]));
    let line = scanned.native_line();
    assert_eq!(
        scanned.verdict,
        Verdict::NotWhollyScanned,
        "{requirement}: a PDF on which nothing matches"
    );
    assert_eq!(line["verdict"], "incomplete", "{requirement}: {line}");
    assert_eq!(line["detections"], json!([]), "{requirement}: {line}");
    assert_eq!(
        line["findings"],
        json!([triggerless_finding]),
        "{requirement}: only the program not proven inert is named: {line}"
    );
    assert!(
        scanned.text().starts_with(&format!(
            "\"scanned\": incomplete (not scanned: signature-program {TRIGGERLESS_HOOK_PROGRAM})"
        )),
        "{requirement}: {}",
        scanned.text()
    );

    let mut retyped = b"%PDF-1.4\n".to_vec();
    retyped.resize(2048, b' ');
    retyped.extend_from_slice(RETYPING_MARK);
    retyped.extend_from_slice(b"\n%%EOF\n");
    let scanned = Scanned::of(&image, &retyped);
    let line = scanned.native_line();
    assert!(
        line["findings"]
            .as_array()
            .unwrap()
            .contains(&triggerless_finding),
        "{requirement}: a PDF its full scan retypes is still an object of the hook's kind: {line}"
    );

    let scanned = Scanned::of(&image, &file_holding(&[]));
    let line = scanned.native_line();
    assert_eq!(
        scanned.verdict,
        Verdict::NothingFound,
        "{requirement}: a file holding no PDF"
    );
    assert_eq!(line["findings"], json!([]), "{requirement}: {line}");

    let inert_only = image_with(&[triggerless(INERT_HOOK_PROGRAM, true)]);
    let inert_only = Image::open(&inert_only).unwrap();
    let scanned = Scanned::of(&inert_only, &pdf_holding(&[]));
    assert_eq!(
        scanned.verdict,
        Verdict::NothingFound,
        "{requirement}: an inert program is never named: {}",
        scanned.native_line()
    );
}

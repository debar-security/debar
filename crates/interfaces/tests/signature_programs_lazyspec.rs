#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../formats/tests/modules/bzip2_blocks.rs"]
mod bzip2_blocks;
#[path = "../../../acceptance/tests/builders/fsg_packed.rs"]
#[allow(dead_code)]
mod fsg_packed;
#[path = "../../../acceptance/tests/builders/lzma_symbols.rs"]
#[allow(dead_code)]
mod lzma_symbols;
#[path = "../../../acceptance/tests/builders/mew_packed.rs"]
#[allow(dead_code)]
mod mew_packed;
#[path = "../../../acceptance/tests/builders/nspack_packed.rs"]
#[allow(dead_code)]
mod nspack_packed;
#[path = "../../formats/tests/modules/x86_instruction_form.rs"]
mod x86_instruction_form;

use std::io::Write;
use std::path::PathBuf;

use debar::for_the_crates_own_tests::file_result;
use debar::for_the_debar_program::run_measuring_tool;
use debar::{EffectiveSettings, FileResult, GivenSettings, Provenance, json_line, text_line};
use debar_formats::{ProgramBounds, RunEnd, TriggerFacts, run_program};
use debar_image::{
    Argument, ArgumentRange, Arithmetic, ByteSet, Category, Comparison, Computation, ContentKinds,
    ContentScannedAs, ContentSubsignature, Digest, EmbeddedObject, EngineFeature, Expression, Fact,
    FactField, FactRegion, FoundAtAnOffset, FoundBy, GlobalSpan, HandBackAnswers, HashPurpose,
    HashSignature, HashedSize, HeldStarts, HookRules, HostAnswers, HostCall, HostWord, Hosts,
    Image, ImageBuilder, Indicator, KindDescription, LogicalConditions, LogicalOutcome,
    LogicalSignature, MagicTable, MaskedByte, NameClasses, ObjectKind, OffsetsRecorded, Operand,
    OriginAnswers, OwnBytes, PartMemory, Pattern, PatternElement, PatternOutcome, PatternSignature,
    PipeCall, Placement, PointerNumbering, PrefixClass, ProgramBody, ProgramFunction,
    ProgramGlobals, ProgramInstruction as I, ProgramKind, ProgramRules, RecognitionRank,
    SectionRecord, SettingBits, SettingInForce, SettingsAnswer, SignatureGroup, SignatureProgram,
    StreamCall, Subsignature, TableCall, TextNormalisation, TypeFinding, TypingRules, Width,
    X86Operation, build_program_section,
};
use debar_matching::UnwantedCategories;
use debar_platform::filesystem::{publish_read_only_file, read_file, write_file_atomically};
use debar_platform::input::{InputError, ObjectBytes};
use debar_scan::{
    DeepestLevel, FinishedObject, Limit, Limits, Matching, ObjectObserver, ObjectSteps,
    SCAN_TIME_FOR_A_UNIT_OF_PROGRAM_WORK, ScanReport, ScanSettings, ScanTime, SignaturePrograms,
    Unobserved, UnsignedPrograms, Verdict, scan,
};
use fsg_packed::Fsg20;
use mew_packed::Mew;
use serde_json::{Value, json};
use x86_instruction_form::form;

const GENERIC: SignatureGroup = SignatureGroup(0);
const RECOGNITION: SignatureGroup = SignatureGroup(15);
const RETYPING_MARK: &[u8] = b"<html>";
const PDF_RETYPING_MARK: &[u8] = b"PDF-RETYPING-MARK";
const INERT_TRIGGERED_PROGRAM: &str = "inert-triggered.cbc";
const INERT_TRIGGER_MARK: &[u8] = b"INERT-RUN-MARK";
const TRIGGERED_PROGRAM: &str = "3986187.cbc";
const HOOK_PROGRAM: &str = "pdf-hook.cbc";
const TRIGGER_MARK: &[u8] = b"PROGRAM-TRIGGER-MARK";
const HOOK_MARK: &[u8] = b"HOOK-PROGRAM-MARK";
const EVERY_OBJECT_HOOK_PROGRAM: &str = "before-classification-hook.cbc";
const EVERY_OBJECT_HOOK_MARK: &[u8] = b"EVERY-OBJECT-HOOK-MARK";
const VIEW_HOOK_PROGRAM: &str = "view-hook.cbc";
const VIEW_HOOK_MARK: &[u8] = b"needleinview";
const PDF_VIEW_HOOK_PROGRAM: &str = "pdf-view-hook.cbc";
const TEXT_ONLY_ITS_VIEW_HOLDS_THE_MARK_OF: &[u8] = b"some NeedleInView text\n";
const MACH_O_HOOK_PROGRAM: &str = "mach-o-hook.cbc";
const MACH_O_HOOK_MARK: &[u8] = b"UNIVERSAL-HEADER-MARK";
const WINDOWS_EXECUTABLE_MAGIC: &[u8] = b"MZ";
const ELF_MAGIC: &[u8] = b"\x7fELF";
const MACH_O_MAGIC: &[u8] = b"\xce\xfa\xed\xfe";
const MACH_O_UNIVERSAL_MAGIC: &[u8] = b"\xca\xfe\xba\xbe";
const SLICE_AT: u32 = 4096;
const TEXT_PIECE_LENGTH: u32 = 131_072;
const UNRELATED_TEXT: &[u8] = b"text no signature looks for\n";
const PDF_MAGIC: &[u8] = b"%PDF-";
const TRIGGERLESS_HOOK_PROGRAM: &str = "3986206.cbc";
const INERT_HOOK_PROGRAM: &str = "3986212.cbc";
const OBJECT_LENGTH_REGION: i32 = 5;
const GLOBALS_REGION: i32 = 7;
const CONSTANTS_AT: u32 = 16;
const NAME_AT: u32 = 8;
const A_READ_THAT_FAILS: u64 = 0xffff_ffff;

fn rules() -> ProgramRules {
    ProgramRules {
        hooks: HookRules::default(),
        pointers: PointerNumbering {
            globals: GLOBALS_REGION,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: vec![FactRegion {
            number: OBJECT_LENGTH_REGION,
            bytes: 4,
            fields: vec![FactField {
                fact: Fact::ObjectLength,
                offset: 0,
                width: Width::Word,
                count: 1,
                absent: 0,
            }],
        }],
        section_record: SectionRecord::default(),
        instruction_record: form(),
        largest_buffer: 1 << 30,
        most_active_frames: 10_001,
        largest_frame: 65_535,
        name_classes: NameClasses {
            by_prefix: vec![
                PrefixClass {
                    prefix: b"PUA.".to_vec(),
                    indicator: Indicator::PotentiallyUnwanted,
                },
                PrefixClass {
                    prefix: b"Weak.".to_vec(),
                    indicator: Indicator::Weak,
                },
            ],
            otherwise: Indicator::Strong,
        },
    }
}

fn program(identifier: &str, kind: ProgramKind) -> SignatureProgram {
    SignatureProgram {
        identifier: identifier.to_owned(),
        kind,
        from_signed_container: true,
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
    let mut builder = builder_with_kinds();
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
    for (identifier, kind, mark) in [
        (
            VIEW_HOOK_PROGRAM,
            ProgramKind::BeforeClassification,
            VIEW_HOOK_MARK,
        ),
        (PDF_VIEW_HOOK_PROGRAM, ProgramKind::Pdf, VIEW_HOOK_MARK),
        (
            MACH_O_HOOK_PROGRAM,
            ProgramKind::MachOUnpacker,
            MACH_O_HOOK_MARK,
        ),
    ] {
        let hook = builder
            .add_signature_program(program(identifier, kind))
            .unwrap();
        add_trigger(&mut builder, LogicalOutcome::HookTriggered(hook), mark);
    }
    for hook in triggerless_hooks {
        builder.add_signature_program(hook.clone()).unwrap();
    }
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

fn builder_with_kinds() -> ImageBuilder {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 0,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
    });
    builder.set_text_normalisation(TextNormalisation {
        normalised_in_pieces_of: TEXT_PIECE_LENGTH,
        of_texts_found_to_be_pages: false,
    });
    for (magic, kind) in [
        (PDF_MAGIC, ObjectKind::Pdf),
        (WINDOWS_EXECUTABLE_MAGIC, ObjectKind::WindowsExecutable),
        (ELF_MAGIC, ObjectKind::Elf),
        (MACH_O_MAGIC, ObjectKind::MachO),
        (MACH_O_UNIVERSAL_MAGIC, ObjectKind::MachOUniversal),
    ] {
        builder.add_type_magic(MagicTable::Files, 0, magic, kind);
    }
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
    builder
        .add_pattern_signature(&PatternSignature {
            group: RECOGNITION,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(PDF_RETYPING_MARK),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found: ObjectKind::Pdf,
                required: None,
            }),
        })
        .unwrap();
    for (kind, priority, recognising_types, retypes) in [
        (ObjectKind::Pdf, 1, true, vec![ObjectKind::Text]),
        (ObjectKind::Html, 2, false, vec![ObjectKind::Pdf]),
        (ObjectKind::Text, 0, true, Vec::new()),
        (ObjectKind::BinaryData, 0, false, Vec::new()),
        (ObjectKind::Untyped, 0, false, Vec::new()),
        (ObjectKind::WindowsExecutable, 0, false, Vec::new()),
        (ObjectKind::Elf, 0, false, Vec::new()),
        (ObjectKind::MachO, 0, false, Vec::new()),
        (ObjectKind::MachOUniversal, 0, false, Vec::new()),
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![GENERIC],
                recognition: RecognitionRank {
                    priority,
                    ..RecognitionRank::default()
                },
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
    builder
}

struct Scanned {
    verdict: Verdict,
    result: FileResult,
}

impl Scanned {
    fn of(image: &Image<'_>, file: &[u8]) -> Self {
        Self::under(image, file, &ScanSettings::default())
    }

    fn under(image: &Image<'_>, file: &[u8], settings: &ScanSettings<'_>) -> Self {
        let report = scan(image, &file, settings, &mut Unobserved);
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
        image_from_a_shared_folder: false,
        settings: String::new(),
        confinement: debar::confinement::ConfinementInForce::Unconfined,
        newer_image_refused: None,
        signatures_left_out: None,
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

fn a_program_a_setting_switched_off_is_named_with_cause_setting(
    image: &Image<'_>,
    requirement: &str,
) {
    let scanned = Scanned::under(image, &file_holding(&[TRIGGER_MARK]), &programs_off());
    let line = scanned.native_line();
    assert_eq!(
        scanned.verdict,
        Verdict::NotWhollyScanned,
        "{requirement}: a setting switched the program off: {line}"
    );
    assert_eq!(
        line["findings"],
        json!([skipped(TRIGGERED_PROGRAM, "matching.programs")]),
        "{requirement}: a setting switched the program off: {line}"
    );
}

fn web_page_holding(text: &[u8]) -> Vec<u8> {
    let mut page = b"<html><body>".to_vec();
    page.extend_from_slice(text);
    page.extend_from_slice(b"</body></html>\n");
    page
}

fn thin_mach_o() -> Vec<u8> {
    let mut file = MACH_O_MAGIC.to_vec();
    for field in [7u32, 3, 2, 0, 0, 0] {
        file.extend_from_slice(&field.to_le_bytes());
    }
    file.resize(128, 0);
    file
}

fn universal_mach_o(slice_at: u32, after_the_header: &[u8]) -> Vec<u8> {
    let slice = thin_mach_o();
    let mut file = MACH_O_UNIVERSAL_MAGIC.to_vec();
    let slice_length = u32::try_from(slice.len()).unwrap();
    for field in [1u32, 7, 3, slice_at, slice_length, 0] {
        file.extend_from_slice(&field.to_be_bytes());
    }
    file.extend_from_slice(after_the_header);
    file.resize(usize::try_from(SLICE_AT).unwrap(), 0);
    if slice_at == SLICE_AT {
        file.extend_from_slice(&slice);
    }
    file
}

const PAST_THE_FILES_END: u32 = 0x10_0000;

fn not_run(program: &str) -> Value {
    json!({
        "kind": "not-scanned",
        "what": "signature-program",
        "program": program,
        "cause": "not-built",
    })
}

fn programs_named(scanned: &Scanned) -> Vec<String> {
    scanned.native_line()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["what"] == "signature-program")
        .map(|finding| finding["program"].as_str().unwrap().to_owned())
        .collect()
}

fn a_hook_program_is_named_when_its_trigger_matches_only_in_a_view(
    image: &Image<'_>,
    requirement: &str,
) {
    let text = file_holding(&[TEXT_ONLY_ITS_VIEW_HOLDS_THE_MARK_OF]);
    let page = web_page_holding(TEXT_ONLY_ITS_VIEW_HOLDS_THE_MARK_OF);
    for (case, file) in [("a text's", &text), ("a web page's", &page)] {
        assert!(
            !file
                .windows(VIEW_HOOK_MARK.len())
                .any(|window| window == VIEW_HOOK_MARK)
        );
        let scanned = Scanned::of(image, file);
        let line = scanned.native_line();
        assert_eq!(
            scanned.verdict,
            Verdict::NotWhollyScanned,
            "{requirement}: the trigger of a hook the owner reaches matches only in {case} view: {line}"
        );
        assert_eq!(
            line["findings"],
            json!([not_run(VIEW_HOOK_PROGRAM)]),
            "{requirement}: only the hook the view's owner reaches, in {case} view: {line}"
        );
    }
}

fn a_mach_o_hook_program_is_named_when_its_trigger_matches_in_a_universal_binary(
    image: &Image<'_>,
    requirement: &str,
) {
    for (case, slice_at) in [
        ("no slice inside the file", PAST_THE_FILES_END),
        ("a valid slice", SLICE_AT),
    ] {
        let scanned = Scanned::of(image, &universal_mach_o(slice_at, MACH_O_HOOK_MARK));
        assert_eq!(
            programs_named(&scanned),
            [MACH_O_HOOK_PROGRAM],
            "{requirement}: a trigger in the header of a universal binary with {case}: {}",
            scanned.native_line()
        );
        assert_eq!(
            scanned.verdict,
            Verdict::NotWhollyScanned,
            "{requirement}: {case}"
        );
    }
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
    a_hook_program_is_named_when_its_trigger_matches_only_in_a_view(&image, requirement);
    a_mach_o_hook_program_is_named_when_its_trigger_matches_in_a_universal_binary(
        &image,
        requirement,
    );
    a_program_a_setting_switched_off_is_named_with_cause_setting(&image, requirement);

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
fn a_hook_program_with_no_trigger_leaves_every_object_whose_scan_reaches_its_hook_incomplete_naming_the_program_unless_it_is_inert()
 {
    let requirement = "A Hook Program With No Trigger Leaves Every Object Whose Scan Reaches Its Hook Incomplete, Naming The Program, Unless It Is Inert";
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

    let mut retyped_to_a_pdf = file_holding(&[]);
    retyped_to_a_pdf.resize(2048, b' ');
    retyped_to_a_pdf.extend_from_slice(PDF_RETYPING_MARK);
    retyped_to_a_pdf.extend_from_slice(UNRELATED_TEXT);
    let scanned = Scanned::of(&image, &retyped_to_a_pdf);
    let line = scanned.native_line();
    assert_eq!(
        scanned.verdict,
        Verdict::NothingFound,
        "{requirement}: text its full scan retypes to a PDF does not reach the PDF hook: {line}"
    );
    assert_eq!(line["findings"], json!([]), "{requirement}: {line}");

    a_raw_only_scan_reaches_no_hook(requirement);
    each_kind_reaches_its_own_hooks_and_the_one_for_every_object(requirement);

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

fn a_raw_only_scan_reaches_no_hook(requirement: &str) {
    let raw_only = ScanSettings {
        object_steps: ObjectSteps::RawOnly,
        ..ScanSettings::default()
    };
    let every_hook = image_with(&[triggerless(TRIGGERLESS_HOOK_PROGRAM, false)]);
    let every_hook = Image::open(&every_hook).unwrap();
    for (case, file) in [
        ("a PDF", pdf_holding(&[])),
        (
            "a PDF holding a hook program's trigger",
            pdf_holding(&[HOOK_MARK]),
        ),
        (
            "a file holding the trigger of a hook on every object",
            file_holding(&[EVERY_OBJECT_HOOK_MARK]),
        ),
        (
            "a universal Mach-O binary",
            universal_mach_o(SLICE_AT, MACH_O_HOOK_MARK),
        ),
        (
            "a text whose view holds the trigger of a hook on every object",
            file_holding(&[TEXT_ONLY_ITS_VIEW_HOLDS_THE_MARK_OF]),
        ),
    ] {
        let scanned = Scanned::under(&every_hook, &file, &raw_only);
        let line = scanned.native_line();
        assert_eq!(
            scanned.verdict,
            Verdict::NothingFound,
            "{requirement}: a raw-only scan of {case} reaches no hook: {line}"
        );
        assert_eq!(line["findings"], json!([]), "{requirement}: {case}: {line}");
    }
}

fn each_kind_reaches_its_own_hooks_and_the_one_for_every_object(requirement: &str) {
    let hooks = [
        ("after-unpacking", ProgramKind::ExecutableUnpacker),
        ("every-executable", ProgramKind::EveryExecutable),
        ("pdf", ProgramKind::Pdf),
        ("elf", ProgramKind::ElfUnpacker),
        ("mach-o", ProgramKind::MachOUnpacker),
        ("every-object", ProgramKind::BeforeClassification),
    ]
    .map(|(identifier, kind)| SignatureProgram {
        triggered: false,
        ..program(identifier, kind)
    });
    let image = image_with(&hooks);
    let image = Image::open(&image).unwrap();
    let starting_with = |magic: &[u8]| [magic, &[0; 256]].concat();
    for (case, file, reached) in [
        (
            "a Windows executable",
            starting_with(WINDOWS_EXECUTABLE_MAGIC),
            vec!["after-unpacking", "every-executable"],
        ),
        ("a PDF", pdf_holding(&[]), vec!["pdf"]),
        ("an ELF file", starting_with(ELF_MAGIC), vec!["elf"]),
        ("a Mach-O file", thin_mach_o(), vec!["mach-o"]),
        (
            "a universal Mach-O binary with no slice inside the file",
            universal_mach_o(PAST_THE_FILES_END, b""),
            vec!["mach-o"],
        ),
        (
            "a universal Mach-O binary with a valid slice",
            universal_mach_o(SLICE_AT, b""),
            vec!["mach-o"],
        ),
        ("a text", file_holding(&[]), vec![]),
        ("a web page", web_page_holding(UNRELATED_TEXT), vec![]),
        ("binary data", vec![0; 256], vec![]),
    ] {
        let scanned = Scanned::of(&image, &file);
        let mut expected = reached;
        expected.push("every-object");
        let mut named = programs_named(&scanned);
        named.sort_unstable();
        expected.sort_unstable();
        assert_eq!(named, expected, "{requirement}: the hooks {case} reaches");
        assert_eq!(
            scanned.verdict,
            Verdict::NotWhollyScanned,
            "{requirement}: {case}"
        );
    }
}

const STRONG_MARK: &[u8] = b"STRONG-PROGRAM-MARK";
const LATER_STRONG_MARK: &[u8] = b"LATER-STRONG-PROGRAM-MARK";
const UNWANTED_MARK: &[u8] = b"UNWANTED-PROGRAM-MARK";
const WEAK_MARK: &[u8] = b"WEAK-PROGRAM-MARK";
const SILENT_MARK: &[u8] = b"SILENT-PROGRAM-MARK";
const FAILING_MARK: &[u8] = b"FAILING-PROGRAM-MARK";
const ENDLESS_MARK: &[u8] = b"ENDLESS-PROGRAM-MARK";
const STATEFUL_MARK: &[u8] = b"STATEFUL-PROGRAM-MARK";
const COUNTED_MARK: &[u8] = b"COUNTED-PROGRAM-MARK";
const UNSIGNED_MARK: &[u8] = b"UNSIGNED-PROGRAM-MARK";
const CONFINED_MARK: &[u8] = b"CONFINED-PROGRAM-MARK";
const ORDINARY_MARK: &[u8] = b"ORDINARY-SIGNATURE-MARK";
const ORDINARY_NAME: &str = "Test.Ordinary";
const STRONG_NAME: &str = "Test.Program.Strong";
const LATER_STRONG_NAME: &str = "Test.Program.Later";
const UNWANTED_NAME: &str = "PUA.Test.Program";
const WEAK_NAME: &str = "Weak.Test.Program";
const FAILING_NAME: &str = "Test.Program.Failing";
const UNSIGNED_NAME: &str = "Test.Program.Unsigned";
const CONFINED_NAME: &str = "Test.Program.Confined";
const FAILING_PROGRAM: &str = "failing.cbc";
const STATE_HELD_PAST_THE_DEFAULT: u32 = (1 << 20) + 1;
const COPIES_COUNTED: usize = 1_000;
const MEASURED_PROGRAM_COST: &str = include_str!("../../../acceptance/best-program-cost.json");
const UNITS_OF_WORK_MEASURED: u64 = 3_600_000;
const UNITS_IN_A_MILLISECOND_OF_SCAN_TIME: u64 = 31_590;

fn frame_constant(index: u32) -> Operand {
    Operand::Frame(CONSTANTS_AT + 8 * index)
}

fn passing(value: Operand, width: Width) -> Argument {
    Argument {
        value,
        width,
        to: 0,
    }
}

fn pointer_into(region: i32, offset: u32) -> u64 {
    (u64::from(region.cast_unsigned()) << 32) | u64::from(offset)
}

fn body(
    globals: ProgramGlobals,
    constants: Vec<u64>,
    instructions: Vec<I>,
    arguments: Vec<Argument>,
) -> ProgramBody {
    let frame_bytes = CONSTANTS_AT + 8 * u32::try_from(constants.len()).unwrap();
    ProgramBody {
        globals,
        functions: vec![ProgramFunction {
            frame_bytes,
            constants_at: CONSTANTS_AT,
            constants,
            instructions,
            arguments,
        }],
    }
}

fn globals_holding_a_name(name: &str) -> ProgramGlobals {
    let mut bytes = vec![0u8; usize::try_from(NAME_AT).unwrap()];
    bytes.extend_from_slice(name.as_bytes());
    bytes.push(0);
    ProgramGlobals {
        length: u32::try_from(bytes.len()).unwrap(),
        spans: vec![GlobalSpan { offset: 0, bytes }],
    }
}

fn no_globals() -> ProgramGlobals {
    ProgramGlobals {
        length: 0,
        spans: Vec::new(),
    }
}

fn report_name_at(first_argument: u32) -> I {
    I::Host {
        call: HostCall::ReportDetection,
        width: Width::Word,
        destination: 8,
        arguments: ArgumentRange {
            first: first_argument,
            count: 2,
        },
    }
}

fn naming(name: &str) -> ProgramBody {
    body(
        globals_holding_a_name(name),
        vec![
            pointer_into(GLOBALS_REGION, NAME_AT),
            u64::try_from(name.len()).unwrap(),
        ],
        vec![report_name_at(0), I::ReturnNothing],
        vec![
            passing(frame_constant(0), Width::Double),
            passing(frame_constant(1), Width::Word),
        ],
    )
}

fn naming_then_dividing_by_zero(name: &str) -> ProgramBody {
    body(
        globals_holding_a_name(name),
        vec![
            pointer_into(GLOBALS_REGION, NAME_AT),
            u64::try_from(name.len()).unwrap(),
            7,
            0,
        ],
        vec![
            report_name_at(0),
            I::Arithmetic {
                operation: Arithmetic::UnsignedDivide,
                width: Width::Word,
                destination: 0,
                left: frame_constant(2),
                right: frame_constant(3),
            },
            I::ReturnNothing,
        ],
        vec![
            passing(frame_constant(0), Width::Double),
            passing(frame_constant(1), Width::Word),
        ],
    )
}

fn endless() -> ProgramBody {
    body(
        no_globals(),
        Vec::new(),
        vec![I::Jump { to: 0 }],
        Vec::new(),
    )
}

fn silent() -> ProgramBody {
    body(no_globals(), Vec::new(), vec![I::ReturnNothing], Vec::new())
}

fn holding_globals_of(length: u32) -> ProgramBody {
    body(
        ProgramGlobals {
            length,
            spans: Vec::new(),
        },
        Vec::new(),
        vec![I::ReturnNothing],
        Vec::new(),
    )
}

fn copying_times(copies: usize) -> ProgramBody {
    let mut instructions = vec![
        I::Copy {
            width: Width::Word,
            destination: 0,
            source: Operand::Frame(8),
        };
        copies
    ];
    instructions.push(I::ReturnNothing);
    body(no_globals(), Vec::new(), instructions, Vec::new())
}

fn naming_when_it_reads_its_first_byte_and_not_past_its_end(
    name: &str,
    first_byte: u8,
) -> ProgramBody {
    let finish = 9;
    body(
        globals_holding_a_name(name),
        vec![
            pointer_into(OBJECT_LENGTH_REGION, 0),
            A_READ_THAT_FAILS,
            pointer_into(GLOBALS_REGION, NAME_AT),
            u64::try_from(name.len()).unwrap(),
            0,
            u64::from(first_byte),
        ],
        vec![
            I::Load {
                width: Width::Word,
                destination: 0,
                address: frame_constant(0),
            },
            I::Host {
                call: HostCall::ObjectByteAt,
                width: Width::Word,
                destination: 8,
                arguments: ArgumentRange { first: 0, count: 1 },
            },
            I::Compare {
                comparison: Comparison::Equal,
                width: Width::Word,
                destination: 12,
                left: Operand::Frame(8),
                right: frame_constant(1),
            },
            I::Branch {
                condition: Operand::Frame(12),
                if_set: 4,
                if_clear: finish,
            },
            I::Host {
                call: HostCall::ObjectByteAt,
                width: Width::Word,
                destination: 8,
                arguments: ArgumentRange { first: 1, count: 1 },
            },
            I::Compare {
                comparison: Comparison::Equal,
                width: Width::Word,
                destination: 12,
                left: Operand::Frame(8),
                right: frame_constant(5),
            },
            I::Branch {
                condition: Operand::Frame(12),
                if_set: 7,
                if_clear: finish,
            },
            report_name_at(2),
            I::ReturnNothing,
            I::ReturnNothing,
        ],
        vec![
            passing(Operand::Frame(0), Width::Word),
            passing(frame_constant(4), Width::Word),
            passing(frame_constant(2), Width::Double),
            passing(frame_constant(3), Width::Word),
        ],
    )
}

struct Runnable {
    identifier: &'static str,
    signed: bool,
    body: ProgramBody,
    mark: &'static [u8],
}

fn signed(identifier: &'static str, body: ProgramBody, mark: &'static [u8]) -> Runnable {
    Runnable {
        identifier,
        signed: true,
        body,
        mark,
    }
}

fn running_image() -> Vec<u8> {
    let mut builder = builder_with_kinds();
    builder.set_program_rules(rules());
    let first_byte = UNRELATED_TEXT[0];
    for runnable in [
        signed("endless.cbc", endless(), ENDLESS_MARK),
        signed(
            "stateful.cbc",
            holding_globals_of(STATE_HELD_PAST_THE_DEFAULT),
            STATEFUL_MARK,
        ),
        signed(
            FAILING_PROGRAM,
            naming_then_dividing_by_zero(FAILING_NAME),
            FAILING_MARK,
        ),
        signed("unwanted.cbc", naming(UNWANTED_NAME), UNWANTED_MARK),
        signed("weak.cbc", naming(WEAK_NAME), WEAK_MARK),
        signed("silent.cbc", silent(), SILENT_MARK),
        signed("counted.cbc", copying_times(COPIES_COUNTED), COUNTED_MARK),
        signed(
            "confined.cbc",
            naming_when_it_reads_its_first_byte_and_not_past_its_end(CONFINED_NAME, first_byte),
            CONFINED_MARK,
        ),
        Runnable {
            identifier: "unsigned.cbc",
            signed: false,
            body: naming(UNSIGNED_NAME),
            mark: UNSIGNED_MARK,
        },
        signed("strong.cbc", naming(STRONG_NAME), STRONG_MARK),
        signed("later.cbc", naming(LATER_STRONG_NAME), LATER_STRONG_MARK),
    ] {
        let id = builder
            .add_signature_program(SignatureProgram {
                identifier: runnable.identifier.to_owned(),
                kind: ProgramKind::Logical,
                from_signed_container: runnable.signed,
                triggered: true,
                proven_inert: false,
                body: Some(runnable.body),
            })
            .unwrap();
        add_trigger(&mut builder, LogicalOutcome::RunProgram(id), runnable.mark);
    }
    let not_runnable = builder
        .add_signature_program(program(TRIGGERED_PROGRAM, ProgramKind::Logical))
        .unwrap();
    add_trigger(
        &mut builder,
        LogicalOutcome::RunProgram(not_runnable),
        TRIGGER_MARK,
    );
    add_ordinary_signature(&mut builder);
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

fn add_ordinary_signature(builder: &mut ImageBuilder) {
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(ORDINARY_MARK),
            outcome: PatternOutcome::Detection {
                name: ORDINARY_NAME,
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
}

const OBJECT_READ_AGAIN_AND_AGAIN: usize = 200_000;
const CONTENT_LONGER_TO_SCAN_THAN_TO_WRITE: usize = 900_000;
const PROGRAMS_SETTING_UP_LARGE_STATE: usize = 100;
const LARGE_GLOBALS: u32 = 1_000_000;

fn setting_up_large_state() -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut builder = builder_with_kinds();
    builder.set_program_rules(rules());
    let mut marks = Vec::new();
    for index in 0..PROGRAMS_SETTING_UP_LARGE_STATE {
        let mark = format!("SETTING-UP-{index:03}-MARK").into_bytes();
        let id = builder
            .add_signature_program(SignatureProgram {
                identifier: format!("setting-up-{index}.cbc"),
                kind: ProgramKind::Logical,
                from_signed_container: true,
                triggered: true,
                proven_inert: false,
                body: Some(holding_globals_of(LARGE_GLOBALS)),
            })
            .unwrap();
        add_trigger(&mut builder, LogicalOutcome::RunProgram(id), &mark);
        marks.push(mark);
    }
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    (builder.finish().unwrap(), marks)
}

fn report_under(image: &Image<'_>, file: &[u8], settings: &ScanSettings<'_>) -> ScanReport {
    scan(image, &file, settings, &mut Unobserved)
}

fn names_reported(scanned: &Scanned) -> Value {
    Value::Array(
        scanned.native_line()["detections"]
            .as_array()
            .unwrap()
            .iter()
            .map(|detection| detection["name"].clone())
            .collect(),
    )
}

fn limits_of(report: &ScanReport) -> Vec<Limit> {
    report.limits.iter().map(|reached| reached.limit).collect()
}

fn every_match() -> ScanSettings<'static> {
    ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    }
}

fn with_limits(limits: &Limits) -> ScanSettings<'static> {
    ScanSettings {
        limits: *limits,
        ..ScanSettings::default()
    }
}

#[test]
fn a_triggered_signature_program_runs_where_its_trigger_matches_and_reports_the_name_it_chooses() {
    let requirement = "A Triggered Signature Program Runs Where Its Trigger Matches And Reports The Name It Chooses";
    let image = running_image();
    let image = Image::open(&image).unwrap();

    let scanned = Scanned::of(&image, &file_holding(&[STRONG_MARK]));
    assert_eq!(scanned.verdict, Verdict::StrongIndicator, "{requirement}");
    assert_eq!(
        names_reported(&scanned),
        json!([STRONG_NAME]),
        "{requirement}: {}",
        scanned.native_line()
    );

    let scanned = Scanned::of(&image, &file_holding(&[LATER_STRONG_MARK, STRONG_MARK]));
    assert_eq!(
        names_reported(&scanned),
        json!([STRONG_NAME]),
        "{requirement}: a strong name ends a scan that stops at the first detection"
    );
    let scanned = Scanned::under(
        &image,
        &file_holding(&[LATER_STRONG_MARK, STRONG_MARK]),
        &every_match(),
    );
    assert_eq!(
        names_reported(&scanned),
        json!([STRONG_NAME, LATER_STRONG_NAME]),
        "{requirement}: with every detection asked for, each program's name is reported"
    );

    let unwanted_first = file_holding(&[UNWANTED_MARK, STRONG_MARK]);
    let report = report_under(&image, &unwanted_first, &ScanSettings::default());
    let reported: Vec<&str> = report
        .reported
        .iter()
        .map(|found| found.name.as_str())
        .collect();
    assert_eq!(
        reported,
        [STRONG_NAME],
        "{requirement}: a potentially unwanted name does not end the scan"
    );
    let report = report_under(
        &image,
        &unwanted_first,
        &ScanSettings {
            heuristic_precedence: true,
            ..ScanSettings::default()
        },
    );
    let reported: Vec<&str> = report
        .reported
        .iter()
        .map(|found| found.name.as_str())
        .collect();
    assert_eq!(
        reported,
        [UNWANTED_NAME],
        "{requirement}: a potentially unwanted name ends the scan under heuristic precedence"
    );
    let scanned = Scanned::of(&image, &file_holding(&[UNWANTED_MARK]));
    assert_eq!(
        scanned.verdict,
        Verdict::PotentiallyUnwanted,
        "{requirement}: a potentially unwanted name is a detection: {}",
        scanned.native_line()
    );

    for (case, mark) in [
        ("a weak name is never reported", WEAK_MARK),
        ("a run that reports no name", SILENT_MARK),
    ] {
        let scanned = Scanned::of(&image, &file_holding(&[mark]));
        let line = scanned.native_line();
        assert_eq!(
            scanned.verdict,
            Verdict::NothingFound,
            "{requirement}: {case}: {line}"
        );
        assert_eq!(line["verdict"], "clean", "{requirement}: {case}: {line}");
        assert_eq!(line["findings"], json!([]), "{requirement}: {case}: {line}");
    }
}

#[test]
fn a_signature_program_run_that_fails_leaves_the_file_incomplete_naming_the_program() {
    let requirement =
        "A Signature Program Run That Fails Leaves The File Incomplete, Naming The Program";
    let image = running_image();
    let image = Image::open(&image).unwrap();
    let scanned = Scanned::of(&image, &file_holding(&[FAILING_MARK]));
    let line = scanned.native_line();
    assert_eq!(scanned.verdict, Verdict::NotWhollyScanned, "{requirement}");
    assert_eq!(line["verdict"], "incomplete", "{requirement}: {line}");
    assert_eq!(
        line["detections"],
        json!([]),
        "{requirement}: a failed run reports nothing, even a name it had chosen: {line}"
    );
    assert_eq!(
        line["findings"],
        json!([{
            "kind": "not-scanned",
            "what": "signature-program",
            "program": FAILING_PROGRAM,
            "cause": "program-fault",
        }]),
        "{requirement}: {line}"
    );
}

#[test]
fn a_run_checking_a_text_of_a_length_no_text_has_leaves_the_file_incomplete_naming_the_program() {
    const LENGTH_NO_TEXT_HAS: u32 = 0x5000;
    let requirement =
        "A Signature Program Run That Fails Leaves The File Incomplete, Naming The Program";
    for (length, findings) in [
        (LENGTH_NO_TEXT_HAS - 1, json!([])),
        (
            LENGTH_NO_TEXT_HAS,
            json!([{
                "kind": "not-scanned",
                "what": "signature-program",
                "program": "checks.cbc",
                "cause": "program-fault",
            }]),
        ),
    ] {
        let mut builder = builder_with_kinds();
        let mut rules = rules();
        rules.hooks.host_answers.length_no_text_has = LENGTH_NO_TEXT_HAS;
        builder.set_program_rules(rules);
        let checks = body(
            globals_holding_a_name(FAILING_NAME),
            vec![u64::from(length)],
            vec![
                I::Host {
                    call: HostCall::CheckTextOfALengthTextsHave,
                    width: Width::Word,
                    destination: 0,
                    arguments: ArgumentRange { first: 0, count: 2 },
                },
                I::ReturnNothing,
            ],
            vec![
                passing(Operand::FrameAddress(8), Width::Double),
                passing(frame_constant(0), Width::Word),
            ],
        );
        let id = builder
            .add_signature_program(hook_program("checks.cbc", ProgramKind::Logical, checks))
            .unwrap();
        add_trigger(&mut builder, LogicalOutcome::RunProgram(id), FAILING_MARK);
        builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
        let image = builder.finish().unwrap();
        let image = Image::open(&image).unwrap();
        let scanned = Scanned::of(&image, &file_holding(&[FAILING_MARK]));
        let line = scanned.native_line();
        assert_eq!(
            line["findings"], findings,
            "{requirement}: {length}: {line}"
        );
        let verdict = if findings == json!([]) {
            "clean"
        } else {
            "incomplete"
        };
        assert_eq!(line["verdict"], verdict, "{requirement}: {length}: {line}");
    }
}

#[test]
fn limits_program_work_bounds_the_program_work_of_one_run() {
    let requirement = "limits.program-work Bounds The Program Work Of One Run";
    let image = running_image();
    let image = Image::open(&image).unwrap();
    assert_eq!(
        Limits::default().most_program_work,
        Some(1_200_000_000),
        "{requirement}: its default"
    );
    let bounded = with_limits(&Limits {
        most_program_work: Some(1_000),
        ..Limits::default()
    });

    let report = report_under(&image, &file_holding(&[ENDLESS_MARK]), &bounded);
    assert_eq!(limits_of(&report), [Limit::ProgramWork], "{requirement}");
    assert_eq!(report.verdict, Verdict::NotWhollyScanned, "{requirement}");
    let scanned = Scanned::under(&image, &file_holding(&[ENDLESS_MARK]), &bounded);
    assert_eq!(
        scanned.native_line()["verdict"],
        "incomplete",
        "{requirement}: {}",
        scanned.native_line()
    );

    let scanned = Scanned::under(
        &image,
        &file_holding(&[ENDLESS_MARK, STRONG_MARK]),
        &bounded,
    );
    assert_eq!(
        names_reported(&scanned),
        json!([STRONG_NAME]),
        "{requirement}: the scan carries on past a run that reaches it"
    );
}

fn left_out_for_a_limit(program: &str) -> Value {
    json!({
        "kind": "not-scanned",
        "what": "signature-program",
        "program": program,
        "cause": "limit",
    })
}

#[test]
fn limits_all_programs_work_bounds_all_the_signature_programs_of_a_scan_together_and_never_the_rest_of_the_file()
 {
    let requirement = "limits.all-programs-work Bounds All The Signature Programs Of A Scan Together, And Never The Rest Of The File";
    let image = running_image();
    let image = Image::open(&image).unwrap();
    two_whole_runs_fit_in_the_default(requirement);
    let a_millisecond = Limits {
        longest_program_time: Some(ScanTime::from_milliseconds(1)),
        ..Limits::default()
    };
    let no_time = Limits {
        longest_program_time: Some(ScanTime::from_milliseconds(0)),
        ..Limits::default()
    };
    let file = file_holding(&[ENDLESS_MARK, SILENT_MARK, STRONG_MARK, ORDINARY_MARK]);
    for (limits, reported, left_out) in [
        (
            no_time,
            json!([ORDINARY_NAME]),
            &["endless.cbc", "silent.cbc", "strong.cbc"][..],
        ),
        (
            a_millisecond,
            json!([ORDINARY_NAME, STRONG_NAME]),
            &["endless.cbc"][..],
        ),
    ] {
        let settings = ScanSettings {
            limits,
            ..every_match()
        };
        assert_eq!(
            limits_of(&report_under(&image, &file, &settings)),
            [Limit::ProgramTime],
            "{requirement}"
        );
        let scanned = Scanned::under(&image, &file, &settings);
        let line = scanned.native_line();
        assert_eq!(
            names_reported(&scanned),
            reported,
            "{requirement}: the rest of the file is scanned, and the programs there is work left for run: {line}"
        );
        let named: Vec<Value> = line["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["what"] == "signature-program")
            .cloned()
            .collect();
        let expected: Vec<Value> = left_out.iter().copied().map(left_out_for_a_limit).collect();
        assert_eq!(named, expected, "{requirement}: {line}");
    }
    let spent = ScanSettings {
        limits: a_millisecond,
        ..every_match()
    };
    let nothing_else = Scanned::under(&image, &file_holding(&[ENDLESS_MARK]), &spent);
    assert_eq!(
        nothing_else.native_line()["verdict"],
        "incomplete",
        "{requirement}"
    );

    let one_run_stopped_by_its_own_limit = ScanSettings {
        limits: Limits {
            most_program_work: Some(10_000),
            ..a_millisecond
        },
        ..every_match()
    };
    let report = report_under(&image, &file, &one_run_stopped_by_its_own_limit);
    assert_eq!(limits_of(&report), [Limit::ProgramWork], "{requirement}");
    assert_eq!(
        report.reported.len(),
        2,
        "{requirement}: a run stopped by limits.program-work leaves room for the next"
    );

    let a_short_scan = ScanSettings {
        limits: Limits {
            longest_scan: Some(ScanTime::from_milliseconds(1)),
            most_program_work: Some(100_000),
            ..Limits::default()
        },
        ..every_match()
    };
    assert_eq!(
        limits_of(&report_under(&image, &file, &a_short_scan)),
        [Limit::ProgramWork],
        "{requirement}: runs take nothing of limits.scan-work"
    );
    programs_that_do_all_the_work_they_may_leave_room_for_the_next(requirement);
    programs_past_the_time_are_named_at_a_hook_point(requirement);
    what_programs_read_counts_with_them_and_what_they_hand_back_does_not(requirement);
}

fn two_whole_runs_fit_in_the_default(requirement: &str) {
    assert_eq!(
        Limits::default().longest_program_time,
        Some(ScanTime::from_milliseconds(160_000)),
        "{requirement}: its default"
    );
    let units_of_a_whole_run =
        Limits::default().most_program_work.unwrap() * SCAN_TIME_FOR_A_UNIT_OF_PROGRAM_WORK;
    assert!(
        2 * units_of_a_whole_run <= 160_000 * UNITS_IN_A_MILLISECOND_OF_SCAN_TIME,
        "{requirement}: two runs that reach limits.program-work stay within the default"
    );
}

fn programs_that_do_all_the_work_they_may_leave_room_for_the_next(requirement: &str) {
    const PROGRAMS_WITHOUT_AN_END: [(&str, &[u8]); 8] = [
        ("first-endless.cbc", b"FIRST-ENDLESS-MARK"),
        ("second-endless.cbc", b"SECOND-ENDLESS-MARK"),
        ("third-endless.cbc", b"THIRD-ENDLESS-MARK"),
        ("fourth-endless.cbc", b"FOURTH-ENDLESS-MARK"),
        ("fifth-endless.cbc", b"FIFTH-ENDLESS-MARK"),
        ("sixth-endless.cbc", b"SIXTH-ENDLESS-MARK"),
        ("seventh-endless.cbc", b"SEVENTH-ENDLESS-MARK"),
        ("eighth-endless.cbc", b"EIGHTH-ENDLESS-MARK"),
    ];
    let mut builder = builder_with_kinds();
    builder.set_program_rules(rules());
    let mut marks = Vec::new();
    for (identifier, body, mark) in PROGRAMS_WITHOUT_AN_END
        .map(|(identifier, mark)| (identifier, endless(), mark))
        .into_iter()
        .chain([("strong.cbc", naming(STRONG_NAME), STRONG_MARK)])
    {
        let id = builder
            .add_signature_program(hook_program(identifier, ProgramKind::Logical, body))
            .unwrap();
        add_trigger(&mut builder, LogicalOutcome::RunProgram(id), mark);
        marks.push(mark);
    }
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let scanned = Scanned::under(
        &image,
        &file_holding(&marks),
        &ScanSettings {
            limits: Limits {
                longest_program_time: Some(ScanTime::from_milliseconds(10)),
                ..Limits::default()
            },
            ..every_match()
        },
    );
    let line = scanned.native_line();
    assert_eq!(
        names_reported(&scanned),
        json!([STRONG_NAME]),
        "{requirement}: {line}"
    );
    for (program, _) in PROGRAMS_WITHOUT_AN_END {
        assert!(
            line["findings"]
                .as_array()
                .unwrap()
                .contains(&left_out_for_a_limit(program)),
            "{requirement}: {program} is named: {line}"
        );
    }
}

fn what_programs_read_counts_with_them_and_what_they_hand_back_does_not(requirement: &str) {
    let image = searching_image();
    let image = Image::open(&image).unwrap();
    let mut file = file_holding(&[SEARCHING_MARK]);
    file.resize(OBJECT_READ_AGAIN_AND_AGAIN, b' ');
    let work_without_programs = report_under(&image, &file, &programs_off()).work_spent;
    let enough_for_the_file_alone = with_limits(&Limits {
        longest_scan: Some(ScanTime::from_milliseconds(
            work_without_programs / UNITS_IN_A_MILLISECOND_OF_SCAN_TIME + 1,
        )),
        ..Limits::default()
    });
    assert_eq!(
        limits_of(&report_under(&image, &file, &enough_for_the_file_alone)),
        [],
        "{requirement}: what programs read again and again takes nothing of limits.scan-work"
    );

    let mut content = vec![b' '; CONTENT_LONGER_TO_SCAN_THAN_TO_WRITE];
    content.extend_from_slice(ORDINARY_MARK);
    let mut builder = builder_with_kinds();
    builder.set_program_rules(rules());
    add_ordinary_signature(&mut builder);
    let id = builder
        .add_signature_program(hook_program(
            "hands-back.cbc",
            ProgramKind::Logical,
            writing(&content, handing_back_and_naming_when_answered(6), &[]),
        ))
        .unwrap();
    add_trigger(
        &mut builder,
        LogicalOutcome::RunProgram(id),
        HANDS_BACK_MARK,
    );
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let short_programs = ScanSettings {
        limits: Limits {
            longest_program_time: Some(ScanTime::from_milliseconds(5)),
            ..Limits::default()
        },
        ..every_match()
    };
    let report = report_under(&image, &file_holding(&[HANDS_BACK_MARK]), &short_programs);
    assert_eq!(
        limits_of(&report),
        [],
        "{requirement}: scanning what a program hands back takes nothing of it"
    );
    assert_eq!(report.reported.len(), 2, "{requirement}");
}

fn programs_past_the_time_are_named_at_a_hook_point(requirement: &str) {
    let image = image_naming_at_each_hook_point(true);
    let image = Image::open(&image).unwrap();
    let no_time = ScanSettings {
        limits: Limits {
            longest_program_time: Some(ScanTime::from_milliseconds(0)),
            ..Limits::default()
        },
        ..every_match()
    };
    let scanned = Scanned::under(&image, &hooked_executable(&[NAMING_MARK]), &no_time);
    let line = scanned.native_line();
    assert_eq!(names_reported(&scanned), json!([]), "{requirement}: {line}");
    for program in [FIRST_HOOK_PROGRAM, LAST_HOOK_PROGRAM] {
        assert!(
            line["findings"]
                .as_array()
                .unwrap()
                .contains(&left_out_for_a_limit(program)),
            "{requirement}: {program} is named: {line}"
        );
    }
}

#[test]
fn memory_program_state_bounds_the_fixed_state_one_run_holds() {
    let requirement = "memory.program-state Bounds The Fixed State One Run Holds";
    let image = running_image();
    let image = Image::open(&image).unwrap();
    assert_eq!(
        Limits::default().largest_program_state,
        Some(1 << 20),
        "{requirement}: its default"
    );

    let report = report_under(
        &image,
        &file_holding(&[STATEFUL_MARK, STRONG_MARK]),
        &every_match(),
    );
    assert_eq!(limits_of(&report), [Limit::ProgramState], "{requirement}");
    let reported: Vec<&str> = report
        .reported
        .iter()
        .map(|found| found.name.as_str())
        .collect();
    assert_eq!(
        reported,
        [STRONG_NAME],
        "{requirement}: the scan carries on past a run that reaches it"
    );
    let scanned = Scanned::of(&image, &file_holding(&[STATEFUL_MARK]));
    assert_eq!(
        scanned.native_line()["verdict"],
        "incomplete",
        "{requirement}: {}",
        scanned.native_line()
    );

    let roomier = with_limits(&Limits {
        largest_program_state: Some(2 << 20),
        ..Limits::default()
    });
    let scanned = Scanned::under(&image, &file_holding(&[STATEFUL_MARK]), &roomier);
    assert_eq!(
        scanned.verdict,
        Verdict::NothingFound,
        "{requirement}: a run within it is not stopped: {}",
        scanned.native_line()
    );
    let writing = writing_programs_image();
    a_nested_runs_state_counts_with_those_waiting_for_it(
        &Image::open(&writing).unwrap(),
        requirement,
    );
}

#[test]
fn signature_program_runs_count_two_units_of_limits_all_programs_work_for_every_unit_of_program_work()
 {
    let requirement = "Signature Program Runs Count Two Units Of limits.all-programs-work For Every Unit Of Program Work";
    let image = running_image();
    let image = Image::open(&image).unwrap();
    assert_eq!(SCAN_TIME_FOR_A_UNIT_OF_PROGRAM_WORK, 2, "{requirement}");

    let counted = file_holding(&[COUNTED_MARK]);
    let not_run = ScanSettings {
        programs: SignaturePrograms::NotRun,
        ..ScanSettings::default()
    };
    let with_the_run = report_under(&image, &counted, &ScanSettings::default());
    let without = report_under(&image, &counted, &not_run);
    assert_eq!(with_the_run.verdict, Verdict::NothingFound, "{requirement}");
    let fact_setup = 1;
    let facts_zeroed = 1;
    let frame_zeroed = 1;
    let program_work =
        fact_setup + facts_zeroed + frame_zeroed + u64::try_from(COPIES_COUNTED).unwrap() + 1;
    assert_eq!(
        with_the_run.work_spent - without.work_spent,
        2 * program_work,
        "{requirement}: {program_work} units of program work"
    );

    let (programs_setting_up, setting_up_marks) = setting_up_large_state();
    let programs_setting_up = Image::open(&programs_setting_up).unwrap();
    let marks: Vec<&[u8]> = setting_up_marks.iter().map(Vec::as_slice).collect();
    let file = file_holding(&marks);
    let tight = with_limits(&Limits {
        longest_program_time: Some(ScanTime::from_milliseconds(1)),
        ..Limits::default()
    });
    let report = report_under(&programs_setting_up, &file, &tight);
    assert_eq!(
        limits_of(&report),
        [Limit::ProgramTime],
        "{requirement}: runs that only set up their state reach it"
    );
    let report = report_under(
        &programs_setting_up,
        &file,
        &ScanSettings {
            programs: SignaturePrograms::NotRun,
            ..tight
        },
    );
    assert!(limits_of(&report).is_empty(), "{requirement}");

    let best: Value = serde_json::from_str(MEASURED_PROGRAM_COST).unwrap();
    for (architecture, kinds) in best.as_object().unwrap() {
        for kind in ["instructions", "calls", "object-bytes", "search"] {
            let instructions = kinds[kind].as_u64().unwrap() / UNITS_OF_WORK_MEASURED;
            assert!(
                instructions <= 140,
                "{requirement}: {instructions} instructions for a unit of {kind} on {architecture}"
            );
        }
    }
}

fn skipped(program: &str, setting: &str) -> Value {
    json!({
        "kind": "not-scanned",
        "what": "signature-program",
        "program": program,
        "cause": "setting",
        "setting": setting,
    })
}

fn programs_off() -> ScanSettings<'static> {
    ScanSettings {
        programs: SignaturePrograms::NotRun,
        ..ScanSettings::default()
    }
}

fn assert_named_alone(
    scanned: &Scanned,
    program: &str,
    setting: &str,
    requirement: &str,
    case: &str,
) {
    let line = scanned.native_line();
    assert_eq!(
        scanned.verdict,
        Verdict::NotWhollyScanned,
        "{requirement}: {case}: {line}"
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
        json!([skipped(program, setting)]),
        "{requirement}: {case}: {line}"
    );
    assert!(
        scanned.text().starts_with(&format!(
            "\"scanned\": incomplete (not scanned: signature-program {program} by {setting})"
        )),
        "{requirement}: {case}: {}",
        scanned.text()
    );
}

fn image_trusting(file: &[u8], triggered: SignatureProgram) -> Vec<u8> {
    use sha2::{Digest as _, Sha256};
    let mut builder = builder_with_kinds();
    builder.set_program_rules(rules());
    let id = builder.add_signature_program(triggered).unwrap();
    add_trigger(&mut builder, LogicalOutcome::RunProgram(id), TRIGGER_MARK);
    builder
        .add_hash_signature(&HashSignature {
            purpose: HashPurpose::WholeObjectTrust,
            category: Category::Malware,
            size: HashedSize::Exactly(u32::try_from(file.len()).unwrap()),
            digest: Digest::Sha256(Sha256::digest(file).into()),
            name: "Test.Trusted",
            indicator: Indicator::Strong,
        })
        .unwrap();
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

fn assert_trusted(
    triggered: SignatureProgram,
    settings: &ScanSettings<'_>,
    requirement: &str,
    case: &str,
) {
    let trusted_file = file_holding(&[TRIGGER_MARK]);
    let trusting = image_trusting(&trusted_file, triggered);
    let trusting = Image::open(&trusting).unwrap();
    let scanned = Scanned::under(&trusting, &trusted_file, settings);
    let line = scanned.native_line();
    assert_eq!(
        scanned.verdict,
        Verdict::Trusted,
        "{requirement}: {case}: {line}"
    );
    assert_eq!(line["verdict"], "clean", "{requirement}: {case}: {line}");
}

fn runnable_program(identifier: &str, from_signed_container: bool) -> SignatureProgram {
    SignatureProgram {
        from_signed_container,
        body: Some(naming(STRONG_NAME)),
        ..program(identifier, ProgramKind::Logical)
    }
}

#[test]
fn matching_programs_off_runs_no_signature_program_and_names_each_one_it_skips() {
    let requirement = "matching.programs Off Runs No Signature Program And Names Each One It Skips";
    assert_eq!(
        ScanSettings::default().programs,
        SignaturePrograms::Run,
        "{requirement}: it is on by default"
    );
    let setting = "matching.programs";
    let running = running_image();
    let running = Image::open(&running).unwrap();
    for (case, mark, skipped_program) in [
        ("a runnable program", STRONG_MARK, "strong.cbc"),
        ("a program that fails", FAILING_MARK, FAILING_PROGRAM),
        ("a program that cannot run", TRIGGER_MARK, TRIGGERED_PROGRAM),
    ] {
        let scanned = Scanned::under(&running, &file_holding(&[mark, mark]), &programs_off());
        assert_named_alone(&scanned, skipped_program, setting, requirement, case);
    }

    let unrunnable = image_with(&[
        triggerless(TRIGGERLESS_HOOK_PROGRAM, false),
        triggerless(INERT_HOOK_PROGRAM, true),
    ]);
    let unrunnable = Image::open(&unrunnable).unwrap();
    let scanned = Scanned::under(
        &unrunnable,
        &file_holding(&[EVERY_OBJECT_HOOK_MARK]),
        &programs_off(),
    );
    assert_named_alone(
        &scanned,
        EVERY_OBJECT_HOOK_PROGRAM,
        setting,
        requirement,
        "a hook program's trigger matches on an object of its hook's kind",
    );
    let scanned = Scanned::under(&unrunnable, &pdf_holding(&[]), &programs_off());
    assert_named_alone(
        &scanned,
        TRIGGERLESS_HOOK_PROGRAM,
        setting,
        requirement,
        "a hook program with no trigger reaches an object of its hook's kind",
    );

    for (case, marks) in [
        ("no trigger matches", vec![]),
        (
            "the trigger of a program proven inert matches",
            vec![INERT_TRIGGER_MARK],
        ),
        (
            "a hook program's trigger matches on an object not of its hook's kind",
            vec![HOOK_MARK],
        ),
    ] {
        let scanned = Scanned::under(&unrunnable, &file_holding(&marks), &programs_off());
        let line = scanned.native_line();
        assert_eq!(
            scanned.verdict,
            Verdict::NothingFound,
            "{requirement}: {case}: {line}"
        );
        assert_eq!(line["findings"], json!([]), "{requirement}: {case}: {line}");
    }

    assert_trusted(
        program(TRIGGERED_PROGRAM, ProgramKind::Logical),
        &programs_off(),
        requirement,
        "a file trusted by a false-positive hash, its program not runnable",
    );
    assert_trusted(
        runnable_program("strong.cbc", true),
        &programs_off(),
        requirement,
        "a file trusted by a false-positive hash, its program runnable",
    );
}

#[test]
fn a_signature_program_from_an_unsigned_database_file_runs_only_with_matching_unsigned_programs() {
    let requirement = "A Signature Program From An Unsigned Database File Runs Only With matching.unsigned-programs";
    assert_eq!(
        ScanSettings::default().unsigned_programs,
        UnsignedPrograms::NotRun,
        "{requirement}: it is off by default"
    );
    let image = running_image();
    let image = Image::open(&image).unwrap();
    let file = file_holding(&[UNSIGNED_MARK]);
    assert_named_alone(
        &Scanned::of(&image, &file),
        "unsigned.cbc",
        "matching.unsigned-programs",
        requirement,
        "a runnable unsigned program",
    );
    assert_named_alone(
        &Scanned::under(&image, &file, &programs_off()),
        "unsigned.cbc",
        "matching.programs",
        requirement,
        "with matching.programs off as well",
    );

    let scanned = Scanned::under(
        &image,
        &file,
        &ScanSettings {
            unsigned_programs: UnsignedPrograms::Run,
            ..ScanSettings::default()
        },
    );
    assert_eq!(
        names_reported(&scanned),
        json!([UNSIGNED_NAME]),
        "{requirement}: with it on, the program runs"
    );

    let unsigned_unrunnable = {
        let mut builder = builder_with_kinds();
        builder.set_program_rules(rules());
        let id = builder
            .add_signature_program(SignatureProgram {
                from_signed_container: false,
                ..program(TRIGGERED_PROGRAM, ProgramKind::Logical)
            })
            .unwrap();
        add_trigger(&mut builder, LogicalOutcome::RunProgram(id), TRIGGER_MARK);
        builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
        builder.finish().unwrap()
    };
    let unsigned_unrunnable = Image::open(&unsigned_unrunnable).unwrap();
    assert_named_alone(
        &Scanned::of(&unsigned_unrunnable, &file_holding(&[TRIGGER_MARK])),
        TRIGGERED_PROGRAM,
        "matching.unsigned-programs",
        requirement,
        "an unsigned program that cannot run",
    );

    assert_trusted(
        runnable_program("unsigned.cbc", false),
        &ScanSettings::default(),
        requirement,
        "a file trusted by a false-positive hash, its unsigned program runnable",
    );
}

#[test]
fn a_comparison_report_runs_an_unsigned_program_only_when_asked_to() {
    let folder = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let [image, file, report] = ["image", "file", "report"]
        .map(|name| folder.join(format!("unsigned-programs-of-a-comparison-report.{name}")));
    publish_read_only_file(&image, &running_image()).unwrap();
    write_file_atomically(&file, &file_holding(&[UNSIGNED_MARK])).unwrap();
    for (options, is_named) in [([].as_slice(), false), (&["--unsigned-programs"], true)] {
        let mut arguments: Vec<std::ffi::OsString> = vec![
            "comparison-report".into(),
            "--image".into(),
            (&image).into(),
        ];
        arguments.extend(options.iter().map(Into::into));
        arguments.extend([(&file).into(), (&report).into()]);
        let _ended = run_measuring_tool(&arguments);
        let written = String::from_utf8(read_file(&report).unwrap()).unwrap();
        assert_eq!(
            written.contains(UNSIGNED_NAME),
            is_named,
            "{options:?}: {written}"
        );
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Reach {
    TheObject,
    ItsOwnMemory,
    TheObjectsFacts,
    TheNameItReports,
    TheContentItWrites,
    TheScansSettings,
    AFixedAnswer,
}

const fn what_a_host_call_reaches(call: HostCall) -> Reach {
    match call {
        HostCall::ReadObject
        | HostCall::SeekObject
        | HostCall::FindInObject
        | HostCall::FindInObjectWithin
        | HostCall::ObjectByteAt
        | HostCall::ReadNumber
        | HostCall::DecodeInstruction
        | HostCall::Compute(Computation::RefillBuffer)
        | HostCall::OnPipes(_)
        | HostCall::OnStreams(_) => Reach::TheObject,
        HostCall::CheckText
        | HostCall::CheckTextOfALengthTextsHave
        | HostCall::CheckTextNotEmpty
        | HostCall::CheckTextAndRefuse
        | HostCall::RecogniseNumber
        | HostCall::RecogniseNumberPair
        | HostCall::AllocateBuffer
        | HostCall::FindInMemory
        | HostCall::Compute(
            Computation::ByteTwoDigitsSpell
            | Computation::NumberATextStartsWith
            | Computation::BinaryLogarithm
            | Computation::ScaledPower
            | Computation::ScaledExponential
            | Computation::ScaledSine
            | Computation::ScaledCosine
            | Computation::EntropyOfBytes
            | Computation::CompareVersions,
        )
        | HostCall::OnSetsAndMaps(_) => Reach::ItsOwnMemory,
        HostCall::ExecutableSection
        | HostCall::ExecutableOffsetOfAnAddress
        | HostCall::CheckIconGroupNames
        | HostCall::DescribeOrigin
        | HostCall::DocumentObjectBytes => Reach::TheObjectsFacts,
        HostCall::ReportDetection => Reach::TheNameItReports,
        HostCall::WriteContent
        | HostCall::HandBackContent
        | HostCall::ChooseContentKind
        | HostCall::SwitchInput => Reach::TheContentItWrites,
        HostCall::DescribeHost | HostCall::Compute(Computation::HostIsDescribedBy) => {
            Reach::AFixedAnswer
        }
        HostCall::DescribeScanSettings | HostCall::DescribeDatabaseSettings => {
            Reach::TheScansSettings
        }
    }
}

#[test]
fn a_signature_program_reads_only_the_object_it_runs_on_and_reaches_nothing_else() {
    let requirement =
        "A Signature Program Reads Only The Object It Runs On And Reaches Nothing Else";
    for call in [
        HostCall::ReadObject,
        HostCall::SeekObject,
        HostCall::FindInObject,
        HostCall::FindInObjectWithin,
        HostCall::ObjectByteAt,
        HostCall::ReadNumber,
        HostCall::ReportDetection,
        HostCall::CheckText,
        HostCall::CheckTextOfALengthTextsHave,
        HostCall::CheckTextNotEmpty,
        HostCall::AllocateBuffer,
        HostCall::FindInMemory,
        HostCall::ExecutableSection,
        HostCall::DecodeInstruction,
        HostCall::WriteContent,
        HostCall::HandBackContent,
        HostCall::ExecutableOffsetOfAnAddress,
        HostCall::DescribeHost,
        HostCall::CheckIconGroupNames,
        HostCall::CheckTextAndRefuse,
        HostCall::RecogniseNumber,
        HostCall::RecogniseNumberPair,
        HostCall::DescribeScanSettings,
        HostCall::DescribeDatabaseSettings,
        HostCall::DescribeOrigin,
        HostCall::DocumentObjectBytes,
        HostCall::ChooseContentKind,
        HostCall::SwitchInput,
        HostCall::Compute(Computation::RefillBuffer),
        HostCall::Compute(Computation::ByteTwoDigitsSpell),
        HostCall::Compute(Computation::NumberATextStartsWith),
        HostCall::Compute(Computation::BinaryLogarithm),
        HostCall::Compute(Computation::ScaledPower),
        HostCall::Compute(Computation::ScaledExponential),
        HostCall::Compute(Computation::ScaledSine),
        HostCall::Compute(Computation::ScaledCosine),
        HostCall::Compute(Computation::EntropyOfBytes),
        HostCall::Compute(Computation::CompareVersions),
        HostCall::Compute(Computation::HostIsDescribedBy),
    ]
    .into_iter()
    .chain(CALLS_ON_SETS_AND_MAPS.map(HostCall::OnSetsAndMaps))
    .chain(CALLS_ON_PIPES.map(HostCall::OnPipes))
    .chain(CALLS_ON_STREAMS.map(HostCall::OnStreams))
    {
        let object = ReadsRecorded::of(b"12345 the object a program runs on");
        let end = run_making_one_host_call(call, &object);
        assert!(
            !matches!(end, RunEnd::Fault(_)),
            "{requirement}: {call:?} ran to its end: {end:?}"
        );
        let reads = object.reads.take();
        let length = object.length();
        assert!(
            reads.iter().all(|read| read.end <= length),
            "{requirement}: {call:?} read only inside its object: {reads:?}"
        );
        match what_a_host_call_reaches(call) {
            Reach::TheObject => {}
            Reach::ItsOwnMemory
            | Reach::TheObjectsFacts
            | Reach::TheNameItReports
            | Reach::TheContentItWrites
            | Reach::TheScansSettings
            | Reach::AFixedAnswer => assert!(
                reads.is_empty(),
                "{requirement}: {call:?} reads nothing of the object: {reads:?}"
            ),
        }
        if call == HostCall::ObjectByteAt {
            assert_eq!(
                reads,
                vec![0..1],
                "{requirement}: the object's reads are all recorded"
            );
        }
    }
    let image = running_image();
    let image = Image::open(&image).unwrap();
    let scanned = Scanned::of(&image, &file_holding(&[CONFINED_MARK]));
    assert_eq!(
        names_reported(&scanned),
        json!([CONFINED_NAME]),
        "{requirement}: the run read its object's first byte, and a read at its end failed: {}",
        scanned.native_line()
    );
}

struct ReadsRecorded<'o> {
    bytes: &'o [u8],
    reads: std::cell::Cell<Vec<std::ops::Range<u64>>>,
}

impl<'o> ReadsRecorded<'o> {
    fn of(bytes: &'o [u8]) -> Self {
        Self {
            bytes,
            reads: std::cell::Cell::new(Vec::new()),
        }
    }
}

impl ObjectBytes for ReadsRecorded<'_> {
    fn length(&self) -> u64 {
        self.bytes.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        let mut reads = self.reads.take();
        reads.push(offset..offset + u64::try_from(into.len()).unwrap());
        self.reads.set(reads);
        self.bytes.read_at(offset, into)
    }
}

const fn given_to_a_call_on_tables(call: TableCall) -> (u32, u32) {
    match call {
        TableCall::AddKey
        | TableCall::SetValueLastAdded
        | TableCall::RemoveKey
        | TableCall::FindKey => (0, 3),
        TableCall::MakeNumberSet => (0, 0),
        TableCall::AddToNumberSet
        | TableCall::RemoveFromNumberSet
        | TableCall::NumberSetHolds
        | TableCall::MakeKeyMap
        | TableCall::ValueFound => (1, 2),
        TableCall::NumberSetIsEmpty
        | TableCall::FinishNumberSet
        | TableCall::LengthOfValueFound
        | TableCall::FinishKeyMap => (1, 1),
    }
}

const fn given_to_a_computation(computation: Computation) -> (u32, u32) {
    match computation {
        Computation::RefillBuffer => (0, 5),
        Computation::EntropyOfBytes | Computation::NumberATextStartsWith => (0, 2),
        Computation::CompareVersions => (6, 4),
        Computation::BinaryLogarithm | Computation::ByteTwoDigitsSpell => (1, 2),
        Computation::ScaledPower
        | Computation::ScaledExponential
        | Computation::ScaledSine
        | Computation::ScaledCosine
        | Computation::HostIsDescribedBy => (1, 3),
    }
}

fn run_making_one_host_call(call: HostCall, object: &dyn ObjectBytes) -> RunEnd {
    let (first, count) = match call {
        HostCall::SeekObject | HostCall::RecogniseNumberPair => (3, 2),
        HostCall::DocumentObjectBytes => (4, 2),
        HostCall::ObjectByteAt
        | HostCall::HandBackContent
        | HostCall::ChooseContentKind
        | HostCall::ExecutableOffsetOfAnAddress
        | HostCall::RecogniseNumber => (3, 1),
        HostCall::DescribeScanSettings
        | HostCall::DescribeDatabaseSettings
        | HostCall::DescribeOrigin => (0, 0),
        HostCall::SwitchInput => (1, 1),
        HostCall::Compute(computation) => given_to_a_computation(computation),
        HostCall::WriteContent | HostCall::DescribeHost => (0, 2),
        HostCall::ReadNumber => (5, 1),
        HostCall::AllocateBuffer => (7, 1),
        HostCall::FindInMemory | HostCall::CheckIconGroupNames => (6, 4),
        HostCall::ExecutableSection | HostCall::DecodeInstruction => (10, 2),
        HostCall::ReadObject
        | HostCall::FindInObject
        | HostCall::FindInObjectWithin
        | HostCall::ReportDetection
        | HostCall::CheckText
        | HostCall::CheckTextOfALengthTextsHave
        | HostCall::CheckTextNotEmpty
        | HostCall::CheckTextAndRefuse => (0, 3),
        HostCall::OnSetsAndMaps(call) => given_to_a_call_on_tables(call),
        HostCall::OnPipes(_) | HostCall::OnStreams(_) => (1, 2),
    };
    let program = body(
        globals_holding_a_name(CONFINED_NAME),
        vec![pointer_into(GLOBALS_REGION, NAME_AT), 1, 64, 0, 0, 10],
        vec![
            I::Host {
                call,
                width: Width::Word,
                destination: 8,
                arguments: ArgumentRange { first, count },
            },
            I::ReturnNothing,
        ],
        vec![
            passing(frame_constant(0), Width::Double),
            passing(frame_constant(1), Width::Word),
            passing(frame_constant(2), Width::Word),
            passing(frame_constant(3), Width::Word),
            passing(frame_constant(4), Width::Word),
            passing(frame_constant(5), Width::Word),
            passing(frame_constant(0), Width::Double),
            passing(frame_constant(1), Width::Word),
            passing(frame_constant(0), Width::Double),
            passing(frame_constant(1), Width::Word),
            passing(Operand::FrameAddress(0), Width::Double),
            passing(frame_constant(3), Width::Word),
        ],
    );
    let section = build_program_section(
        &rules(),
        &[SignatureProgram {
            identifier: "one-host-call.cbc".to_owned(),
            kind: ProgramKind::Logical,
            from_signed_container: true,
            triggered: true,
            proven_inert: false,
            body: Some(program),
        }],
    )
    .unwrap();
    let programs = debar_image::SignaturePrograms::read(&section).unwrap();
    let index = programs.index().unwrap();
    let code = index
        .program(debar_image::SignatureProgramId(0))
        .unwrap()
        .code
        .as_ref()
        .unwrap();
    run_program(
        index.rules(),
        code,
        object,
        TriggerFacts {
            counts: &[],
            first_offsets: &[],
        },
        ProgramBounds {
            work: 1_000_000,
            state_bytes: 1 << 20,
        },
    )
    .unwrap()
    .end
}

const BUFFER_PAGE: u32 = 4096;
const BUFFER_PAGES_WRITTEN: u32 = 48;
const BUFFER_NAME: &str = "Test.Program.Buffer";
const BUFFER_MARK: &[u8] = b"BUFFER-PROGRAM-MARK";
const MANY_BUFFERS_MARK: &[u8] = b"MANY-ALLOCATIONS-MARK";
const LONG_BUFFER_MARK: &[u8] = b"TOO-LONG-ALLOCATION-MARK";
const LAST_WORD_MARK: &[u8] = b"LAST-WORD-OF-A-BUFFER-MARK";
const PAST_THE_END_MARK: &[u8] = b"PAST-THE-END-OF-A-BUFFER-MARK";
const FIRST_HALF_MARK: &[u8] = b"FIRST-OF-TWO-HALVES-MARK";
const SECOND_HALF_MARK: &[u8] = b"SECOND-OF-TWO-HALVES-MARK";
const MANY_BUFFERS_NAME: &str = "Test.Program.ManyBuffers";
const LONG_BUFFER_NAME: &str = "Test.Program.LongBuffer";
const LAST_WORD_NAME: &str = "Test.Program.LastWord";
const PAST_THE_END_NAME: &str = "Test.Program.PastTheEnd";
const FIRST_HALF_NAME: &str = "Test.Program.FirstHalf";
const SECOND_HALF_NAME: &str = "Test.Program.SecondHalf";
const MORE_THAN_HALF_THE_BUFFERS: u32 = 10 * 4096;
const BUFFERS_HALVES_SHARE: u64 = 16 * 4096;
const MANY_BUFFERS: u32 = 9;
const LONG_BUFFER: u32 = 5_000;
const FIRST_WRITTEN: u64 = 0x1111_1111;
const WRITTEN_AGAIN: u64 = 0x2222_2222;
const BUFFER_AT: u32 = 0;
const ADDRESS_AT: u32 = 8;
const LOADED_AT: u32 = 16;
const HOLDS_AT: u32 = 20;
const BUFFER_CONSTANTS_AT: u32 = 24;

fn buffer_constant(index: u32) -> Operand {
    Operand::Frame(BUFFER_CONSTANTS_AT + 8 * index)
}

fn buffer_body(
    name: &str,
    constants: Vec<u64>,
    instructions: Vec<I>,
    arguments: Vec<Argument>,
) -> ProgramBody {
    let frame_bytes = BUFFER_CONSTANTS_AT + 8 * u32::try_from(constants.len()).unwrap();
    ProgramBody {
        globals: globals_holding_a_name(name),
        functions: vec![ProgramFunction {
            frame_bytes,
            constants_at: BUFFER_CONSTANTS_AT,
            constants,
            instructions,
            arguments,
        }],
    }
}

fn allocating(length_constant: u32, destination: u32) -> I {
    I::Host {
        call: HostCall::AllocateBuffer,
        width: Width::Double,
        destination,
        arguments: ArgumentRange {
            first: length_constant,
            count: 1,
        },
    }
}

fn storing_at(offset: u32, value: Operand) -> [I; 2] {
    [
        I::MemberAddress {
            destination: ADDRESS_AT,
            base: Operand::Frame(BUFFER_AT),
            offset,
        },
        I::Store {
            width: Width::Word,
            value,
            address: Operand::Frame(ADDRESS_AT),
        },
    ]
}

fn naming_when_its_buffer_reads_back_the_rewrite(name: &str) -> ProgramBody {
    let constants = vec![
        u64::from((BUFFER_PAGES_WRITTEN + 1) * BUFFER_PAGE),
        FIRST_WRITTEN,
        WRITTEN_AGAIN,
        pointer_into(GLOBALS_REGION, NAME_AT),
        u64::try_from(name.len()).unwrap(),
        0,
    ];
    let mut instructions = vec![allocating(0, BUFFER_AT)];
    for page in 0..BUFFER_PAGES_WRITTEN {
        instructions.extend(storing_at(page * BUFFER_PAGE + 9, buffer_constant(1)));
    }
    instructions.extend(storing_at(9, buffer_constant(2)));
    for page in (1..BUFFER_PAGES_WRITTEN).rev() {
        instructions.extend(storing_at(page * BUFFER_PAGE + 100, buffer_constant(2)));
    }
    let check = |offset: u32, expected: u32, instructions: &mut Vec<I>| {
        instructions.extend([
            I::MemberAddress {
                destination: ADDRESS_AT,
                base: Operand::Frame(BUFFER_AT),
                offset,
            },
            I::Load {
                width: Width::Word,
                destination: LOADED_AT,
                address: Operand::Frame(ADDRESS_AT),
            },
            I::Compare {
                comparison: Comparison::Equal,
                width: Width::Word,
                destination: HOLDS_AT,
                left: Operand::Frame(LOADED_AT),
                right: buffer_constant(expected),
            },
        ]);
        let next = u32::try_from(instructions.len()).unwrap() + 1;
        instructions.push(I::Branch {
            condition: Operand::Frame(HOLDS_AT),
            if_set: next,
            if_clear: u32::MAX,
        });
    };
    check(9, 2, &mut instructions);
    check(BUFFER_PAGE * 20 + 9, 1, &mut instructions);
    check(BUFFER_PAGE * 20 + 100, 2, &mut instructions);
    check(BUFFER_PAGE * 20 + 500, 5, &mut instructions);
    check(BUFFER_PAGE * BUFFER_PAGES_WRITTEN + 9, 5, &mut instructions);
    instructions.push(report_name_at(1));
    instructions.push(I::ReturnNothing);
    let silent_end = u32::try_from(instructions.len()).unwrap() - 1;
    for instruction in &mut instructions {
        if let I::Branch { if_clear, .. } = instruction
            && *if_clear == u32::MAX
        {
            *if_clear = silent_end;
        }
    }
    buffer_body(
        name,
        constants,
        instructions,
        vec![
            passing(buffer_constant(0), Width::Word),
            passing(buffer_constant(3), Width::Double),
            passing(buffer_constant(4), Width::Word),
        ],
    )
}

fn naming_after(name: &str, length: u32, instructions: Vec<I>) -> ProgramBody {
    let instructions = instructions
        .into_iter()
        .chain([report_name_at(1), I::ReturnNothing])
        .collect();
    buffer_body(
        name,
        vec![
            u64::from(length),
            pointer_into(GLOBALS_REGION, NAME_AT),
            u64::try_from(name.len()).unwrap(),
        ],
        instructions,
        vec![
            passing(buffer_constant(0), Width::Word),
            passing(buffer_constant(1), Width::Double),
            passing(buffer_constant(2), Width::Word),
        ],
    )
}

fn naming_after_allocating_buffers_of(name: &str, length: u32, count: u32) -> ProgramBody {
    naming_after(
        name,
        length,
        (0..count).map(|_| allocating(0, BUFFER_AT)).collect(),
    )
}

fn naming_after_loading_a_word_of_its_buffer(name: &str, length: u32, offset: u32) -> ProgramBody {
    naming_after(
        name,
        length,
        vec![
            allocating(0, BUFFER_AT),
            I::MemberAddress {
                destination: ADDRESS_AT,
                base: Operand::Frame(BUFFER_AT),
                offset,
            },
            I::Load {
                width: Width::Word,
                destination: LOADED_AT,
                address: Operand::Frame(ADDRESS_AT),
            },
        ],
    )
}

fn buffer_image() -> Vec<u8> {
    let mut builder = builder_with_kinds();
    builder.set_program_rules(rules());
    for (identifier, body, mark) in [
        (
            "buffer.cbc",
            naming_when_its_buffer_reads_back_the_rewrite(BUFFER_NAME),
            BUFFER_MARK,
        ),
        (
            "many-buffers.cbc",
            naming_after_allocating_buffers_of(MANY_BUFFERS_NAME, 1, MANY_BUFFERS),
            MANY_BUFFERS_MARK,
        ),
        (
            "long-buffer.cbc",
            naming_after_allocating_buffers_of(LONG_BUFFER_NAME, LONG_BUFFER, 1),
            LONG_BUFFER_MARK,
        ),
        (
            "last-word.cbc",
            naming_after_loading_a_word_of_its_buffer(LAST_WORD_NAME, LONG_BUFFER, LONG_BUFFER - 4),
            LAST_WORD_MARK,
        ),
        (
            "past-the-end.cbc",
            naming_after_loading_a_word_of_its_buffer(
                PAST_THE_END_NAME,
                LONG_BUFFER,
                LONG_BUFFER - 3,
            ),
            PAST_THE_END_MARK,
        ),
        (
            "first-half.cbc",
            naming_after_allocating_buffers_of(FIRST_HALF_NAME, MORE_THAN_HALF_THE_BUFFERS, 1),
            FIRST_HALF_MARK,
        ),
        (
            "second-half.cbc",
            naming_after_allocating_buffers_of(SECOND_HALF_NAME, MORE_THAN_HALF_THE_BUFFERS, 1),
            SECOND_HALF_MARK,
        ),
        ("strong.cbc", naming(STRONG_NAME), STRONG_MARK),
    ] {
        let id = builder
            .add_signature_program(SignatureProgram {
                identifier: identifier.to_owned(),
                kind: ProgramKind::Logical,
                from_signed_container: true,
                triggered: true,
                proven_inert: false,
                body: Some(body),
            })
            .unwrap();
        add_trigger(&mut builder, LogicalOutcome::RunProgram(id), mark);
    }
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

#[test]
fn a_buffer_a_signature_program_allocates_holds_what_the_program_last_wrote_wherever_its_pages_are_kept()
 {
    let requirement = "A Buffer A Signature Program Allocates Holds What The Program Last Wrote, Wherever Its Pages Are Kept";
    let image = buffer_image();
    let image = Image::open(&image).unwrap();
    let file = file_holding(&[BUFFER_MARK]);

    for most_produced_bytes_held in [None, Some(16 << 20), Some(0)] {
        let settings = with_limits(&Limits {
            most_produced_bytes_held,
            ..Limits::default()
        });
        let scanned = Scanned::under(&image, &file, &settings);
        assert_eq!(
            names_reported(&scanned),
            json!([BUFFER_NAME]),
            "{requirement}: memory.produced-bytes {most_produced_bytes_held:?}: {}",
            scanned.native_line()
        );
        let report = report_under(&image, &file, &settings);
        assert!(limits_of(&report).is_empty(), "{requirement}");
    }

    let scanned = Scanned::of(&image, &file_holding(&[LAST_WORD_MARK]));
    assert_eq!(
        names_reported(&scanned),
        json!([LAST_WORD_NAME]),
        "{requirement}: the last word of the length asked for reads: {}",
        scanned.native_line()
    );
    let scanned = Scanned::of(&image, &file_holding(&[PAST_THE_END_MARK]));
    assert_eq!(
        names_reported(&scanned),
        json!([]),
        "{requirement}: a word reaching past the length asked for does not read: {}",
        scanned.native_line()
    );
    assert_eq!(
        scanned.native_line()["verdict"],
        "incomplete",
        "{requirement}: {}",
        scanned.native_line()
    );

    let halves_share = ScanSettings {
        matching: Matching::EveryMatch,
        ..with_limits(&Limits {
            most_program_buffer_bytes: BUFFERS_HALVES_SHARE,
            ..Limits::default()
        })
    };
    let halves = file_holding(&[FIRST_HALF_MARK, SECOND_HALF_MARK]);
    let report = report_under(&image, &halves, &halves_share);
    let mut reported: Vec<&str> = report
        .reported
        .iter()
        .map(|found| found.name.as_str())
        .collect();
    reported.sort_unstable();
    assert_eq!(
        reported,
        [FIRST_HALF_NAME, SECOND_HALF_NAME],
        "{requirement}: each run's buffer is gone when it ends, so two runs each holding more than half of limits.program-buffers both run"
    );
    assert!(limits_of(&report).is_empty(), "{requirement}");
}

const CALLS_ON_SETS_AND_MAPS: [TableCall; 14] = [
    TableCall::MakeNumberSet,
    TableCall::AddToNumberSet,
    TableCall::RemoveFromNumberSet,
    TableCall::NumberSetHolds,
    TableCall::NumberSetIsEmpty,
    TableCall::FinishNumberSet,
    TableCall::MakeKeyMap,
    TableCall::AddKey,
    TableCall::SetValueLastAdded,
    TableCall::RemoveKey,
    TableCall::FindKey,
    TableCall::LengthOfValueFound,
    TableCall::ValueFound,
    TableCall::FinishKeyMap,
];
const CALLS_ON_STREAMS: [StreamCall; 9] = [
    StreamCall::OpenBzip2,
    StreamCall::DecodeBzip2,
    StreamCall::CloseBzip2,
    StreamCall::OpenInflate,
    StreamCall::DecodeInflate,
    StreamCall::CloseInflate,
    StreamCall::OpenLzma,
    StreamCall::DecodeLzma,
    StreamCall::CloseLzma,
];
const CALLS_ON_PIPES: [PipeCall; 9] = [
    PipeCall::MakePipe,
    PipeCall::MakePipeOverInput,
    PipeCall::UnreadBytes,
    PipeCall::PointToUnread,
    PipeCall::BytesWereRead,
    PipeCall::RoomToWrite,
    PipeCall::PointToRoom,
    PipeCall::BytesWereWritten,
    PipeCall::FinishPipe,
];
const TABLES_NAME: &str = "Test.Program.SetsAndMaps";
const TABLES_MARK: &[u8] = b"SETS-AND-MAPS-MARK";
const NUMBERS_IN_THE_SET: u64 = 3_000;

enum TableArgument {
    Number(u64),
    Bytes(Vec<u8>),
    ThePointer,
}

enum TableStep {
    Asks(HostCall, Vec<TableArgument>, u64),
    Points(HostCall, [u64; 2]),
    Reads(u8),
    Writes(u8),
}

fn asks(call: TableCall, numbers: &[u64], answer: u64) -> TableStep {
    let given = numbers.iter().map(|number| TableArgument::Number(*number));
    TableStep::Asks(HostCall::OnSetsAndMaps(call), given.collect(), answer)
}

fn points_to_the_value(length: u64) -> TableStep {
    TableStep::Points(HostCall::OnSetsAndMaps(TableCall::ValueFound), [0, length])
}

fn gives(call: TableCall, bytes: &[u8], answer: u64) -> TableStep {
    let length = u64::try_from(bytes.len()).unwrap();
    let given = vec![
        TableArgument::Bytes(bytes.to_vec()),
        TableArgument::Number(length),
        TableArgument::Number(0),
    ];
    TableStep::Asks(HostCall::OnSetsAndMaps(call), given, answer)
}

fn held_constant(function: &mut ProgramFunction, value: u64) -> Operand {
    let constants = &mut function.constants;
    let at = constants.iter().position(|held| *held == value);
    let at = at.unwrap_or_else(|| {
        constants.push(value);
        constants.len() - 1
    });
    buffer_constant(u32::try_from(at).unwrap())
}

fn asking_a_table(
    function: &mut ProgramFunction,
    globals: &mut Vec<u8>,
    call: HostCall,
    given: &[TableArgument],
    destination: u32,
) -> I {
    let first = u32::try_from(function.arguments.len()).unwrap();
    for given in given {
        let argument = match given {
            TableArgument::Number(number) => passing(held_constant(function, *number), Width::Word),
            TableArgument::ThePointer => passing(Operand::Frame(ADDRESS_AT), Width::Double),
            TableArgument::Bytes(bytes) => {
                let at = u32::try_from(globals.len()).unwrap();
                globals.extend_from_slice(bytes);
                globals.push(0);
                let pointer = pointer_into(GLOBALS_REGION, at);
                passing(held_constant(function, pointer), Width::Double)
            }
        };
        function.arguments.push(argument);
    }
    I::Host {
        call,
        width: Width::Double,
        destination,
        arguments: ArgumentRange {
            first,
            count: u32::try_from(given.len()).unwrap(),
        },
    }
}

fn naming_when_its_tables_answer(steps: &[TableStep]) -> ProgramBody {
    let mut body = buffer_body(
        TABLES_NAME,
        vec![
            pointer_into(GLOBALS_REGION, NAME_AT),
            u64::try_from(TABLES_NAME.len()).unwrap(),
        ],
        Vec::new(),
        vec![
            passing(buffer_constant(0), Width::Double),
            passing(buffer_constant(1), Width::Word),
        ],
    );
    let globals = &mut body.globals.spans[0].bytes;
    let function = &mut body.functions[0];
    let last = u32::try_from(1 + 3 * steps.len()).unwrap();
    for step in steps {
        let (does, answered_at, width, expected) = match step {
            TableStep::Asks(call, given, answer) => (
                asking_a_table(function, globals, *call, given, LOADED_AT),
                LOADED_AT,
                Width::Word,
                *answer,
            ),
            TableStep::Points(call, given) => {
                let given = given.map(TableArgument::Number);
                let asks = asking_a_table(function, globals, *call, &given, ADDRESS_AT);
                (asks, HOLDS_AT, Width::Byte, 1)
            }
            TableStep::Reads(byte) => {
                let load = I::Load {
                    width: Width::Byte,
                    destination: LOADED_AT,
                    address: Operand::Frame(ADDRESS_AT),
                };
                (load, LOADED_AT, Width::Byte, u64::from(*byte))
            }
            TableStep::Writes(byte) => {
                let store = I::Store {
                    width: Width::Byte,
                    value: held_constant(function, u64::from(*byte)),
                    address: Operand::Frame(ADDRESS_AT),
                };
                (store, HOLDS_AT, Width::Byte, 1)
            }
        };
        let right = held_constant(function, expected);
        let next = u32::try_from(function.instructions.len()).unwrap() + 3;
        function.instructions.extend([
            does,
            I::Compare {
                comparison: Comparison::Equal,
                width,
                destination: HOLDS_AT,
                left: Operand::Frame(answered_at),
                right,
            },
            I::Branch {
                condition: Operand::Frame(HOLDS_AT),
                if_set: next,
                if_clear: last,
            },
        ]);
    }
    function
        .instructions
        .extend([report_name_at(0), I::ReturnNothing]);
    function.frame_bytes =
        BUFFER_CONSTANTS_AT + 8 * u32::try_from(function.constants.len()).unwrap();
    body.globals.length = u32::try_from(globals.len()).unwrap();
    body
}

fn image_asking_its_tables(steps: &[TableStep]) -> Vec<u8> {
    let mut builder = builder_with_kinds();
    builder.set_program_rules(rules());
    let id = builder
        .add_signature_program(SignatureProgram {
            identifier: "tables.cbc".to_owned(),
            kind: ProgramKind::Logical,
            from_signed_container: true,
            triggered: true,
            proven_inert: false,
            body: Some(naming_when_its_tables_answer(steps)),
        })
        .unwrap();
    add_trigger(&mut builder, LogicalOutcome::RunProgram(id), TABLES_MARK);
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

fn a_set_of_many_numbers(number: u64) -> Vec<TableStep> {
    let mut steps = vec![asks(TableCall::MakeNumberSet, &[], number)];
    steps.extend(
        (0..NUMBERS_IN_THE_SET).map(|held| asks(TableCall::AddToNumberSet, &[number, held], 0)),
    );
    steps
}

fn a_map_holding(value: &[u8]) -> Vec<TableStep> {
    vec![
        asks(TableCall::MakeKeyMap, &[3, 0], 0),
        gives(TableCall::AddKey, b"key", 1),
        gives(TableCall::SetValueLastAdded, value, 0),
        gives(TableCall::FindKey, b"key", 1),
        points_to_the_value(u64::try_from(value.len()).unwrap()),
        TableStep::Reads(value[0]),
    ]
}

#[test]
fn a_signature_programs_sets_and_maps_answer_from_what_it_put_in_them_wherever_they_are_kept() {
    let requirement = "A Signature Program's Sets And Maps Answer From What It Put In Them, Wherever They Are Kept";
    let file = file_holding(&[TABLES_MARK]);
    let mut steps = a_set_of_many_numbers(0);
    steps.extend([
        asks(TableCall::NumberSetHolds, &[0, NUMBERS_IN_THE_SET - 1], 1),
        asks(TableCall::NumberSetHolds, &[0, NUMBERS_IN_THE_SET], 0),
        asks(TableCall::RemoveFromNumberSet, &[0, 7], 0),
        asks(TableCall::NumberSetHolds, &[0, 7], 0),
        asks(TableCall::NumberSetIsEmpty, &[0], 0),
    ]);
    steps.extend(a_map_holding(b"value"));
    steps.extend([
        gives(TableCall::SetValueLastAdded, b"VALUE", 0),
        TableStep::Reads(b'V'),
        TableStep::Writes(b'W'),
        points_to_the_value(5),
        TableStep::Reads(b'W'),
        asks(TableCall::LengthOfValueFound, &[0], 5),
        gives(TableCall::RemoveKey, b"key", 1),
        gives(TableCall::FindKey, b"key", 0),
        asks(TableCall::FinishKeyMap, &[0], 0),
        asks(TableCall::FinishNumberSet, &[0], 0),
    ]);
    let image = image_asking_its_tables(&steps);
    let image = Image::open(&image).unwrap();
    for most_produced_bytes_held in [None, Some(16 << 20), Some(0)] {
        let settings = with_limits(&Limits {
            most_produced_bytes_held,
            ..Limits::default()
        });
        let scanned = Scanned::under(&image, &file, &settings);
        assert_eq!(
            names_reported(&scanned),
            json!([TABLES_NAME]),
            "{requirement}: memory.produced-bytes {most_produced_bytes_held:?}: {}",
            scanned.native_line()
        );
    }

    let after = |mut steps: Vec<TableStep>, then: Vec<TableStep>| {
        steps.extend(then);
        steps
    };
    let longer: &[u8] = &[b'v'; 400];
    let gone = |gone: TableStep| after(a_map_holding(b"value"), vec![gone, TableStep::Reads(b'v')]);
    for (case, steps) in [
        (
            "the value was removed",
            gone(gives(TableCall::RemoveKey, b"key", 1)),
        ),
        (
            "a longer value took its place",
            gone(gives(TableCall::SetValueLastAdded, longer, 0)),
        ),
        (
            "its map was finished",
            gone(asks(TableCall::FinishKeyMap, &[0], 0)),
        ),
        (
            "a finished set is asked for a number",
            vec![
                asks(TableCall::MakeNumberSet, &[], 0),
                asks(TableCall::MakeNumberSet, &[], 1),
                asks(TableCall::FinishNumberSet, &[0], 0),
                asks(TableCall::NumberSetHolds, &[0, 7], 0),
            ],
        ),
        (
            "a map made for a negative length is used",
            vec![
                asks(TableCall::MakeKeyMap, &[3, 0xffff_ffff], 0),
                gives(TableCall::AddKey, b"key", 1),
            ],
        ),
    ] {
        let image = image_asking_its_tables(&steps);
        let scanned = Scanned::of(&Image::open(&image).unwrap(), &file);
        let line = scanned.native_line();
        assert_eq!(names_reported(&scanned), json!([]), "{requirement}: {case}");
        assert_eq!(
            line["verdict"], "incomplete",
            "{requirement}: {case}: {line}"
        );
        let finding = &line["findings"][0];
        assert_eq!(
            (&finding["cause"], &finding["program"]),
            (&json!("program-fault"), &json!("tables.cbc")),
            "{requirement}: {case}: {line}"
        );
    }
}

fn on_pipes(call: PipeCall, numbers: &[u64], answer: u64) -> TableStep {
    let given = numbers.iter().map(|number| TableArgument::Number(*number));
    TableStep::Asks(HostCall::OnPipes(call), given.collect(), answer)
}

fn on_streams(call: StreamCall, numbers: &[u64], answer: u64) -> TableStep {
    let given = numbers.iter().map(|number| TableArgument::Number(*number));
    TableStep::Asks(HostCall::OnStreams(call), given.collect(), answer)
}

fn points(call: PipeCall, pipe: u64, length: u64) -> TableStep {
    TableStep::Points(HostCall::OnPipes(call), [pipe, length])
}

fn finds_behind_the_pointer(bytes: &[u8]) -> TableStep {
    let length = u64::try_from(bytes.len()).unwrap();
    let given = vec![
        TableArgument::ThePointer,
        TableArgument::Number(length),
        TableArgument::Bytes(bytes.to_vec()),
        TableArgument::Number(length),
    ];
    TableStep::Asks(HostCall::FindInMemory, given, 0)
}

fn names_wherever_bytes_are_kept(requirement: &str, steps: &[TableStep], file: &[u8]) {
    let image = image_asking_its_tables(steps);
    let image = Image::open(&image).unwrap();
    for most_produced_bytes_held in [None, Some(16 << 20), Some(0)] {
        let settings = with_limits(&Limits {
            most_produced_bytes_held,
            ..Limits::default()
        });
        let scanned = Scanned::under(&image, file, &settings);
        assert_eq!(
            names_reported(&scanned),
            json!([TABLES_NAME]),
            "{requirement}: memory.produced-bytes {most_produced_bytes_held:?}: {}",
            scanned.native_line()
        );
    }
}

fn assert_ends_as_a_fault(requirement: &str, steps: &[TableStep], file: &[u8], limits: &Limits) {
    let image = image_asking_its_tables(steps);
    let image = Image::open(&image).unwrap();
    let scanned = Scanned::under(&image, file, &with_limits(limits));
    let line = scanned.native_line();
    assert_eq!(names_reported(&scanned), json!([]), "{requirement}: {line}");
    assert_eq!(line["verdict"], "incomplete", "{requirement}: {line}");
    let finding = &line["findings"][0];
    assert_eq!(
        (&finding["cause"], &finding["program"]),
        (&json!("program-fault"), &json!("tables.cbc")),
        "{requirement}: {line}"
    );
}

fn a_piece_written(pipe: u64, byte: u8) -> [TableStep; 3] {
    [
        points(PipeCall::PointToRoom, pipe, 1),
        TableStep::Writes(byte),
        on_pipes(PipeCall::BytesWereWritten, &[pipe, 1], 0),
    ]
}

#[test]
fn a_signature_programs_pipes_hand_on_what_was_written_to_them_in_order() {
    let requirement = "A Signature Program's Pipes Hand On What Was Written To Them, In Order";
    let file = file_holding(&[TABLES_MARK]);
    let mark_at = u64::try_from(UNRELATED_TEXT.len()).unwrap();
    let mark_length = u64::try_from(TABLES_MARK.len()).unwrap();
    let mut steps = vec![on_pipes(PipeCall::MakePipe, &[9_000], 0)];
    steps.extend(a_piece_written(0, b'f'));
    steps.extend(a_piece_written(0, b's'));
    steps.extend([
        on_pipes(PipeCall::UnreadBytes, &[0], 2),
        points(PipeCall::PointToUnread, 0, 2),
        finds_behind_the_pointer(b"fs"),
        on_pipes(PipeCall::BytesWereRead, &[0, 1], 0),
        points(PipeCall::PointToUnread, 0, 1),
        TableStep::Reads(b's'),
        on_pipes(PipeCall::MakePipeOverInput, &[mark_at], 1),
        points(PipeCall::PointToUnread, 1, mark_length),
        finds_behind_the_pointer(TABLES_MARK),
        TableStep::Writes(b'!'),
        TableStep::Reads(b'!'),
        points(PipeCall::PointToUnread, 1, mark_length),
        finds_behind_the_pointer(TABLES_MARK),
    ]);
    names_wherever_bytes_are_kept(requirement, &steps, &file);

    let finished = |then: Vec<TableStep>| {
        let mut steps = vec![on_pipes(PipeCall::MakePipe, &[60_000], 0)];
        steps.extend(a_piece_written(0, b'f'));
        steps.push(on_pipes(PipeCall::FinishPipe, &[0], 0));
        steps.extend(then);
        steps
    };
    let still_read = finished(vec![TableStep::Reads(b'f')]);
    names_wherever_bytes_are_kept(requirement, &still_read, &file);
    let used_again = finished(vec![
        on_pipes(PipeCall::MakePipe, &[60_000], 1),
        TableStep::Reads(b'f'),
    ]);
    let room_for_one = Limits {
        most_program_buffer_bytes: 1 << 16,
        ..Limits::default()
    };
    assert_ends_as_a_fault(requirement, &used_again, &file, &room_for_one);

    let mut past_what_was_asked = vec![on_pipes(PipeCall::MakePipe, &[9_000], 0)];
    past_what_was_asked.extend(a_piece_written(0, b'f'));
    past_what_was_asked.push(finds_behind_the_pointer(b"f\0"));
    assert_ends_as_a_fault(requirement, &past_what_was_asked, &file, &Limits::default());
}

struct PackedText {
    packed: Vec<u8>,
    window: Option<u64>,
    open: StreamCall,
    decode: StreamCall,
    close: StreamCall,
    ended: u64,
    answers_when_closed: u64,
}

const NO_NUMBER: u64 = 0xffff_ffff;
const NO_WRAPPING: u64 = 0xffff_fff1;
const ANY_WRAPPING: u64 = 47;
const DECODED_LINE: &[u8] = b"a line of what the streams hold, one of many\n";

fn deflated(text: &[u8]) -> Vec<u8> {
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(text).unwrap();
    encoder.finish().unwrap()
}

fn deflated_as_zlib(text: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(text).unwrap();
    encoder.finish().unwrap()
}

fn packed_with_lzma(text: &[u8]) -> Vec<u8> {
    let mut options = lzma_rust2::LzmaOptions::with_preset(6);
    options.dict_size = 1 << 16;
    let mut writer = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &options, true).unwrap();
    writer.write_all(text).unwrap();
    let mut packed = vec![writer.props()];
    packed.extend((1u32 << 30).to_le_bytes());
    packed.extend([0xff; 8]);
    packed.extend(writer.finish().unwrap());
    packed
}

fn packed_texts(text: &[u8]) -> Vec<PackedText> {
    let inflated = |packed, window| PackedText {
        packed,
        window: Some(window),
        open: StreamCall::OpenInflate,
        decode: StreamCall::DecodeInflate,
        close: StreamCall::CloseInflate,
        ended: 1,
        answers_when_closed: NO_NUMBER,
    };
    vec![
        inflated(deflated(text), NO_WRAPPING),
        inflated(deflated_as_zlib(text), ANY_WRAPPING),
        PackedText {
            packed: packed_with_lzma(text),
            window: None,
            open: StreamCall::OpenLzma,
            decode: StreamCall::DecodeLzma,
            close: StreamCall::CloseLzma,
            ended: 2,
            answers_when_closed: 0,
        },
        PackedText {
            packed: bzip2_blocks::bzip2_of(&[text]),
            window: None,
            open: StreamCall::OpenBzip2,
            decode: StreamCall::DecodeBzip2,
            close: StreamCall::CloseBzip2,
            ended: 4,
            answers_when_closed: 0,
        },
    ]
}

fn file_ending_in_a_stream(stream: &[u8]) -> (Vec<u8>, u64) {
    let mut file = file_holding(&[TABLES_MARK, &UNRELATED_TEXT.repeat(60)]);
    let stream_at = length_of(&file);
    file.extend([stream, UNRELATED_TEXT].concat());
    (file, stream_at)
}

fn length_of(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap()
}

fn opened(text: &PackedText, number: u64) -> TableStep {
    let mut given = vec![0, 1];
    given.extend(text.window);
    on_streams(text.open, &given, number)
}

#[test]
fn a_signature_program_decodes_deflate_lzma_and_bzip2_data_from_one_pipe_into_another() {
    let requirement =
        "A Signature Program Decodes Deflate, LZMA And Bzip2 Data From One Pipe Into Another";
    let text = DECODED_LINE.repeat(3);
    let whole = length_of(&text);
    let (first, rest) = text.split_at(text.len() - 10);
    for packed in packed_texts(&text) {
        let (file, stream_at) = file_ending_in_a_stream(&packed.packed);
        let steps = [
            on_pipes(PipeCall::MakePipeOverInput, &[stream_at], 0),
            on_pipes(PipeCall::MakePipe, &[length_of(first)], 1),
            opened(&packed, 0),
            on_streams(packed.decode, &[0], 0),
            points(PipeCall::PointToUnread, 1, length_of(first)),
            finds_behind_the_pointer(first),
            on_pipes(PipeCall::BytesWereRead, &[1, length_of(first)], 0),
            on_streams(packed.decode, &[0], packed.ended),
            points(PipeCall::PointToUnread, 1, length_of(rest)),
            finds_behind_the_pointer(rest),
            on_streams(packed.close, &[0], packed.answers_when_closed),
        ];
        names_wherever_bytes_are_kept(requirement, &steps, &file);

        let steps = [
            on_pipes(PipeCall::MakePipeOverInput, &[stream_at], 0),
            on_pipes(PipeCall::MakePipe, &[1 << 14], 1),
            opened(&packed, 0),
            on_streams(packed.decode, &[0], packed.ended),
            on_pipes(PipeCall::UnreadBytes, &[1], whole),
            points(PipeCall::PointToUnread, 1, whole),
            finds_behind_the_pointer(&text),
        ];
        names_wherever_bytes_are_kept(requirement, &steps, &file);
    }
    damage_behind_a_flush_is_passed_over(requirement);
}

fn damage_behind_a_flush_is_passed_over(requirement: &str) {
    let mut stream = vec![0x07; 3];
    stream.extend([0, 0, 0, 0xff, 0xff]);
    stream.extend(deflated(DECODED_LINE));
    let (file, stream_at) = file_ending_in_a_stream(&stream);
    let length = length_of(DECODED_LINE);
    let steps = [
        on_pipes(PipeCall::MakePipeOverInput, &[stream_at], 0),
        on_pipes(PipeCall::MakePipe, &[1_000], 1),
        on_streams(StreamCall::OpenInflate, &[0, 1, NO_WRAPPING], 0),
        on_streams(StreamCall::DecodeInflate, &[0], 1),
        on_pipes(PipeCall::UnreadBytes, &[1], length),
        points(PipeCall::PointToUnread, 1, length),
        finds_behind_the_pointer(DECODED_LINE),
    ];
    names_wherever_bytes_are_kept(requirement, &steps, &file);
}

fn pipes_and_decoders_count_against_the_programs_buffers(requirement: &str) {
    for packed in packed_texts(DECODED_LINE) {
        let (file, stream_at) = file_ending_in_a_stream(&packed.packed);
        let mut steps = vec![
            on_pipes(PipeCall::MakePipeOverInput, &[stream_at], 0),
            on_pipes(PipeCall::MakePipe, &[1_000], 1),
            opened(&packed, 0),
            on_streams(packed.decode, &[0], packed.ended),
        ];
        let image = image_asking_its_tables(&steps);
        let image = Image::open(&image).unwrap();
        let within = |most_program_buffer_bytes| {
            with_limits(&Limits {
                most_program_buffer_bytes,
                ..Limits::default()
            })
        };
        let report = report_under(&image, &file, &within(1 << 14));
        assert_eq!(limits_of(&report), [Limit::ProgramBuffers], "{requirement}");
        assert_eq!(
            names_reported(&Scanned::under(&image, &file, &within(1 << 18))),
            json!([TABLES_NAME]),
            "{requirement}: a decoder holds what its data needs, not what a header tells of"
        );
        steps.push(on_pipes(PipeCall::MakePipe, &[1 << 18], 2));
        let image = image_asking_its_tables(&steps);
        let image = Image::open(&image).unwrap();
        let report = report_under(&image, &file, &within(1 << 18));
        assert_eq!(
            limits_of(&report),
            [Limit::ProgramBuffers],
            "{requirement}: a pipe counts with the decoder beside it"
        );
    }
}

fn sets_and_maps_count_against_the_programs_buffers(requirement: &str) {
    let file = file_holding(&[TABLES_MARK]);
    let within = |most_program_buffer_bytes: u64| {
        with_limits(&Limits {
            most_program_buffer_bytes,
            ..Limits::default()
        })
    };
    let one = image_asking_its_tables(&a_set_of_many_numbers(0));
    let one = Image::open(&one).unwrap();
    let report = report_under(&one, &file, &within(1 << 15));
    assert_eq!(limits_of(&report), [Limit::ProgramBuffers], "{requirement}");
    assert_eq!(
        names_reported(&Scanned::under(&one, &file, &within(1 << 17))),
        json!([TABLES_NAME]),
        "{requirement}: the numbers of one set"
    );
    let mut in_turn = Vec::new();
    for _ in 0..3 {
        in_turn.extend(a_set_of_many_numbers(0));
        in_turn.push(asks(TableCall::FinishNumberSet, &[0], 0));
    }
    let in_turn = image_asking_its_tables(&in_turn);
    let in_turn = Image::open(&in_turn).unwrap();
    assert_eq!(
        names_reported(&Scanned::under(&in_turn, &file, &within(1 << 17))),
        json!([TABLES_NAME]),
        "{requirement}: the next set uses what a finished one held"
    );
}

#[test]
fn limits_program_buffers_bounds_the_buffers_signature_programs_hold_in_one_scan() {
    let requirement =
        "limits.program-buffers Bounds The Buffers Signature Programs Hold In One Scan";
    let image = buffer_image();
    let image = Image::open(&image).unwrap();
    assert_eq!(
        Limits::default().most_program_buffer_bytes,
        128 << 20,
        "{requirement}: its default"
    );
    let below_many_pages = Limits {
        most_program_buffer_bytes: u64::from((MANY_BUFFERS - 1) * BUFFER_PAGE),
        ..Limits::default()
    };

    let report = report_under(
        &image,
        &file_holding(&[MANY_BUFFERS_MARK, STRONG_MARK]),
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..with_limits(&below_many_pages)
        },
    );
    assert_eq!(limits_of(&report), [Limit::ProgramBuffers], "{requirement}");
    let reported: Vec<&str> = report
        .reported
        .iter()
        .map(|found| found.name.as_str())
        .collect();
    assert_eq!(
        reported,
        [STRONG_NAME],
        "{requirement}: the scan carries on"
    );
    let scanned = Scanned::under(
        &image,
        &file_holding(&[MANY_BUFFERS_MARK]),
        &with_limits(&below_many_pages),
    );
    assert_eq!(
        scanned.native_line()["verdict"],
        "incomplete",
        "{requirement}: {}",
        scanned.native_line()
    );
    let roomy = with_limits(&Limits {
        most_program_buffer_bytes: u64::from(MANY_BUFFERS * BUFFER_PAGE),
        ..Limits::default()
    });
    let scanned = Scanned::under(&image, &file_holding(&[MANY_BUFFERS_MARK]), &roomy);
    assert_eq!(
        names_reported(&scanned),
        json!([MANY_BUFFERS_NAME]),
        "{requirement}: {}",
        scanned.native_line()
    );

    let file = file_holding(&[LONG_BUFFER_MARK]);
    let shorter_than_the_buffer = ScanSettings {
        alert_on_limits: true,
        ..with_limits(&Limits {
            largest_file: Some(u64::from(LONG_BUFFER) - 1),
            ..Limits::default()
        })
    };
    let report = report_under(&image, &file, &shorter_than_the_buffer);
    assert_eq!(limits_of(&report), [Limit::LargestFile], "{requirement}");
    let scanned = Scanned::under(&image, &file, &shorter_than_the_buffer);
    assert_eq!(
        scanned.native_line()["verdict"],
        "incomplete",
        "{requirement}"
    );
    assert_eq!(
        names_reported(&scanned),
        json!([]),
        "{requirement}: the run reports nothing"
    );
    let scanned = Scanned::of(&image, &file);
    assert_eq!(
        names_reported(&scanned),
        json!([LONG_BUFFER_NAME]),
        "{requirement}: {}",
        scanned.native_line()
    );

    sets_and_maps_count_against_the_programs_buffers(requirement);
    pipes_and_decoders_count_against_the_programs_buffers(requirement);
    for (given, accepted) in [("unbounded", false), ("64KiB", true)] {
        let given = GivenSettings {
            settings_file: None,
            environment: Vec::new(),
            command_line: vec![("limits.program-buffers".to_owned(), given.to_owned())],
        };
        assert_eq!(
            EffectiveSettings::from_given(&given).is_ok(),
            accepted,
            "{requirement}: it takes no unbounded"
        );
    }
}

const PE_FACTS_NAME: &str = "Test.Program.ExecutableFacts";
const NO_FACTS_NAME: &str = "Test.Program.NoExecutableFacts";
const PE_FACTS_MARK: &[u8] = b"PE-FACTS-PROGRAM-MARK";
const ELF_FACTS_NAME: &str = "Test.Program.ElfFacts";
const ELF_FACTS_MARK: &[u8] = b"ELF-FACTS-PROGRAM-MARK";
const MACH_O_FACTS_NAME: &str = "Test.Program.MachOFacts";
const MACH_O_FACTS_MARK: &[u8] = b"MACH-O-FACTS-PROGRAM-MARK";
const NO_FACTS_MARK: &[u8] = b"NO-FACTS-PROGRAM-MARK";
const EXECUTABLE_FACTS_REGION: i32 = 4;
const RECORD_AT: u32 = 64;
const FACTS_CONSTANTS_AT: u32 = 128;
const CALL_ANSWER_AT: u32 = 0;
const FACT_LOADED_AT: u32 = 8;
const FACT_HOLDS_AT: u32 = 16;
const A_FAILED_CALL: u64 = 0xffff_ffff;

enum FactCheck {
    Executable {
        offset: u32,
        width: Width,
        expected: u64,
    },
    Section {
        number: u64,
        answer: u64,
    },
    RecordField {
        offset: u32,
        expected: u64,
    },
    Instruction {
        position: u64,
        answer: u64,
    },
}

#[allow(clippy::too_many_lines)]
fn naming_when_its_executable_facts_are(name: &str, checks: &[FactCheck]) -> ProgramBody {
    let mut constants = vec![
        pointer_into(GLOBALS_REGION, NAME_AT),
        u64::try_from(name.len()).unwrap(),
    ];
    let mut arguments = vec![
        passing(Operand::Frame(FACTS_CONSTANTS_AT), Width::Double),
        passing(Operand::Frame(FACTS_CONSTANTS_AT + 8), Width::Word),
    ];
    let mut instructions = Vec::new();
    let constant = |value: u64, constants: &mut Vec<u64>| {
        constants.push(value);
        Operand::Frame(FACTS_CONSTANTS_AT + 8 * u32::try_from(constants.len() - 1).unwrap())
    };
    for check in checks {
        let (loaded, width, expected) = match *check {
            FactCheck::Executable {
                offset,
                width,
                expected,
            } => {
                let address = constant(
                    pointer_into(EXECUTABLE_FACTS_REGION, offset),
                    &mut constants,
                );
                instructions.push(I::Load {
                    width,
                    destination: FACT_LOADED_AT,
                    address,
                });
                (Operand::Frame(FACT_LOADED_AT), width, expected)
            }
            FactCheck::Section { number, answer } => {
                let number = constant(number, &mut constants);
                let first = u32::try_from(arguments.len()).unwrap();
                arguments.push(passing(Operand::FrameAddress(RECORD_AT), Width::Double));
                arguments.push(passing(number, Width::Word));
                instructions.push(I::Host {
                    call: HostCall::ExecutableSection,
                    width: Width::Word,
                    destination: CALL_ANSWER_AT,
                    arguments: ArgumentRange { first, count: 2 },
                });
                (Operand::Frame(CALL_ANSWER_AT), Width::Word, answer)
            }
            FactCheck::Instruction { position, answer } => {
                let position = constant(position, &mut constants);
                let from_the_start = constant(0, &mut constants);
                let first = u32::try_from(arguments.len()).unwrap();
                arguments.push(passing(position, Width::Word));
                arguments.push(passing(from_the_start, Width::Word));
                arguments.push(passing(Operand::FrameAddress(RECORD_AT), Width::Double));
                arguments.push(passing(from_the_start, Width::Word));
                instructions.push(I::Host {
                    call: HostCall::SeekObject,
                    width: Width::Word,
                    destination: CALL_ANSWER_AT,
                    arguments: ArgumentRange { first, count: 2 },
                });
                instructions.push(I::Host {
                    call: HostCall::DecodeInstruction,
                    width: Width::Word,
                    destination: CALL_ANSWER_AT,
                    arguments: ArgumentRange {
                        first: first + 2,
                        count: 2,
                    },
                });
                (Operand::Frame(CALL_ANSWER_AT), Width::Word, answer)
            }
            FactCheck::RecordField { offset, expected } => {
                instructions.push(I::Load {
                    width: Width::Word,
                    destination: FACT_LOADED_AT,
                    address: Operand::FrameAddress(RECORD_AT + offset),
                });
                (Operand::Frame(FACT_LOADED_AT), Width::Word, expected)
            }
        };
        let expected = constant(expected, &mut constants);
        instructions.push(I::Compare {
            comparison: Comparison::Equal,
            width,
            destination: FACT_HOLDS_AT,
            left: loaded,
            right: expected,
        });
        let next = u32::try_from(instructions.len()).unwrap() + 1;
        instructions.push(I::Branch {
            condition: Operand::Frame(FACT_HOLDS_AT),
            if_set: next,
            if_clear: u32::MAX,
        });
    }
    instructions.push(report_name_at(0));
    instructions.push(I::ReturnNothing);
    let silent_end = u32::try_from(instructions.len()).unwrap() - 1;
    for instruction in &mut instructions {
        if let I::Branch { if_clear, .. } = instruction
            && *if_clear == u32::MAX
        {
            *if_clear = silent_end;
        }
    }
    let frame_bytes = FACTS_CONSTANTS_AT + 8 * u32::try_from(constants.len()).unwrap();
    ProgramBody {
        globals: globals_holding_a_name(name),
        functions: vec![ProgramFunction {
            frame_bytes,
            constants_at: FACTS_CONSTANTS_AT,
            constants,
            instructions,
            arguments,
        }],
    }
}

fn rules_with_executable_facts() -> ProgramRules {
    let fact = |fact, offset, width| FactField {
        fact,
        offset,
        width,
        count: 1,
        absent: 0,
    };
    let mut rules = rules();
    rules.facts.push(FactRegion {
        number: EXECUTABLE_FACTS_REGION,
        bytes: 648,
        fields: vec![
            fact(Fact::ExecutableHeaderOffset, 0, Width::Word),
            fact(Fact::ExecutableEntryPoint, 4, Width::Word),
            fact(Fact::ExecutableSectionCount, 8, Width::Half),
            fact(Fact::ExecutableHeaderBytes, 644, Width::Word),
        ],
    });
    rules.section_record = SectionRecord {
        bytes: 36,
        fields: [
            Fact::SectionVirtualAddress,
            Fact::SectionVirtualSize,
            Fact::SectionStart,
            Fact::SectionLength,
            Fact::SectionCharacteristics,
            Fact::SectionDeclaredVirtualAddress,
            Fact::SectionDeclaredVirtualSize,
            Fact::SectionDeclaredStart,
            Fact::SectionDeclaredLength,
        ]
        .into_iter()
        .zip((0u32..).step_by(4))
        .map(|(field, offset)| fact(field, offset, Width::Word))
        .collect(),
    };
    rules
}

fn facts_and_sections(
    entry_point: u64,
    section_count: u64,
    sections: &[[u64; 9]],
) -> Vec<FactCheck> {
    let mut checks = vec![
        FactCheck::Executable {
            offset: 0,
            width: Width::Word,
            expected: 0,
        },
        FactCheck::Executable {
            offset: 4,
            width: Width::Word,
            expected: entry_point,
        },
        FactCheck::Executable {
            offset: 8,
            width: Width::Half,
            expected: section_count,
        },
        FactCheck::Executable {
            offset: 644,
            width: Width::Word,
            expected: 0,
        },
    ];
    for (number, fields) in sections.iter().enumerate() {
        checks.push(FactCheck::Section {
            number: u64::try_from(number).unwrap(),
            answer: 0,
        });
        for (field, expected) in (0u32..).step_by(4).zip(fields) {
            checks.push(FactCheck::RecordField {
                offset: field,
                expected: *expected,
            });
        }
    }
    checks.push(FactCheck::Section {
        number: u64::try_from(sections.len()).unwrap(),
        answer: A_FAILED_CALL,
    });
    checks
}

fn elf_fact_checks() -> Vec<FactCheck> {
    facts_and_sections(
        0x100,
        2,
        &[[0; 9], [0x0804_8200, 0, 0x200, 0x80, 0, 0, 0, 0, 0]],
    )
}

fn mach_o_fact_checks() -> Vec<FactCheck> {
    facts_and_sections(0x210, 1, &[[0x1000, 0x123, 0x200, 0x130, 0, 0, 0, 0, 0]])
}

fn a_failed_section_answer_leaving_the_record_as_it_was() -> [FactCheck; 3] {
    [
        FactCheck::Section {
            number: 2,
            answer: A_FAILED_CALL,
        },
        FactCheck::RecordField {
            offset: 0,
            expected: 0x2000,
        },
        FactCheck::RecordField {
            offset: 16,
            expected: 0xc000_0040,
        },
    ]
}

fn executable_fact_checks() -> (Vec<FactCheck>, Vec<FactCheck>) {
    let word = Width::Word;
    let on_a_windows_executable: Vec<FactCheck> = [
        FactCheck::Executable {
            offset: 0,
            width: word,
            expected: 0,
        },
        FactCheck::Executable {
            offset: 4,
            width: word,
            expected: 0x410,
        },
        FactCheck::Executable {
            offset: 8,
            width: Width::Half,
            expected: 2,
        },
        FactCheck::Executable {
            offset: 644,
            width: word,
            expected: 0x1000,
        },
        FactCheck::Section {
            number: 2,
            answer: A_FAILED_CALL,
        },
        FactCheck::Section {
            number: 0,
            answer: 0,
        },
        FactCheck::RecordField {
            offset: 0,
            expected: 0x1000,
        },
        FactCheck::RecordField {
            offset: 4,
            expected: 0x1000,
        },
        FactCheck::RecordField {
            offset: 8,
            expected: 0x400,
        },
        FactCheck::RecordField {
            offset: 12,
            expected: 0x600,
        },
        FactCheck::RecordField {
            offset: 16,
            expected: 0x6000_0020,
        },
        FactCheck::RecordField {
            offset: 20,
            expected: 0x1000,
        },
        FactCheck::RecordField {
            offset: 24,
            expected: 0x234,
        },
        FactCheck::RecordField {
            offset: 28,
            expected: 0x400,
        },
        FactCheck::RecordField {
            offset: 32,
            expected: 0x500,
        },
        FactCheck::Section {
            number: 1,
            answer: 0,
        },
        FactCheck::RecordField {
            offset: 16,
            expected: 0xc000_0040,
        },
    ]
    .into_iter()
    .chain(a_failed_section_answer_leaving_the_record_as_it_was())
    .collect();
    let elsewhere = vec![
        FactCheck::Executable {
            offset: 4,
            width: word,
            expected: 0,
        },
        FactCheck::Executable {
            offset: 8,
            width: Width::Half,
            expected: 0,
        },
        FactCheck::Executable {
            offset: 644,
            width: word,
            expected: 0,
        },
        FactCheck::Section {
            number: 0,
            answer: A_FAILED_CALL,
        },
    ];
    (on_a_windows_executable, elsewhere)
}

fn matched_by_its_bytes(format_name: &str, executable: bool) -> KindDescription {
    KindDescription {
        format_name: format_name.to_owned(),
        groups: vec![GENERIC],
        recognition: RecognitionRank::default(),
        own_bytes: OwnBytes::Matched {
            as_kind: None,
            recognising_types: false,
        },
        matched_again_as: None,
        found_in_full_scan_retypes: Vec::new(),
        found_at_an_offset: None,
        executable,
    }
}

fn describe_executable_kinds(builder: &mut ImageBuilder) {
    for (magic, kind, format_name) in [
        (
            &b"MZ"[..],
            ObjectKind::WindowsExecutable,
            "WindowsExecutable",
        ),
        (&b"\x7fELF"[..], ObjectKind::Elf, "Elf"),
        (&b"\xce\xfa\xed\xfe"[..], ObjectKind::MachO, "MachO"),
    ] {
        builder.add_type_magic(MagicTable::Files, 0, magic, kind);
        builder.describe_object_kind(kind, matched_by_its_bytes(format_name, true));
    }
}

fn executable_facts_image() -> Vec<u8> {
    let mut builder = builder_with_kinds();
    describe_executable_kinds(&mut builder);
    builder.set_program_rules(rules_with_executable_facts());
    let (on_a_windows_executable, elsewhere) = executable_fact_checks();
    for (identifier, body, mark) in [
        (
            "elf-facts.cbc",
            naming_when_its_executable_facts_are(ELF_FACTS_NAME, &elf_fact_checks()),
            ELF_FACTS_MARK,
        ),
        (
            "mach-o-facts.cbc",
            naming_when_its_executable_facts_are(MACH_O_FACTS_NAME, &mach_o_fact_checks()),
            MACH_O_FACTS_MARK,
        ),
        (
            "pe-facts.cbc",
            naming_when_its_executable_facts_are(PE_FACTS_NAME, &on_a_windows_executable),
            PE_FACTS_MARK,
        ),
        (
            "no-facts.cbc",
            naming_when_its_executable_facts_are(NO_FACTS_NAME, &elsewhere),
            NO_FACTS_MARK,
        ),
    ] {
        let id = builder
            .add_signature_program(SignatureProgram {
                identifier: identifier.to_owned(),
                kind: ProgramKind::Logical,
                from_signed_container: true,
                triggered: true,
                proven_inert: false,
                body: Some(body),
            })
            .unwrap();
        add_trigger(&mut builder, LogicalOutcome::RunProgram(id), mark);
    }
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

fn windows_executable_holding(marks: &[&[u8]], sections: u16) -> Vec<u8> {
    let mut file = vec![0u8; 0xc00];
    let put = |file: &mut Vec<u8>, at: usize, bytes: &[u8]| {
        file[at..at + bytes.len()].copy_from_slice(bytes);
    };
    put(&mut file, 0, b"MZ");
    put(&mut file, 0x3c, &0x40u32.to_le_bytes());
    put(&mut file, 0x40, b"PE\0\0");
    put(&mut file, 0x44, &0x14cu16.to_le_bytes());
    put(&mut file, 0x46, &sections.to_le_bytes());
    put(&mut file, 0x54, &0xe0u16.to_le_bytes());
    put(&mut file, 0x56, &0x0102u16.to_le_bytes());
    let optional = 0x58;
    put(&mut file, optional, &0x10bu16.to_le_bytes());
    put(&mut file, optional + 16, &0x1010u32.to_le_bytes());
    put(&mut file, optional + 28, &0x40_0000u32.to_le_bytes());
    put(&mut file, optional + 32, &0x1000u32.to_le_bytes());
    put(&mut file, optional + 36, &0x200u32.to_le_bytes());
    put(&mut file, optional + 56, &0x3000u32.to_le_bytes());
    put(&mut file, optional + 60, &0x200u32.to_le_bytes());
    put(&mut file, optional + 92, &16u32.to_le_bytes());
    let table = optional + 0xe0;
    for (index, (address, size, raw, raw_size, characteristics)) in [
        (0x1000u32, 0x234u32, 0x400u32, 0x500u32, 0x6000_0020u32),
        (0x2000, 0x100, 0xa00, 0x200, 0xc000_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let at = table + 40 * index;
        put(&mut file, at, b".sect\0\0\0");
        for (offset, value) in [
            (8, size),
            (12, address),
            (16, raw_size),
            (20, raw),
            (36, characteristics),
        ] {
            put(&mut file, at + offset, &value.to_le_bytes());
        }
    }
    let mut at = 0x300;
    for mark in marks {
        put(&mut file, at, mark);
        at += mark.len() + 1;
    }
    file
}

fn put_at(file: &mut [u8], at: usize, bytes: &[u8]) {
    file[at..at + bytes.len()].copy_from_slice(bytes);
}

fn marked(mut file: Vec<u8>, marks: &[&[u8]]) -> Vec<u8> {
    let mut at = 0x300;
    for mark in marks {
        put_at(&mut file, at, mark);
        at += mark.len() + 1;
    }
    file
}

fn elf_holding(marks: &[&[u8]]) -> Vec<u8> {
    let mut file = vec![0u8; 0xc00];
    put_at(&mut file, 0, b"\x7fELF\x01\x01\x01");
    put_at(&mut file, 24, &0x0804_8100u32.to_le_bytes());
    put_at(&mut file, 28, &0x34u32.to_le_bytes());
    put_at(&mut file, 32, &0x100u32.to_le_bytes());
    put_at(&mut file, 42, &32u16.to_le_bytes());
    put_at(&mut file, 44, &1u16.to_le_bytes());
    put_at(&mut file, 46, &40u16.to_le_bytes());
    put_at(&mut file, 48, &2u16.to_le_bytes());
    put_at(&mut file, 0x34 + 8, &0x0804_8000u32.to_le_bytes());
    put_at(&mut file, 0x34 + 20, &0x1000u32.to_le_bytes());
    let section = 0x100 + 40;
    put_at(&mut file, section + 12, &0x0804_8200u32.to_le_bytes());
    put_at(&mut file, section + 16, &0x200u32.to_le_bytes());
    put_at(&mut file, section + 20, &0x80u32.to_le_bytes());
    marked(file, marks)
}

fn mach_o_holding(marks: &[&[u8]]) -> Vec<u8> {
    let mut file = vec![0u8; 0xc00];
    put_at(&mut file, 0, &[0xce, 0xfa, 0xed, 0xfe]);
    put_at(&mut file, 4, &18u32.to_le_bytes());
    put_at(&mut file, 16, &2u32.to_le_bytes());
    put_at(&mut file, 28, &1u32.to_le_bytes());
    put_at(&mut file, 32, &(56u32 + 68).to_le_bytes());
    put_at(&mut file, 36 + 40, &1u32.to_le_bytes());
    let section = 36 + 48;
    put_at(&mut file, section + 32, &0x1000u32.to_le_bytes());
    put_at(&mut file, section + 36, &0x123u32.to_le_bytes());
    put_at(&mut file, section + 40, &0x200u32.to_le_bytes());
    put_at(&mut file, section + 44, &4u32.to_le_bytes());
    let thread = section + 68;
    put_at(&mut file, thread, &5u32.to_le_bytes());
    put_at(&mut file, thread + 4, &176u32.to_le_bytes());
    put_at(&mut file, thread + 16, &0x1010u32.to_le_bytes());
    marked(file, marks)
}

#[test]
fn a_signature_program_reads_an_executables_entry_point_section_count_header_size_and_sections() {
    let requirement = "A Signature Program Reads An Executable's Entry Point, Section Count, Header Size And Sections";
    let image = executable_facts_image();
    let image = Image::open(&image).unwrap();

    let scanned = Scanned::of(&image, &windows_executable_holding(&[PE_FACTS_MARK], 2));
    assert_eq!(
        names_reported(&scanned),
        json!([PE_FACTS_NAME]),
        "{requirement}: {}",
        scanned.native_line()
    );

    for (file, name) in [
        (elf_holding(&[ELF_FACTS_MARK]), ELF_FACTS_NAME),
        (mach_o_holding(&[MACH_O_FACTS_MARK]), MACH_O_FACTS_NAME),
    ] {
        let scanned = Scanned::of(&image, &file);
        assert_eq!(
            names_reported(&scanned),
            json!([name]),
            "{requirement}: {}",
            scanned.native_line()
        );
    }

    for elsewhere in [
        file_holding(&[NO_FACTS_MARK]),
        windows_executable_holding(&[NO_FACTS_MARK], 0),
        elf_holding(&[NO_FACTS_MARK])
            .into_iter()
            .enumerate()
            .map(|(at, byte)| if at == 46 { 0 } else { byte })
            .collect(),
    ] {
        let scanned = Scanned::of(&image, &elsewhere);
        assert_eq!(
            names_reported(&scanned),
            json!([NO_FACTS_NAME]),
            "{requirement}: {}",
            scanned.native_line()
        );
    }
}

const EXECUTABLE_START: &[u8] = b"MZ";
const DECODED_NAME: &str = "Test.Program.Instructions";
const DECODED_MARK: &[u8] = b"INSTRUCTIONS-PROGRAM-MARK";
const PUSH_A_REGISTER_WITH_WORD_OPERANDS: &[u8] = &[0x66, 0x55];
const JUMP_BACK_FIVE: &[u8] = &[0xe9, 0xfb, 0xff, 0xff, 0xff];
const LOAD_FROM_AN_ADDRESS: &[u8] = &[0x64, 0x8b, 0x44, 0x8b, 0xf0];
const NO_INSTRUCTION: &[u8] = &[0x0f, 0x0f];
const JUMP_CUT_SHORT: &[u8] = &[0xe9, 0x00];

fn a_program_naming_what_it_decodes(code_at: u64, length: u64) -> ProgramBody {
    let field = |offset, expected| FactCheck::RecordField { offset, expected };
    let operation = |operation: X86Operation| u64::from(form().number_of(operation).unwrap());
    let checks = [
        FactCheck::Instruction {
            position: code_at,
            answer: code_at + 2,
        },
        field(0, operation(X86Operation::Push) + 0x1_0000),
        field(4, 0x000d_0363),
        FactCheck::Instruction {
            position: code_at + 2,
            answer: code_at + 7,
        },
        field(0, operation(X86Operation::Jmp)),
        field(4, 0xfb02_0263),
        field(8, 0xffff_ffff),
        FactCheck::Instruction {
            position: code_at + 7,
            answer: code_at + 12,
        },
        field(0, operation(X86Operation::Mov)),
        field(4, 0x0000_031c),
        field(15, 0x0301_0204),
        field(19, 0xfff0_0004),
        FactCheck::Instruction {
            position: code_at + 12,
            answer: A_FAILED_CALL,
        },
        FactCheck::Instruction {
            position: length - 2,
            answer: A_FAILED_CALL,
        },
        FactCheck::Instruction {
            position: length,
            answer: A_FAILED_CALL,
        },
    ];
    naming_when_its_executable_facts_are(DECODED_NAME, &checks)
}

#[test]
fn a_signature_program_decodes_the_x86_instruction_at_its_position_in_the_object() {
    let requirement =
        "A Signature Program Decodes The x86 Instruction At Its Position In The Object";
    let code = [
        EXECUTABLE_START,
        PUSH_A_REGISTER_WITH_WORD_OPERANDS,
        JUMP_BACK_FIVE,
        LOAD_FROM_AN_ADDRESS,
        NO_INSTRUCTION,
        DECODED_MARK,
        JUMP_CUT_SHORT,
    ]
    .concat();
    let mut builder = builder_with_kinds();
    describe_executable_kinds(&mut builder);
    builder.set_program_rules(rules());
    let id = builder
        .add_signature_program(SignatureProgram {
            identifier: "instructions.cbc".to_owned(),
            kind: ProgramKind::Logical,
            from_signed_container: true,
            triggered: true,
            proven_inert: false,
            body: Some(a_program_naming_what_it_decodes(
                u64::try_from(EXECUTABLE_START.len()).unwrap(),
                u64::try_from(code.len()).unwrap(),
            )),
        })
        .unwrap();
    add_trigger(&mut builder, LogicalOutcome::RunProgram(id), DECODED_MARK);
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();

    let scanned = Scanned::of(&image, &code);
    assert_eq!(
        names_reported(&scanned),
        json!([DECODED_NAME]),
        "{requirement}: {}",
        scanned.native_line()
    );
    let mut another_register = code;
    another_register[EXECUTABLE_START.len() + 1] = 0x56;
    let scanned = Scanned::of(&image, &another_register);
    assert_eq!(
        names_reported(&scanned),
        json!([]),
        "{requirement}: {}",
        scanned.native_line()
    );
    assert_eq!(scanned.verdict, Verdict::NothingFound, "{requirement}");
}

const FIRST_HOOK_NAME: &str = "Test.Program.FirstHook";
const LAST_HOOK_NAME: &str = "Test.Program.LastHook";
const HOOKED_MARK: &[u8] = b"HOOKED-PROGRAM-MARK";
const STOPPING_MARK: &[u8] = b"STOPPING-PROGRAM-MARK";
const STOPPING_PROGRAM: &str = "stopping.cbc";
const STOPPING_LAST_MARK: &[u8] = b"STOPPING-AT-THE-SECOND-POINT-MARK";
const NAMING_MARK: &[u8] = b"NAMING-AT-BOTH-POINTS-MARK";
const NAMING_AND_STOPPING_MARK: &[u8] = b"NAMING-AND-ASKING-TO-STOP-MARK";
const FIRST_HOOK_PROGRAM: &str = "naming-first.cbc";
const LAST_HOOK_PROGRAM: &str = "naming-last.cbc";
const RESULT_THAT_STOPS: u32 = 0x5709;
const TRIGGER_OFFSET_AT: u32 = 648;
const WIDE_OPTIONAL_HEADER: u16 = 0x20b;
const NEW_HEADER_AT: usize = 0x40;

fn rules_with_the_facts_of_a_hook_point() -> ProgramRules {
    let mut rules = rules_with_executable_facts();
    let region = rules.facts.last_mut().unwrap();
    region.bytes = TRIGGER_OFFSET_AT + 4;
    region.fields.extend(
        [
            (Fact::ExecutableFileHeader, 12, 6, 0),
            (Fact::ExecutableOptionalHeader, 36, 24, 0),
            (Fact::ExecutableDataDirectories, 504, 32, 0),
            (Fact::ExecutableNewHeaderAt, 632, 1, 0),
            (Fact::ExecutableOverlayStart, 636, 1, 0),
            (Fact::ExecutableOverlayLength, 640, 1, 0),
            (Fact::SubsignatureFirstOffset, TRIGGER_OFFSET_AT, 1, 0x7e),
        ]
        .map(|(fact, offset, count, absent)| FactField {
            fact,
            offset,
            width: Width::Word,
            count,
            absent,
        }),
    );
    rules.hooks.result_that_stops = Some(RESULT_THAT_STOPS);
    rules
}

fn facts_at_a_hook_point() -> Vec<FactCheck> {
    let word = |offset, expected| FactCheck::Executable {
        offset,
        width: Width::Word,
        expected,
    };
    vec![
        word(4, 0x410),
        word(8, 2),
        word(12, u64::from(u32::from_le_bytes(*b"PE\0\0"))),
        word(36 + 16, 0x1010),
        word(504 + 8, 0),
        word(504 + 16, 0x2000),
        word(504 + 20, 0x80),
        word(632, 0x40),
        word(636, 0xc00),
        word(640, 0x10),
        word(644, 0x1000),
        word(TRIGGER_OFFSET_AT, 0),
        FactCheck::Section {
            number: 1,
            answer: 0,
        },
        FactCheck::RecordField {
            offset: 0,
            expected: 0x2000,
        },
    ]
}

fn stopping() -> ProgramBody {
    body(
        no_globals(),
        vec![u64::from(RESULT_THAT_STOPS)],
        vec![I::Return {
            width: Width::Word,
            value: frame_constant(0),
        }],
        Vec::new(),
    )
}

fn hook_program(identifier: &str, kind: ProgramKind, body: ProgramBody) -> SignatureProgram {
    SignatureProgram {
        identifier: identifier.to_owned(),
        kind,
        from_signed_container: true,
        triggered: true,
        proven_inert: false,
        body: Some(body),
    }
}

fn naming_and_asking_to_stop(name: &str) -> ProgramBody {
    let mut stopping = naming(name);
    let function = &mut stopping.functions[0];
    function.constants.push(u64::from(RESULT_THAT_STOPS));
    function.frame_bytes += 8;
    function.instructions[1] = I::Return {
        width: Width::Word,
        value: frame_constant(2),
    };
    stopping
}

fn image_naming_at_each_hook_point(from_signed_container: bool) -> Vec<u8> {
    let mut builder = builder_with_kinds();
    builder.set_engine_features(&[EngineFeature::UnpackFsg, EngineFeature::UnpackMew]);
    describe_executable_kinds(&mut builder);
    builder.set_program_rules(rules_with_the_facts_of_a_hook_point());
    for (identifier, kind, body, mark) in [
        (
            FIRST_HOOK_PROGRAM,
            ProgramKind::EveryExecutable,
            naming(FIRST_HOOK_NAME),
            NAMING_MARK,
        ),
        (
            "naming-and-stopping.cbc",
            ProgramKind::EveryExecutable,
            naming_and_asking_to_stop(FIRST_HOOK_NAME),
            NAMING_AND_STOPPING_MARK,
        ),
        (
            LAST_HOOK_PROGRAM,
            ProgramKind::ExecutableUnpacker,
            naming(LAST_HOOK_NAME),
            NAMING_MARK,
        ),
        (
            "last-hook-after-a-stop.cbc",
            ProgramKind::ExecutableUnpacker,
            naming(LAST_HOOK_NAME),
            NAMING_AND_STOPPING_MARK,
        ),
        (
            "stopping-last.cbc",
            ProgramKind::ExecutableUnpacker,
            stopping(),
            STOPPING_LAST_MARK,
        ),
    ] {
        let id = builder
            .add_signature_program(SignatureProgram {
                from_signed_container,
                ..hook_program(identifier, kind, body)
            })
            .unwrap();
        add_trigger(&mut builder, LogicalOutcome::HookTriggered(id), mark);
    }
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

fn the_second_hook_point_is_reached_only_when_nothing_was_unpacked(requirement: &str) {
    let image = image_naming_at_each_hook_point(true);
    let image = Image::open(&image).unwrap();
    let mut packed = Fsg20::of(fsg_packed::stream(&fsg_packed::marked_text())).bytes();
    packed.extend_from_slice(NAMING_MARK);
    let mut not_packed = packed.clone();
    not_packed[0x460] = 0x90;
    let mut mew_packed = Mew::of(&[(0, &mew_packed::marked_text())]).bytes();
    let its_jump_to_the_loader = mew_packed.iter().rposition(|byte| *byte == 0xe9).unwrap();
    mew_packed.extend_from_slice(NAMING_MARK);
    let mut not_mew_packed = mew_packed.clone();
    not_mew_packed[its_jump_to_the_loader] = 0x90;
    for (case, file, names) in [
        ("unpacked", &packed, json!([FIRST_HOOK_NAME])),
        (
            "not packed",
            &not_packed,
            json!([FIRST_HOOK_NAME, LAST_HOOK_NAME]),
        ),
        (
            "the first unpacker tried unpacks",
            &mew_packed,
            json!([FIRST_HOOK_NAME]),
        ),
        (
            "the first unpacker tried does not know",
            &not_mew_packed,
            json!([FIRST_HOOK_NAME, LAST_HOOK_NAME]),
        ),
    ] {
        assert_eq!(
            names_reported(&Scanned::under(&image, file, &every_match())),
            names,
            "{requirement}: an executable {case}"
        );
    }
}

fn a_stop_after_a_name_at_the_same_hook_point_is_not_heeded(requirement: &str) {
    let named = || naming(FIRST_HOOK_NAME);
    let failing = || naming_then_dividing_by_zero(FAILING_NAME);
    for (case, first, names) in [
        (
            "a name, then a stop",
            vec![named(), stopping()],
            json!([FIRST_HOOK_NAME, LAST_HOOK_NAME]),
        ),
        (
            "a name, a run without one, then a stop",
            vec![named(), silent(), stopping()],
            json!([FIRST_HOOK_NAME, LAST_HOOK_NAME]),
        ),
        (
            "a name left by a failed run, reported, then a stop",
            vec![failing(), silent(), stopping()],
            json!([FAILING_NAME, LAST_HOOK_NAME]),
        ),
        (
            "a name left by a failed run, then two stops",
            vec![failing(), stopping(), stopping()],
            json!([FAILING_NAME, LAST_HOOK_NAME]),
        ),
        (
            "a stop, then a name",
            vec![stopping(), named()],
            json!([FIRST_HOOK_NAME]),
        ),
        (
            "a stop, a name, then a stop",
            vec![stopping(), named(), stopping()],
            json!([FIRST_HOOK_NAME]),
        ),
        (
            "a stop, then a name left by a failed run",
            vec![stopping(), failing()],
            json!([]),
        ),
    ] {
        let mut builder = builder_with_kinds();
        describe_executable_kinds(&mut builder);
        builder.set_program_rules(rules_with_the_facts_of_a_hook_point());
        for (number, body) in first.into_iter().enumerate() {
            builder
                .add_signature_program(SignatureProgram {
                    triggered: false,
                    ..hook_program(&format!("{number}.cbc"), ProgramKind::EveryExecutable, body)
                })
                .unwrap();
        }
        builder
            .add_signature_program(SignatureProgram {
                triggered: false,
                ..hook_program(
                    "last.cbc",
                    ProgramKind::ExecutableUnpacker,
                    naming(LAST_HOOK_NAME),
                )
            })
            .unwrap();
        let image = builder.finish().unwrap();
        let scanned = Scanned::under(
            &Image::open(&image).unwrap(),
            &hooked_executable(&[]),
            &every_match(),
        );
        assert_eq!(
            names_reported(&scanned),
            names,
            "{requirement}: at the first hook point {case}: {}",
            scanned.native_line()
        );
    }
}

fn a_stop_at_the_second_hook_point_leaves_nothing_out(requirement: &str) {
    let image = image_naming_at_each_hook_point(true);
    let image = Image::open(&image).unwrap();
    let scanned = Scanned::of(&image, &hooked_executable(&[STOPPING_LAST_MARK]));
    let line = scanned.native_line();
    assert_eq!(
        scanned.verdict,
        Verdict::NothingFound,
        "{requirement}: a program at the second that asks for the reading to end: {line}"
    );
    assert_eq!(line["findings"], json!([]), "{requirement}: {line}");
}

fn a_trigger_matched_in_a_view_of_the_executable_runs_its_program(requirement: &str) {
    let mut builder = builder_with_kinds();
    describe_executable_kinds(&mut builder);
    describe_an_executable_holding_a_web_page(&mut builder);
    builder.set_program_rules(rules_with_the_facts_of_a_hook_point());
    let id = builder
        .add_signature_program(hook_program(
            FIRST_HOOK_PROGRAM,
            ProgramKind::EveryExecutable,
            naming(FIRST_HOOK_NAME),
        ))
        .unwrap();
    add_trigger(
        &mut builder,
        LogicalOutcome::HookTriggered(id),
        VIEW_HOOK_MARK,
    );
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    let image = builder.finish().unwrap();
    let image = Image::open(&image).unwrap();
    let page = web_page_holding(TEXT_ONLY_ITS_VIEW_HOLDS_THE_MARK_OF);
    let file = hooked_executable(&[&page]);
    assert!(
        !file
            .windows(VIEW_HOOK_MARK.len())
            .any(|window| window == VIEW_HOOK_MARK)
    );
    let scanned = Scanned::of(&image, &file);
    assert_eq!(
        names_reported(&scanned),
        json!([FIRST_HOOK_NAME]),
        "{requirement}: a trigger matched only in a view of the executable: {}",
        scanned.native_line()
    );
}

fn describe_an_executable_holding_a_web_page(builder: &mut ImageBuilder) {
    for (kind, recognising_types, executable, retypes) in [
        (ObjectKind::WindowsExecutable, true, true, Vec::new()),
        (
            ObjectKind::Html,
            false,
            false,
            vec![ObjectKind::WindowsExecutable],
        ),
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![GENERIC],
                recognition: RecognitionRank {
                    priority: 2,
                    ..RecognitionRank::default()
                },
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: retypes,
                found_at_an_offset: None,
                executable,
            },
        );
    }
}

fn a_stop_beside_a_name_is_not_heeded(requirement: &str) {
    let image = image_naming_at_each_hook_point(true);
    let image = Image::open(&image).unwrap();
    let scanned = Scanned::under(
        &image,
        &hooked_executable(&[NAMING_AND_STOPPING_MARK]),
        &every_match(),
    );
    assert_eq!(
        names_reported(&scanned),
        json!([FIRST_HOOK_NAME, LAST_HOOK_NAME]),
        "{requirement}: a program that names a detection and asks for the reading to end: {}",
        scanned.native_line()
    );
    assert_eq!(
        scanned.native_line()["findings"],
        json!([]),
        "{requirement}"
    );
}

fn programs_switched_off_do_not_run_at_a_hook_point(requirement: &str) {
    let hooked = hooked_executable(&[NAMING_MARK]);
    for (case, signed, settings, setting) in [
        (
            "every program off",
            true,
            programs_off(),
            "matching.programs",
        ),
        (
            "unsigned programs off",
            false,
            ScanSettings::default(),
            "matching.unsigned-programs",
        ),
    ] {
        let image = image_naming_at_each_hook_point(signed);
        let image = Image::open(&image).unwrap();
        let scanned = Scanned::under(&image, &hooked, &settings);
        assert_eq!(
            scanned.verdict,
            Verdict::NotWhollyScanned,
            "{requirement}: {case}: {}",
            scanned.native_line()
        );
        assert_eq!(
            scanned.native_line()["findings"],
            json!([
                skipped(FIRST_HOOK_PROGRAM, setting),
                skipped(LAST_HOOK_PROGRAM, setting),
            ]),
            "{requirement}: {case}"
        );
    }
    let without_a_trigger = |signed| {
        let mut builder = builder_with_kinds();
        describe_executable_kinds(&mut builder);
        builder.set_program_rules(rules_with_the_facts_of_a_hook_point());
        builder
            .add_signature_program(SignatureProgram {
                from_signed_container: signed,
                triggered: false,
                ..hook_program(
                    FIRST_HOOK_PROGRAM,
                    ProgramKind::EveryExecutable,
                    naming(FIRST_HOOK_NAME),
                )
            })
            .unwrap();
        builder.finish().unwrap()
    };
    for (signed, settings, setting) in [
        (true, programs_off(), Some("matching.programs")),
        (
            false,
            ScanSettings::default(),
            Some("matching.unsigned-programs"),
        ),
        (true, ScanSettings::default(), None),
    ] {
        let image = without_a_trigger(signed);
        let image = Image::open(&image).unwrap();
        let scanned = Scanned::under(&image, &hooked, &settings);
        match setting {
            Some(setting) => {
                assert_named_alone(
                    &scanned,
                    FIRST_HOOK_PROGRAM,
                    setting,
                    requirement,
                    "a program with no trigger",
                );
            }
            None => assert_eq!(
                names_reported(&scanned),
                json!([FIRST_HOOK_NAME]),
                "{requirement}: a program with no trigger that is on"
            ),
        }
    }
    let image = image_naming_at_each_hook_point(false);
    let image = Image::open(&image).unwrap();
    let unsigned_on = ScanSettings {
        unsigned_programs: UnsignedPrograms::Run,
        ..every_match()
    };
    assert_eq!(
        names_reported(&Scanned::under(&image, &hooked, &unsigned_on)),
        json!([FIRST_HOOK_NAME, LAST_HOOK_NAME]),
        "{requirement}: unsigned programs on"
    );
}

fn hook_point_image() -> Vec<u8> {
    let mut builder = builder_with_kinds();
    describe_executable_kinds(&mut builder);
    builder.set_program_rules(rules_with_the_facts_of_a_hook_point());
    let naming_by_its_facts =
        |name| naming_when_its_executable_facts_are(name, &facts_at_a_hook_point());
    for (identifier, kind, body, mark) in [
        (
            STOPPING_PROGRAM,
            ProgramKind::EveryExecutable,
            stopping(),
            STOPPING_MARK,
        ),
        (
            "last-hook.cbc",
            ProgramKind::ExecutableUnpacker,
            naming_by_its_facts(LAST_HOOK_NAME),
            HOOKED_MARK,
        ),
        (
            "first-hook.cbc",
            ProgramKind::EveryExecutable,
            naming_by_its_facts(FIRST_HOOK_NAME),
            HOOKED_MARK,
        ),
    ] {
        let id = builder
            .add_signature_program(hook_program(identifier, kind, body))
            .unwrap();
        add_trigger(&mut builder, LogicalOutcome::HookTriggered(id), mark);
    }
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

fn hooked_executable(marks: &[&[u8]]) -> Vec<u8> {
    let mut file = windows_executable_holding(marks, 2);
    file.resize(0xc10, 0);
    let directories = NEW_HEADER_AT + 24 + 96;
    put_at(&mut file, directories + 16, &0x2000u32.to_le_bytes());
    put_at(&mut file, directories + 20, &0x80u32.to_le_bytes());
    file
}

#[test]
fn the_programs_of_a_windows_executables_two_hook_points_run_there_and_see_its_headers() {
    let requirement =
        "The Programs Of A Windows Executable's Two Hook Points Run There And See Its Headers";
    let image = hook_point_image();
    let image = Image::open(&image).unwrap();
    let every_match = ScanSettings {
        matching: Matching::EveryMatch,
        ..ScanSettings::default()
    };

    let hooked = hooked_executable(&[HOOKED_MARK]);
    let scanned = Scanned::under(&image, &hooked, &every_match);
    assert_eq!(
        names_reported(&scanned),
        json!([FIRST_HOOK_NAME, LAST_HOOK_NAME]),
        "{requirement}: the hook point before unpacking comes first: {}",
        scanned.native_line()
    );
    assert_eq!(
        names_reported(&Scanned::of(&image, &hooked)),
        json!([FIRST_HOOK_NAME]),
        "{requirement}: a detection at the first ends the scan"
    );

    let mut wide = hooked.clone();
    put_at(
        &mut wide,
        NEW_HEADER_AT + 24,
        &WIDE_OPTIONAL_HEADER.to_le_bytes(),
    );
    let mut without_headers = hooked.clone();
    put_at(&mut without_headers, NEW_HEADER_AT, b"XE");
    for (case, file) in [
        ("a 64-bit executable", wide),
        ("headers that do not parse", without_headers),
        ("a text holding the trigger", file_holding(&[HOOKED_MARK])),
        ("no trigger", hooked_executable(&[])),
    ] {
        let scanned = Scanned::under(&image, &file, &every_match);
        assert_eq!(
            scanned.verdict,
            Verdict::NothingFound,
            "{requirement}: {case}: {}",
            scanned.native_line()
        );
        assert_eq!(
            scanned.native_line()["findings"],
            json!([]),
            "{requirement}: {case}"
        );
    }

    let scanned = Scanned::under(
        &image,
        &hooked_executable(&[HOOKED_MARK, STOPPING_MARK]),
        &every_match,
    );
    assert_eq!(
        names_reported(&scanned),
        json!([FIRST_HOOK_NAME]),
        "{requirement}: every program of the first hook point runs, and none after: {}",
        scanned.native_line()
    );
    let scanned = Scanned::of(&image, &hooked_executable(&[STOPPING_MARK]));
    assert_eq!(scanned.verdict, Verdict::NotWhollyScanned, "{requirement}");
    assert_eq!(
        scanned.native_line()["findings"],
        json!([{
            "kind": "not-scanned",
            "what": "signature-program",
            "program": STOPPING_PROGRAM,
            "cause": "program-stop",
        }]),
        "{requirement}: a program that ends the walk is named"
    );

    let naming = image_naming_at_each_hook_point(true);
    let naming = Image::open(&naming).unwrap();
    let narrow = hooked_executable(&[NAMING_MARK]);
    let mut wide = narrow.clone();
    put_at(
        &mut wide,
        NEW_HEADER_AT + 24,
        &WIDE_OPTIONAL_HEADER.to_le_bytes(),
    );
    for (case, file, names) in [
        ("32-bit", narrow, json!([FIRST_HOOK_NAME, LAST_HOOK_NAME])),
        ("64-bit", wide, json!([])),
    ] {
        assert_eq!(
            names_reported(&Scanned::under(&naming, &file, &every_match)),
            names,
            "{requirement}: programs that name whatever they run on, in a {case} executable"
        );
    }
    the_second_hook_point_is_reached_only_when_nothing_was_unpacked(requirement);
    a_stop_beside_a_name_is_not_heeded(requirement);
    a_stop_after_a_name_at_the_same_hook_point_is_not_heeded(requirement);
    a_stop_at_the_second_hook_point_leaves_nothing_out(requirement);
    a_trigger_matched_in_a_view_of_the_executable_runs_its_program(requirement);
    programs_switched_off_do_not_run_at_a_hook_point(requirement);
}

const SEARCHES: u64 = 200;
const SEARCHING_MARK: &[u8] = b"SEARCHES-AGAIN-AND-AGAIN-MARK";

fn searching_its_object_again_and_again() -> ProgramBody {
    let host = |call, first| I::Host {
        call,
        width: Width::Word,
        destination: 8,
        arguments: ArgumentRange { first, count: 2 },
    };
    body(
        globals_holding_a_name("words no object holds"),
        vec![0, 0, pointer_into(GLOBALS_REGION, NAME_AT), 21, 1, SEARCHES],
        vec![
            host(HostCall::SeekObject, 0),
            host(HostCall::FindInObject, 2),
            I::Arithmetic {
                operation: Arithmetic::Add,
                width: Width::Word,
                destination: 0,
                left: Operand::Frame(0),
                right: frame_constant(4),
            },
            I::Compare {
                comparison: Comparison::Equal,
                width: Width::Word,
                destination: 12,
                left: Operand::Frame(0),
                right: frame_constant(5),
            },
            I::Branch {
                condition: Operand::Frame(12),
                if_set: 5,
                if_clear: 0,
            },
            I::ReturnNothing,
        ],
        vec![
            passing(frame_constant(0), Width::Word),
            passing(frame_constant(1), Width::Word),
            passing(frame_constant(2), Width::Double),
            passing(frame_constant(3), Width::Word),
        ],
    )
}

fn searching_image() -> Vec<u8> {
    let mut builder = builder_with_kinds();
    builder.set_program_rules(rules());
    for identifier in ["searches.cbc", "searches-too.cbc"] {
        let id = builder
            .add_signature_program(hook_program(
                identifier,
                ProgramKind::Logical,
                searching_its_object_again_and_again(),
            ))
            .unwrap();
        add_trigger(&mut builder, LogicalOutcome::RunProgram(id), SEARCHING_MARK);
    }
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

struct FirstReadsCounted<'o> {
    bytes: &'o [u8],
    read: std::cell::Cell<u64>,
}

impl ObjectBytes for FirstReadsCounted<'_> {
    fn length(&self) -> u64 {
        self.bytes.length()
    }

    fn read_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.read
            .set(self.read.get() + u64::try_from(into.len()).unwrap());
        self.bytes.read_at(offset, into)
    }

    fn read_again_at(&self, offset: u64, into: &mut [u8]) -> Result<(), InputError> {
        self.bytes.read_at(offset, into)
    }
}

#[test]
fn a_signature_program_reads_each_part_of_its_object_from_the_file_once() {
    let requirement = "A Signature Program Reads Each Part Of Its Object From The File Once";
    let image = searching_image();
    let image = Image::open(&image).unwrap();
    let mut file = file_holding(&[SEARCHING_MARK]);
    file.resize(50_000, b' ');
    let bytes_first_read = |settings: &ScanSettings<'_>| {
        let counted = FirstReadsCounted {
            bytes: &file,
            read: std::cell::Cell::new(0),
        };
        let report = scan(&image, &counted, settings, &mut Unobserved);
        assert!(limits_of(&report).is_empty(), "{requirement}");
        (counted.read.get(), report.work_spent)
    };
    let (read, work) = bytes_first_read(&ScanSettings::default());
    let (read_without, work_without) = bytes_first_read(&programs_off());
    assert!(
        work - work_without > 2 * 2 * SEARCHES * (file.length() / 93),
        "{requirement}: the programs search the object {SEARCHES} times each"
    );
    assert_eq!(
        read - read_without,
        file.length(),
        "{requirement}: two programs that search all of it {SEARCHES} times"
    );
}

const WRITTEN_NAME: &str = "Test.Written";
const HANDED_BACK_NAME: &str = "Test.Program.HandedBack";
const WRITES_MARK: &[u8] = b"WRITES-AND-ENDS-MARK";
const FAILS_MARK: &[u8] = b"WRITES-AND-FAILS-MARK";
const HANDS_BACK_MARK: &[u8] = b"HANDS-BACK-MARK";
const NESTS_MARK: &[u8] = b"WRITES-WHAT-TRIGGERS-IT-MARK";
const WRITTEN_PART: &[u8] = b"content a program wrote, SEEN-ONLY-WHOLE";
const TOO_DEEP: u32 = 23;

fn writing(content: &[u8], then: Vec<I>, more_constants: &[u64]) -> ProgramBody {
    let mut bytes = vec![0u8; usize::try_from(NAME_AT).unwrap()];
    bytes.extend_from_slice(HANDED_BACK_NAME.as_bytes());
    bytes.push(0);
    let content_at = u32::try_from(bytes.len()).unwrap();
    bytes.extend_from_slice(content);
    let first_half = content.len() / 2;
    let mut constants = vec![
        pointer_into(GLOBALS_REGION, NAME_AT),
        u64::try_from(HANDED_BACK_NAME.len()).unwrap(),
        pointer_into(GLOBALS_REGION, content_at),
        u64::try_from(first_half).unwrap(),
        pointer_into(
            GLOBALS_REGION,
            content_at + u32::try_from(first_half).unwrap(),
        ),
        u64::try_from(content.len() - first_half).unwrap(),
        0,
    ];
    constants.extend_from_slice(more_constants);
    let host = |call, first, count| I::Host {
        call,
        width: Width::Word,
        destination: 8,
        arguments: ArgumentRange { first, count },
    };
    let mut instructions = vec![
        host(HostCall::WriteContent, 2, 2),
        host(HostCall::WriteContent, 4, 2),
    ];
    instructions.extend(then);
    body(
        ProgramGlobals {
            length: u32::try_from(bytes.len()).unwrap(),
            spans: vec![GlobalSpan { offset: 0, bytes }],
        },
        constants,
        instructions,
        vec![
            passing(frame_constant(0), Width::Double),
            passing(frame_constant(1), Width::Word),
            passing(frame_constant(2), Width::Double),
            passing(frame_constant(3), Width::Word),
            passing(frame_constant(4), Width::Double),
            passing(frame_constant(5), Width::Word),
            passing(frame_constant(6), Width::Word),
        ],
    )
}

fn handing_back_and_naming_when_answered(answer_constant: u32) -> Vec<I> {
    vec![
        I::Host {
            call: HostCall::HandBackContent,
            width: Width::Word,
            destination: 8,
            arguments: ArgumentRange { first: 6, count: 1 },
        },
        I::Compare {
            comparison: Comparison::Equal,
            width: Width::Word,
            destination: 12,
            left: Operand::Frame(8),
            right: frame_constant(answer_constant),
        },
        I::Branch {
            condition: Operand::Frame(12),
            if_set: 5,
            if_clear: 6,
        },
        report_name_at(0),
        I::ReturnNothing,
    ]
}

const HOLDING_STATE_MARK: &[u8] = b"WRITES-WHAT-TRIGGERS-IT-HOLDING-STATE-MARK";
const STATE_OF_ONE_RUN: u32 = 50_000;
const WRITES_MUCH_MARK: &[u8] = b"WRITES-MORE-THAN-A-LIMIT-ADMITS-MARK";
const CONTENT_PAST_THE_LIMIT: usize = 20_000;

fn holding_state(mut program: ProgramBody, bytes: u32) -> ProgramBody {
    program.globals.length = bytes;
    program
}

fn naming_when_its_write_is_refused() -> ProgramBody {
    writing(
        &vec![b'w'; CONTENT_PAST_THE_LIMIT],
        vec![
            I::Compare {
                comparison: Comparison::Equal,
                width: Width::Word,
                destination: 12,
                left: Operand::Frame(8),
                right: frame_constant(7),
            },
            I::Branch {
                condition: Operand::Frame(12),
                if_set: 4,
                if_clear: 5,
            },
            report_name_at(0),
            I::ReturnNothing,
        ],
        &[A_FAILED_CALL],
    )
}

fn a_nested_runs_state_counts_with_those_waiting_for_it(image: &Image<'_>, requirement: &str) {
    let file = file_holding(&[HOLDING_STATE_MARK]);
    let limits_with_state = |bytes: u64| {
        limits_of(&report_under(
            image,
            &file,
            &with_limits(&Limits {
                largest_program_state: Some(bytes),
                ..Limits::default()
            }),
        ))
    };
    let of_one_run = u64::from(STATE_OF_ONE_RUN);
    assert!(
        limits_with_state(of_one_run + of_one_run / 2).contains(&Limit::ProgramState),
        "{requirement}: a run within it, and one it wrote the content of, together past it"
    );
    assert!(
        !limits_with_state(of_one_run * 100).contains(&Limit::ProgramState),
        "{requirement}: every nested run together within it"
    );
}

fn a_write_past_a_limit_is_refused_and_one_within_it_is_paid_for(
    image: &Image<'_>,
    requirement: &str,
) {
    let file = file_holding(&[WRITES_MUCH_MARK]);
    let past_it = with_limits(&Limits {
        largest_file: Some(u64::try_from(CONTENT_PAST_THE_LIMIT).unwrap() - 1),
        ..Limits::default()
    });
    let scanned = Scanned::under(image, &file, &past_it);
    assert_eq!(
        names_reported(&scanned),
        json!([HANDED_BACK_NAME]),
        "{requirement}: a write that would pass a limit is answered as refused: {}",
        scanned.native_line()
    );
    let within_it = Scanned::of(image, &file);
    assert_eq!(names_reported(&within_it), json!([]), "{requirement}");

    let work_of = |mark: &[u8]| {
        report_under(image, &file_holding(&[mark]), &ScanSettings::default()).work_spent
    };
    let content = u64::try_from(CONTENT_PAST_THE_LIMIT).unwrap();
    assert!(
        work_of(WRITES_MUCH_MARK) - work_of(WRITES_MARK) > content / 256 + content / 1024,
        "{requirement}: what is written and scanned is charged by its length"
    );
}

fn writing_programs_image() -> Vec<u8> {
    let mut builder = builder_with_kinds();
    let mut rules = rules();
    rules.hooks.hand_back_answers.too_deep = TOO_DEEP;
    builder.set_program_rules(rules);
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exact(WRITTEN_PART),
            outcome: PatternOutcome::Detection {
                name: WRITTEN_NAME,
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    let failing = vec![I::Arithmetic {
        operation: Arithmetic::UnsignedDivide,
        width: Width::Word,
        destination: 0,
        left: frame_constant(1),
        right: frame_constant(6),
    }];
    let what_triggers_it = file_holding(&[NESTS_MARK]);
    for (identifier, body, mark) in [
        (
            "writes.cbc",
            writing(WRITTEN_PART, vec![I::ReturnNothing], &[]),
            WRITES_MARK,
        ),
        ("fails.cbc", writing(WRITTEN_PART, failing, &[]), FAILS_MARK),
        (
            "hands-back.cbc",
            writing(
                b"harmless words",
                handing_back_and_naming_when_answered(6),
                &[],
            ),
            HANDS_BACK_MARK,
        ),
        (
            "nests.cbc",
            writing(
                &what_triggers_it,
                handing_back_and_naming_when_answered(7),
                &[u64::from(TOO_DEEP)],
            ),
            NESTS_MARK,
        ),
        (
            "nests-holding-state.cbc",
            holding_state(
                writing(
                    &file_holding(&[HOLDING_STATE_MARK]),
                    vec![
                        I::Host {
                            call: HostCall::HandBackContent,
                            width: Width::Word,
                            destination: 8,
                            arguments: ArgumentRange { first: 6, count: 1 },
                        },
                        I::ReturnNothing,
                    ],
                    &[],
                ),
                STATE_OF_ONE_RUN,
            ),
            HOLDING_STATE_MARK,
        ),
        (
            "writes-much.cbc",
            naming_when_its_write_is_refused(),
            WRITES_MUCH_MARK,
        ),
    ] {
        let id = builder
            .add_signature_program(hook_program(identifier, ProgramKind::Logical, body))
            .unwrap();
        add_trigger(&mut builder, LogicalOutcome::RunProgram(id), mark);
    }
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

#[test]
fn what_a_signature_program_writes_is_scanned_as_an_object_inside_its_own() {
    let requirement = "What A Signature Program Writes Is Scanned As An Object Inside Its Own";
    let image = writing_programs_image();
    let image = Image::open(&image).unwrap();
    for (case, mark, names) in [
        ("a run that ends", WRITES_MARK, json!([WRITTEN_NAME])),
        ("a run that fails", FAILS_MARK, json!([WRITTEN_NAME])),
        (
            "a run that hands it back and goes on",
            HANDS_BACK_MARK,
            json!([HANDED_BACK_NAME]),
        ),
        (
            "a run that starts itself again until the scan goes no deeper",
            NESTS_MARK,
            json!([HANDED_BACK_NAME]),
        ),
    ] {
        let file = file_holding(&[mark]);
        assert!(
            !file
                .windows(WRITTEN_PART.len())
                .any(|part| part == WRITTEN_PART)
        );
        let scanned = Scanned::of(&image, &file);
        assert_eq!(
            names_reported(&scanned),
            names,
            "{requirement}: {case}: {}",
            scanned.native_line()
        );
    }
    let file = file_holding(&[WRITES_MARK]);
    let length = u64::try_from(file.len()).unwrap();
    assert!(file.len() > WRITTEN_PART.len());
    let mut settings = ScanSettings::default();
    settings.limits.largest_scan = Some(length + 10);
    let scanned = Scanned::under(&image, &file, &settings);
    assert_eq!(names_reported(&scanned), json!([]), "{requirement}");
    assert_eq!(
        scanned.verdict,
        Verdict::NotWhollyScanned,
        "{requirement}: what it wrote counts against the scan's limits: {}",
        scanned.native_line()
    );
    assert!(
        scanned.native_line()["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["limit"] == "scan-size"),
        "{requirement}: {}",
        scanned.native_line()
    );
    a_write_past_a_limit_is_refused_and_one_within_it_is_paid_for(&image, requirement);
}

const RUNNING_NAME: &str = "Test.Program.ToldItsSettings";
const ASKING_MARK: &[u8] = b"ASKS-HOW-ITS-OBJECT-CAME-TO-BE-MARK";
const FOUND_BEYOND_THE_REFERENCE_MARK: &[u8] = b"FOUND-BEYOND-THE-REFERENCE-MARK";
const AS_GIVEN: &str = "Test.Origin.AsGiven";
const FOUND_INSIDE_ANOTHER: &str = "Test.Origin.FoundInsideAnother";
const UNPACKED: &str = "Test.Origin.Unpacked";

fn naming_when_answered(call: HostCall, answer: u32, name: &str) -> ProgramBody {
    body(
        globals_holding_a_name(name),
        vec![
            pointer_into(GLOBALS_REGION, NAME_AT),
            u64::try_from(name.len()).unwrap(),
            u64::from(answer),
        ],
        vec![
            I::Host {
                call,
                width: Width::Word,
                destination: 8,
                arguments: ArgumentRange { first: 0, count: 0 },
            },
            I::Compare {
                comparison: Comparison::Equal,
                width: Width::Word,
                destination: 12,
                left: Operand::Frame(8),
                right: frame_constant(2),
            },
            I::Branch {
                condition: Operand::Frame(12),
                if_set: 3,
                if_clear: 4,
            },
            report_name_at(0),
            I::ReturnNothing,
        ],
        vec![
            passing(frame_constant(0), Width::Double),
            passing(frame_constant(1), Width::Word),
        ],
    )
}

fn describe_found_inside(
    builder: &mut ImageBuilder,
    kind: ObjectKind,
    found_by: FoundBy,
    hosts: Hosts,
) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups: vec![GENERIC],
            recognition: RecognitionRank {
                priority: if found_by == FoundBy::DebarAlone {
                    4
                } else {
                    3
                },
                found_by,
                left_for_the_full_scan: found_by == FoundBy::DebarAlone,
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: kind == ObjectKind::WindowsExecutable,
            },
            matched_again_as: None,
            found_in_full_scan_retypes: Vec::new(),
            found_at_an_offset: Some(FoundAtAnOffset::Embedded {
                object: EmbeddedObject {
                    scanned_as: if found_by == FoundBy::DebarAlone {
                        ObjectKind::BinaryData
                    } else {
                        kind
                    },
                    starts_before_the_match: 0,
                    recorded: OffsetsRecorded::UpToTheTypingRulesCount,
                    held_starts: HeldStarts::InTheOrderHeld,
                },
                hosts,
            }),
            executable: kind == ObjectKind::WindowsExecutable,
        },
    );
}

fn image_asking_how_an_object_came_to_be() -> Vec<u8> {
    let mut builder = builder_with_kinds();
    describe_executable_kinds(&mut builder);
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: Some(RECOGNITION),
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 8,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
    });
    builder.set_engine_features(&[EngineFeature::UnpackFsg, EngineFeature::ArchiveZip]);
    describe_found_inside(
        &mut builder,
        ObjectKind::WindowsExecutable,
        FoundBy::TheReference,
        Hosts::OnlyIn(vec![ObjectKind::WindowsExecutable]),
    );
    describe_found_inside(
        &mut builder,
        ObjectKind::Rar5SelfExtracting,
        FoundBy::DebarAlone,
        Hosts::Any,
    );
    builder.add_type_magic(MagicTable::Files, 0, b"PK\x03\x04", ObjectKind::Zip);
    builder.describe_object_kind(ObjectKind::Zip, matched_by_its_bytes("Zip", false));
    for (mark, found) in [
        (WINDOWS_EXECUTABLE_MAGIC, ObjectKind::WindowsExecutable),
        (
            FOUND_BEYOND_THE_REFERENCE_MARK,
            ObjectKind::Rar5SelfExtracting,
        ),
    ] {
        builder
            .add_pattern_signature(&PatternSignature {
                group: RECOGNITION,
                category: Category::Malware,
                placement: Placement::Anywhere,
                report_rank: 0,
                pattern: &exact(mark),
                outcome: PatternOutcome::TypeFound(TypeFinding {
                    found,
                    required: None,
                }),
            })
            .unwrap();
    }
    let mut rules = rules();
    rules.hooks.host_answers.origins = OriginAnswers {
        as_given: 0,
        found_inside_another: 1,
        unpacked: 2,
    };
    rules.hooks.content_kinds = ContentKinds {
        by_ascending_number: vec![(ELF_NUMBER, ContentScannedAs::Given(ObjectKind::Elf))],
        last_number: ELF_NUMBER,
    };
    builder.set_program_rules(rules);
    add_programs_asking_and_writing(&mut builder);
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

fn add_programs_asking_and_writing(builder: &mut ImageBuilder) {
    for (name, answer) in [(AS_GIVEN, 0), (FOUND_INSIDE_ANOTHER, 1), (UNPACKED, 2)] {
        let id = builder
            .add_signature_program(hook_program(
                &format!("{name}.cbc"),
                ProgramKind::Logical,
                naming_when_answered(HostCall::DescribeOrigin, answer, name),
            ))
            .unwrap();
        add_trigger(builder, LogicalOutcome::RunProgram(id), ASKING_MARK);
        let id = builder
            .add_signature_program(hook_program(
                &format!("{name}.Elf.cbc"),
                ProgramKind::ElfUnpacker,
                naming_when_answered(HostCall::DescribeOrigin, answer, name),
            ))
            .unwrap();
        add_trigger(builder, LogicalOutcome::HookTriggered(id), AFTER_HOOK_MARK);
    }
    let writes_as_a_kind = builder
        .add_signature_program(hook_program(
            "writes-as-a-kind.cbc",
            ProgramKind::Logical,
            asking_then_naming_when_answered(
                TYPED_NAME,
                &file_holding(&[AFTER_HOOK_MARK]),
                &[Asked::Write, Asked::ScanAs(ELF_NUMBER), Asked::HandBack],
                u32::MAX,
            ),
        ))
        .unwrap();
    add_trigger(
        builder,
        LogicalOutcome::RunProgram(writes_as_a_kind),
        TYPED_MARK,
    );
    let writes = builder
        .add_signature_program(hook_program(
            "writes.cbc",
            ProgramKind::Logical,
            writing(ASKING_MARK, vec![I::ReturnNothing], &[]),
        ))
        .unwrap();
    add_trigger(builder, LogicalOutcome::RunProgram(writes), WRITES_MARK);
}

fn after(host: Vec<u8>, inside: &[u8]) -> Vec<u8> {
    let mut file = host;
    file.extend_from_slice(inside);
    file
}

fn zip_file_holding_nothing() -> Vec<u8> {
    let name = b"nothing";
    let name_length = u16::try_from(name.len()).unwrap().to_le_bytes();
    let member = [&[20, 0][..], &[0; 20], &name_length, &[0; 2]].concat();
    let entry = [b"PK\x03\x04", member.as_slice(), name].concat();
    let listed = [
        b"PK\x01\x02\x14\x00",
        member.as_slice(),
        &[0; 14],
        name.as_slice(),
    ]
    .concat();
    let end = [
        b"PK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x00".as_slice(),
        &u32::try_from(listed.len()).unwrap().to_le_bytes(),
        &u32::try_from(entry.len()).unwrap().to_le_bytes(),
        &[0; 2],
    ]
    .concat();
    [entry, listed, end].concat()
}

fn packed(content: &[u8]) -> Vec<u8> {
    let mut packed = Fsg20::of(fsg_packed::stream(content));
    packed.first_memory = 0x8000;
    packed.bytes()
}

#[test]
fn a_signature_program_is_told_whether_its_object_was_given_found_inside_another_or_unpacked() {
    let requirement = "A Signature Program Is Told Whether Its Object Was Given, Found Inside Another Or Unpacked";
    let image = image_asking_how_an_object_came_to_be();
    let image = Image::open(&image).unwrap();
    let executable = || windows_executable_holding(&[], 2);
    let asking = windows_executable_holding(&[ASKING_MARK], 2);
    let writing_one = windows_executable_holding(&[WRITES_MARK], 2);
    let holds_more = after(
        FOUND_BEYOND_THE_REFERENCE_MARK.to_vec(),
        &file_holding(&[ASKING_MARK]),
    );
    for (case, file, names) in [
        ("a file", asking.clone(), vec![AS_GIVEN]),
        (
            "an executable inside another, and the one around it",
            after(executable(), &asking),
            vec![AS_GIVEN, FOUND_INSIDE_ANOTHER],
        ),
        (
            "what a program in an executable inside another wrote",
            after(executable(), &writing_one),
            vec![AS_GIVEN, FOUND_INSIDE_ANOTHER],
        ),
        (
            "content only Debar finds, in a file",
            holds_more.clone(),
            vec![AS_GIVEN],
        ),
        (
            "an executable only Debar finds, behind the end of a ZIP file",
            after(zip_file_holding_nothing(), &asking),
            vec![AS_GIVEN],
        ),
        (
            "what is unpacked from an executable behind the end of a ZIP file",
            after(zip_file_holding_nothing(), &packed(ASKING_MARK)),
            vec![UNPACKED],
        ),
        (
            "content only Debar finds, which waits, in an unpacked executable",
            packed(&holds_more),
            vec![UNPACKED],
        ),
        ("what was unpacked", packed(ASKING_MARK), vec![UNPACKED]),
        (
            "what a program in an unpacked executable wrote",
            packed(WRITES_MARK),
            vec![UNPACKED],
        ),
        (
            "what a program in an executable inside another wrote as a kind it chose",
            after(executable(), &windows_executable_holding(&[TYPED_MARK], 2)),
            vec![AS_GIVEN, FOUND_INSIDE_ANOTHER],
        ),
        (
            "what a program in an unpacked executable wrote as a kind it chose",
            packed(TYPED_MARK),
            vec![UNPACKED],
        ),
        (
            "what a program wrote as a kind it chose, in content that waits in an unpacked executable",
            packed(&after(
                FOUND_BEYOND_THE_REFERENCE_MARK.to_vec(),
                &file_holding(&[TYPED_MARK]),
            )),
            vec![UNPACKED],
        ),
        (
            "an executable inside an unpacked one: the nearest answers",
            packed(&asking),
            vec![FOUND_INSIDE_ANOTHER, UNPACKED],
        ),
        (
            "an executable unpacked inside another: the nearest answers",
            after(executable(), &packed(ASKING_MARK)),
            vec![UNPACKED],
        ),
    ] {
        for produced_bytes_held in [
            ScanSettings::default().limits.most_produced_bytes_held,
            Some(0),
        ] {
            let mut settings = every_match();
            settings.limits.most_produced_bytes_held = produced_bytes_held;
            let scanned = Scanned::under(&image, &file, &settings);
            let mut reported: Vec<String> =
                serde_json::from_value(names_reported(&scanned)).unwrap();
            reported.sort_unstable();
            reported.dedup();
            assert_eq!(
                reported,
                names,
                "{requirement}: {case}, {produced_bytes_held:?} bytes held: {}",
                scanned.native_line()
            );
        }
    }
}

const EVERY_MATCH_BIT: u32 = 1;
const PRECEDENCE_BIT: u32 = 2;
const LIMITS_BIT: u32 = 4;
const OPENED_BIT: u32 = 8;
const UNWANTED_BIT: u32 = 16;
const CHOSEN_BIT: u32 = 32;
const LEFT_OUT_BIT: u32 = 64;
const UNSIGNED_BIT: u32 = 128;

fn image_naming_the_settings_told(call: HostCall, described: u32) -> Vec<u8> {
    let mut builder = builder_with_kinds();
    let answer = SettingsAnswer {
        always: 0,
        in_force: [
            (SettingInForce::EveryMatch, EVERY_MATCH_BIT),
            (SettingInForce::HeuristicPrecedence, PRECEDENCE_BIT),
            (SettingInForce::AlertsOnLimits, LIMITS_BIT),
            (SettingInForce::ObjectsOpened, OPENED_BIT),
            (SettingInForce::PotentiallyUnwanted, UNWANTED_BIT),
            (SettingInForce::UnwantedCategoriesChosen, CHOSEN_BIT),
            (SettingInForce::UnwantedCategoriesLeftOut, LEFT_OUT_BIT),
            (SettingInForce::UnsignedPrograms, UNSIGNED_BIT),
        ]
        .map(|(setting, bits)| SettingBits { setting, bits })
        .to_vec(),
    };
    let mut rules = rules();
    rules.hooks.host_answers = HostAnswers {
        scan_settings: answer.clone(),
        database_settings: answer,
        ..HostAnswers::default()
    };
    builder.set_program_rules(rules);
    let id = builder
        .add_signature_program(hook_program(
            "asks.cbc",
            ProgramKind::Logical,
            naming_when_answered(call, described, RUNNING_NAME),
        ))
        .unwrap();
    add_trigger(&mut builder, LogicalOutcome::RunProgram(id), ASKING_MARK);
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

#[test]
fn a_signature_program_is_told_the_settings_of_the_scan_it_runs_in() {
    let requirement = "A Signature Program Is Told The Settings Of The Scan It Runs In";
    let plain = ScanSettings::default;
    let unwanted = |categories| ScanSettings {
        potentially_unwanted: true,
        unwanted_categories: categories,
        ..plain()
    };
    let cases = [
        ("the defaults", plain(), OPENED_BIT),
        ("every match", every_match(), OPENED_BIT | EVERY_MATCH_BIT),
        (
            "heuristic precedence",
            ScanSettings {
                heuristic_precedence: true,
                ..plain()
            },
            OPENED_BIT | PRECEDENCE_BIT,
        ),
        (
            "alerts on limits",
            ScanSettings {
                alert_on_limits: true,
                ..plain()
            },
            OPENED_BIT | LIMITS_BIT,
        ),
        (
            "raw bytes only",
            ScanSettings {
                object_steps: ObjectSteps::RawOnly,
                ..plain()
            },
            0,
        ),
        (
            "potentially unwanted software",
            unwanted(UnwantedCategories::Every),
            OPENED_BIT | UNWANTED_BIT,
        ),
        (
            "some of its categories",
            unwanted(UnwantedCategories::Containing("Tool")),
            OPENED_BIT | UNWANTED_BIT | CHOSEN_BIT,
        ),
        (
            "all but some of its categories",
            unwanted(UnwantedCategories::NotContaining("Tool")),
            OPENED_BIT | UNWANTED_BIT | LEFT_OUT_BIT,
        ),
        (
            "categories without potentially unwanted software",
            ScanSettings {
                potentially_unwanted: false,
                ..unwanted(UnwantedCategories::Containing("Tool"))
            },
            OPENED_BIT,
        ),
        (
            "categories left out without potentially unwanted software",
            ScanSettings {
                potentially_unwanted: false,
                ..unwanted(UnwantedCategories::NotContaining("Tool"))
            },
            OPENED_BIT,
        ),
        (
            "unsigned programs",
            ScanSettings {
                unsigned_programs: UnsignedPrograms::Run,
                ..plain()
            },
            OPENED_BIT | UNSIGNED_BIT,
        ),
    ];
    let file = file_holding(&[ASKING_MARK]);
    for call in [
        HostCall::DescribeScanSettings,
        HostCall::DescribeDatabaseSettings,
    ] {
        for (_, _, described) in &cases {
            let image = image_naming_the_settings_told(call, *described);
            let image = Image::open(&image).unwrap();
            for (case, settings, told) in &cases {
                let scanned = Scanned::under(&image, &file, settings);
                let names = if told == described {
                    json!([RUNNING_NAME])
                } else {
                    json!([])
                };
                assert_eq!(
                    names_reported(&scanned),
                    names,
                    "{requirement}: {call:?} with {case}, asked for {described:#x}: {}",
                    scanned.native_line()
                );
            }
        }
    }
}

const AFTER_HOOK_MARK: &[u8] = b"HOOK-AFTER-ITS-OBJECT-MARK";
const AFTER_HOOK_NAME: &str = "Test.Program.AfterHook";
const LATER_AFTER_HOOK_NAME: &str = "Test.Program.LaterAfterHook";
const OTHER_FAILING_NAME: &str = "Test.Program.Aborting";
const UNWANTED_AT_A_HOOK_POINT: &str = "BC.HeuristicsWithoutADot";
const HOOKS_AFTER_AN_OBJECT: [ProgramKind; 2] =
    [ProgramKind::ElfUnpacker, ProgramKind::MachOUnpacker];

fn rules_of_a_hook_after_an_object() -> ProgramRules {
    let mut rules = rules_with_executable_facts();
    rules.hooks.result_that_stops = Some(RESULT_THAT_STOPS);
    rules.hooks.name_classes = NameClasses {
        by_prefix: vec![PrefixClass {
            prefix: b"BC.Heuristics".to_vec(),
            indicator: Indicator::PotentiallyUnwanted,
        }],
        otherwise: Indicator::Strong,
    };
    rules
}

fn image_running_after_an_object(bodies: &[ProgramBody]) -> Vec<u8> {
    let mut builder = builder_with_kinds();
    describe_executable_kinds(&mut builder);
    builder.set_program_rules(rules_of_a_hook_after_an_object());
    for kind in HOOKS_AFTER_AN_OBJECT {
        for (number, body) in bodies.iter().enumerate() {
            let id = builder
                .add_signature_program(hook_program(&format!("{number}.cbc"), kind, body.clone()))
                .unwrap();
            add_trigger(
                &mut builder,
                LogicalOutcome::HookTriggered(id),
                AFTER_HOOK_MARK,
            );
        }
    }
    add_ordinary_signature(&mut builder);
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

fn objects_with_a_hook_after_them(marks: &[&[u8]]) -> [(&'static str, Vec<u8>); 5] {
    let after = |start: &[u8]| marked([start, &[0; 0xc00]].concat(), marks);
    [
        ("an ELF file", elf_holding(marks)),
        ("an ELF file cut in its header", after(b"\x7fELF")),
        ("a Mach-O file", mach_o_holding(marks)),
        (
            "a Mach-O file cut in its header",
            after(b"\xce\xfa\xed\xfe"),
        ),
        (
            "a universal Mach-O binary",
            universal_mach_o(PAST_THE_FILES_END, &marks.concat()),
        ),
    ]
}

#[test]
fn the_programs_of_an_elf_or_mach_o_executables_hook_point_run_after_its_own_bytes_and_see_no_header()
 {
    let requirement = "The Programs Of An ELF Or Mach-O Executable's Hook Point Run After Its Own Bytes And See No Header";
    let (_, no_facts) = executable_fact_checks();
    let without_facts = naming_when_its_executable_facts_are(AFTER_HOOK_NAME, &no_facts);
    let names_under = |bodies: &[ProgramBody], file: &[u8], settings: &ScanSettings<'_>| {
        let image = image_running_after_an_object(bodies);
        names_reported(&Scanned::under(
            &Image::open(&image).unwrap(),
            file,
            settings,
        ))
    };
    let raw_only = ScanSettings {
        object_steps: ObjectSteps::RawOnly,
        ..ScanSettings::default()
    };
    for (case, file) in objects_with_a_hook_after_them(&[AFTER_HOOK_MARK]) {
        let first_match = ScanSettings::default();
        for (happening, bodies, settings, names) in [
            (
                "sees no header",
                vec![without_facts.clone()],
                &first_match,
                json!([AFTER_HOOK_NAME]),
            ),
            (
                "is not reached by a raw-only scan",
                vec![without_facts.clone()],
                &raw_only,
                json!([]),
            ),
            (
                "ends a scan that stops at the first detection",
                vec![naming(AFTER_HOOK_NAME), naming(LATER_AFTER_HOOK_NAME)],
                &first_match,
                json!([AFTER_HOOK_NAME]),
            ),
            (
                "reports every name asked for",
                vec![naming(AFTER_HOOK_NAME), naming(LATER_AFTER_HOOK_NAME)],
                &every_match(),
                json!([AFTER_HOOK_NAME, LATER_AFTER_HOOK_NAME]),
            ),
            (
                "holds an unwanted name back for a strong one",
                vec![naming(UNWANTED_AT_A_HOOK_POINT), naming(AFTER_HOOK_NAME)],
                &first_match,
                json!([AFTER_HOOK_NAME]),
            ),
            (
                "goes on after a program that asks it to stop",
                vec![stopping(), naming(AFTER_HOOK_NAME)],
                &first_match,
                json!([AFTER_HOOK_NAME]),
            ),
        ] {
            assert_eq!(
                names_under(&bodies, &file, settings),
                names,
                "{requirement}: the hook point of {case} {happening}"
            );
        }
    }
    let elf = elf_holding(&[AFTER_HOOK_MARK, ORDINARY_MARK]);
    let bodies = [naming(AFTER_HOOK_NAME)];
    assert_eq!(
        names_under(&bodies, &elf, &ScanSettings::default()),
        json!([ORDINARY_NAME]),
        "{requirement}: a detection in its bytes comes first"
    );
    assert_eq!(
        names_under(&bodies, &elf, &every_match()),
        json!([ORDINARY_NAME, AFTER_HOOK_NAME]),
        "{requirement}: a detection in its bytes comes first"
    );
    for file in [elf_holding(&[]), file_holding(&[AFTER_HOOK_MARK])] {
        assert_eq!(
            names_under(&bodies, &file, &every_match()),
            json!([]),
            "{requirement}: without its trigger, or on another kind of object"
        );
    }
    let image = image_running_after_an_object(&[stopping()]);
    let scanned = Scanned::of(
        &Image::open(&image).unwrap(),
        &elf_holding(&[AFTER_HOOK_MARK]),
    );
    assert_eq!(
        scanned.verdict,
        Verdict::NothingFound,
        "{requirement}: asking for the reading to stop leaves nothing out: {}",
        scanned.native_line()
    );
}

#[test]
fn a_name_left_by_a_program_that_failed_at_a_hook_point_is_reported_when_the_next_there_ends_without_one()
 {
    let requirement = "A Name Left By A Program That Failed At A Hook Point Is Reported When The Next There Ends Without One";
    let failing = || naming_then_dividing_by_zero(FAILING_NAME);
    let failing_unnamed = || {
        let mut body = failing();
        body.functions[0].instructions.remove(0);
        body
    };
    let file = elf_holding(&[AFTER_HOOK_MARK]);
    a_name_left_before_a_program_proven_to_do_nothing_is_reported(requirement, &file);
    a_name_left_before_a_program_proven_to_do_nothing_waits_until_a_run_ends(requirement, &file);
    let aborting = || {
        let mut body = naming_then_dividing_by_zero(OTHER_FAILING_NAME);
        body.functions[0].instructions[1] = I::Abort;
        body
    };
    for (case, bodies, names) in [
        ("alone", vec![failing()], json!([])),
        (
            "and one more, then one with no name",
            vec![failing(), aborting(), silent()],
            json!([OTHER_FAILING_NAME]),
        ),
        (
            "after one that aborts, then one with no name",
            vec![aborting(), failing(), silent()],
            json!([FAILING_NAME]),
        ),
        (
            "then one with no name",
            vec![failing(), silent()],
            json!([FAILING_NAME]),
        ),
        (
            "then one with a name of its own, then one with none",
            vec![failing(), naming(AFTER_HOOK_NAME), silent()],
            json!([AFTER_HOOK_NAME]),
        ),
        (
            "then one that fails unnamed, then one with no name",
            vec![failing(), failing_unnamed(), silent()],
            json!([FAILING_NAME]),
        ),
        (
            "then two with no name",
            vec![failing(), silent(), silent()],
            json!([FAILING_NAME]),
        ),
        (
            "after one with no name",
            vec![silent(), failing()],
            json!([]),
        ),
    ] {
        let image = image_running_after_an_object(&bodies);
        let scanned = Scanned::under(&Image::open(&image).unwrap(), &file, &every_match());
        assert_eq!(
            names_reported(&scanned),
            names,
            "{requirement}: {case}: {}",
            scanned.native_line()
        );
    }
    a_name_left_counts_with_the_state_of_the_runs_after_it(requirement);
}

fn a_name_left_before_a_program_proven_to_do_nothing_is_reported(requirement: &str, file: &[u8]) {
    let strong_then_none = (FAILING_NAME, silent(), FAILING_NAME);
    let strong_ends_the_scan = (FAILING_NAME, naming(AFTER_HOOK_NAME), FAILING_NAME);
    let unwanted_is_held_back = (
        UNWANTED_AT_A_HOOK_POINT,
        naming(AFTER_HOOK_NAME),
        AFTER_HOOK_NAME,
    );
    for (triggered, (left, after_it, reported)) in [true, false].into_iter().flat_map(|triggered| {
        [
            strong_then_none.clone(),
            strong_ends_the_scan.clone(),
            unwanted_is_held_back.clone(),
        ]
        .map(|case| (triggered, case))
    }) {
        let mut builder = builder_with_kinds();
        builder.set_program_rules(rules_of_a_hook_after_an_object());
        for (identifier, proven_inert, body) in [
            ("fails.cbc", false, Some(naming_then_dividing_by_zero(left))),
            ("inert.cbc", true, None),
            ("after.cbc", false, Some(after_it)),
        ] {
            let id = builder
                .add_signature_program(SignatureProgram {
                    triggered,
                    proven_inert,
                    body,
                    ..program(identifier, ProgramKind::ElfUnpacker)
                })
                .unwrap();
            if triggered {
                add_trigger(
                    &mut builder,
                    LogicalOutcome::HookTriggered(id),
                    AFTER_HOOK_MARK,
                );
            }
        }
        let image = builder.finish().unwrap();
        assert_eq!(
            names_reported(&Scanned::of(&Image::open(&image).unwrap(), file)),
            json!([reported]),
            "{requirement}: {left} left before one proven to do nothing, triggered {triggered}"
        );
    }
}

fn a_name_left_before_a_program_proven_to_do_nothing_waits_until_a_run_ends(
    requirement: &str,
    file: &[u8],
) {
    let failing_unnamed = || {
        let mut body = naming_then_dividing_by_zero(FAILING_NAME);
        body.functions[0].instructions.remove(0);
        body
    };
    let failing = || (false, naming_then_dividing_by_zero(FAILING_NAME));
    for (case, bodies, names, named) in [
        (
            "one that fails",
            vec![failing(), (true, failing_unnamed())],
            json!([]),
            json!(["0.cbc"]),
        ),
        (
            "one that ends",
            vec![failing(), (true, silent())],
            json!([FAILING_NAME]),
            json!(["0.cbc"]),
        ),
        (
            "one that fails, then one that ends",
            vec![failing(), (true, failing_unnamed()), (true, silent())],
            json!([FAILING_NAME]),
            json!(["0.cbc"]),
        ),
        (
            "one that fails, with no name waiting",
            vec![(true, failing_unnamed()), (false, silent())],
            json!([]),
            json!([]),
        ),
    ] {
        for triggered in [true, false] {
            let image = image_of_programs_at_a_hook_point(triggered, &bodies);
            let scanned = Scanned::of(&Image::open(&image).unwrap(), file);
            let case = format!("{requirement}: {case}, triggered {triggered}");
            assert_eq!(names_reported(&scanned), names, "{case}");
            assert_eq!(json!(programs_named(&scanned)), named, "{case}");
        }
    }
    let image = image_of_programs_at_a_hook_point(false, &[failing(), (true, endless())]);
    let scanned = Scanned::under(
        &Image::open(&image).unwrap(),
        file,
        &with_limits(&Limits {
            longest_program_time: Some(ScanTime::from_milliseconds(1)),
            ..Limits::default()
        }),
    );
    let line = scanned.native_line();
    assert_eq!(names_reported(&scanned), json!([]), "{requirement}: {line}");
    assert!(
        line["findings"]
            .as_array()
            .unwrap()
            .contains(&left_out_for_a_limit("1.cbc")),
        "{requirement}: one stopped by a limit is named: {line}"
    );
}

fn image_of_programs_at_a_hook_point(triggered: bool, programs: &[(bool, ProgramBody)]) -> Vec<u8> {
    let mut builder = builder_with_kinds();
    builder.set_program_rules(rules_of_a_hook_after_an_object());
    for (number, (proven_inert, body)) in programs.iter().enumerate() {
        let id = builder
            .add_signature_program(SignatureProgram {
                triggered,
                proven_inert: *proven_inert,
                body: Some(body.clone()),
                ..program(&format!("{number}.cbc"), ProgramKind::ElfUnpacker)
            })
            .unwrap();
        if triggered {
            add_trigger(
                &mut builder,
                LogicalOutcome::HookTriggered(id),
                AFTER_HOOK_MARK,
            );
        }
    }
    builder.finish().unwrap()
}

fn a_name_left_counts_with_the_state_of_the_runs_after_it(requirement: &str) {
    const NAME_BYTES: usize = 30_000;
    const STATE_OF_THE_RUN_AFTER_IT: u32 = 50_000;
    const MOST_STATE: u64 = 70_000;
    let long_name = "N".repeat(NAME_BYTES);
    let holding = || holding_state(naming(AFTER_HOOK_NAME), STATE_OF_THE_RUN_AFTER_IT);
    for (case, first, passes_it) in [
        ("a short name", naming_then_dividing_by_zero("N"), false),
        (
            "a long name",
            naming_then_dividing_by_zero(&long_name),
            true,
        ),
    ] {
        let image = image_running_after_an_object(&[first, holding()]);
        let report = report_under(
            &Image::open(&image).unwrap(),
            &elf_holding(&[AFTER_HOOK_MARK]),
            &with_limits(&Limits {
                largest_program_state: Some(MOST_STATE),
                ..Limits::default()
            }),
        );
        assert_eq!(
            limits_of(&report).contains(&Limit::ProgramState),
            passes_it,
            "{requirement}: {case} left before a run that holds {STATE_OF_THE_RUN_AFTER_IT} bytes"
        );
    }
    let mut aborting_unnamed = silent();
    aborting_unnamed.functions[0].instructions[0] = I::Abort;
    let mut builder = builder_with_kinds();
    describe_executable_kinds(&mut builder);
    builder.set_program_rules(rules_with_the_facts_of_a_hook_point());
    for (identifier, kind, body) in [
        (
            "first-hook.cbc",
            ProgramKind::EveryExecutable,
            naming_then_dividing_by_zero(&long_name),
        ),
        (
            "fails-beside-the-name.cbc",
            ProgramKind::EveryExecutable,
            aborting_unnamed,
        ),
        ("last-hook.cbc", ProgramKind::ExecutableUnpacker, holding()),
    ] {
        builder
            .add_signature_program(SignatureProgram {
                triggered: false,
                ..hook_program(identifier, kind, body)
            })
            .unwrap();
    }
    let image = builder.finish().unwrap();
    let scanned = Scanned::under(
        &Image::open(&image).unwrap(),
        &hooked_executable(&[]),
        &with_limits(&Limits {
            largest_program_state: Some(MOST_STATE),
            ..Limits::default()
        }),
    );
    assert_eq!(
        names_reported(&scanned),
        json!([AFTER_HOOK_NAME]),
        "{requirement}: a name left at one hook point holds nothing at the next: {}",
        scanned.native_line()
    );
}

#[derive(Default)]
struct ObjectsCounted {
    objects: u64,
}

impl ObjectObserver for ObjectsCounted {
    fn object_finished(&mut self, _object: &FinishedObject<'_>) {
        self.objects += 1;
    }
}

const TYPED_MARK: &[u8] = b"WRITES-AS-A-KIND-IT-CHOOSES-MARK";
const TYPED_NAME: &str = "Test.Program.Typed";
const TEXT_NUMBER: u32 = 1;
const ELF_NUMBER: u32 = 2;
const XZ_NUMBER: u32 = 3;
const PASSED_OVER_NUMBER: u32 = 4;
const RECOGNISED_NUMBER: u32 = 0;
const PASSED_OVER: u32 = 12;
const PASSED_OVER_FROM: u32 = 6;

#[derive(Debug, Clone, Copy)]
enum Asked {
    Write,
    WriteItsName,
    HandBack,
    ScanAs(u32),
    ReadWhatItWrote(u32),
    SeekToTheStart,
    FindAllItWrote,
}

fn asking_then_naming_when_answered(
    name: &str,
    content: &[u8],
    asked: &[Asked],
    answer: u32,
) -> ProgramBody {
    let mut globals = globals_holding_a_name(name);
    let content_at = globals.length;
    globals.length += u32::try_from(content.len()).unwrap();
    globals.spans.push(GlobalSpan {
        offset: content_at,
        bytes: content.to_vec(),
    });
    let mut constants = vec![
        pointer_into(GLOBALS_REGION, NAME_AT),
        u64::try_from(name.len()).unwrap(),
        pointer_into(GLOBALS_REGION, content_at),
        u64::try_from(content.len()).unwrap(),
        0,
        u64::from(answer),
    ];
    let mut arguments = vec![
        passing(frame_constant(0), Width::Double),
        passing(frame_constant(1), Width::Word),
        passing(frame_constant(2), Width::Double),
        passing(frame_constant(3), Width::Word),
        passing(frame_constant(4), Width::Word),
        passing(frame_constant(4), Width::Word),
    ];
    let mut instructions = Vec::new();
    for step in asked {
        let (call, first, count) = match step {
            Asked::Write => (HostCall::WriteContent, 2, 2),
            Asked::WriteItsName => (HostCall::WriteContent, 0, 2),
            Asked::FindAllItWrote => (HostCall::FindInObject, 2, 2),
            Asked::HandBack => (HostCall::HandBackContent, 4, 1),
            Asked::SeekToTheStart => (HostCall::SeekObject, 4, 2),
            Asked::ScanAs(value) | Asked::ReadWhatItWrote(value) => {
                let first = u32::try_from(arguments.len()).unwrap();
                let constant = u32::try_from(constants.len()).unwrap();
                constants.push(u64::from(*value));
                arguments.push(passing(frame_constant(constant), Width::Word));
                let call = if matches!(step, Asked::ScanAs(_)) {
                    HostCall::ChooseContentKind
                } else {
                    HostCall::SwitchInput
                };
                (call, first, 1)
            }
        };
        instructions.push(I::Host {
            call,
            width: Width::Word,
            destination: 8,
            arguments: ArgumentRange { first, count },
        });
    }
    let named = u32::try_from(instructions.len()).unwrap() + 2;
    instructions.extend([
        I::Compare {
            comparison: Comparison::Equal,
            width: Width::Word,
            destination: 12,
            left: Operand::Frame(8),
            right: frame_constant(5),
        },
        I::Branch {
            condition: Operand::Frame(12),
            if_set: named,
            if_clear: named + 1,
        },
        report_name_at(0),
        I::ReturnNothing,
    ]);
    body(globals, constants, instructions, arguments)
}

fn image_writing_as_chosen_kinds(program: ProgramBody, elf_program: ProgramBody) -> Vec<u8> {
    let mut builder = builder_with_kinds();
    describe_executable_kinds(&mut builder);
    builder.describe_object_kind(ObjectKind::Xz, matched_by_its_bytes("Xz", false));
    let mut rules = rules();
    rules.hooks.hand_back_answers = HandBackAnswers {
        scanned: 0,
        too_deep: TOO_DEEP,
        passed_over: PASSED_OVER,
        passed_over_from: PASSED_OVER_FROM,
    };
    rules.hooks.content_kinds = ContentKinds {
        by_ascending_number: vec![
            (RECOGNISED_NUMBER, ContentScannedAs::WhatItIsRecognisedAs),
            (TEXT_NUMBER, ContentScannedAs::Given(ObjectKind::Text)),
            (ELF_NUMBER, ContentScannedAs::Given(ObjectKind::Elf)),
            (XZ_NUMBER, ContentScannedAs::Given(ObjectKind::Xz)),
            (PASSED_OVER_NUMBER, ContentScannedAs::Nothing),
        ],
        last_number: PASSED_OVER_NUMBER,
    };
    builder.set_program_rules(rules);
    let typed = builder
        .add_signature_program(hook_program("typed.cbc", ProgramKind::Logical, program))
        .unwrap();
    add_trigger(&mut builder, LogicalOutcome::RunProgram(typed), TYPED_MARK);
    let after = builder
        .add_signature_program(hook_program(
            "after.cbc",
            ProgramKind::ElfUnpacker,
            elf_program,
        ))
        .unwrap();
    add_trigger(
        &mut builder,
        LogicalOutcome::HookTriggered(after),
        AFTER_HOOK_MARK,
    );
    add_ordinary_signature(&mut builder);
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

type KindCase = (&'static str, Vec<u8>, Vec<Asked>, u32, Value);

fn content_as_the_kinds_a_program_chooses() -> Vec<KindCase> {
    let elf = elf_holding(&[AFTER_HOOK_MARK, ORDINARY_MARK]);
    let text = file_holding(&[AFTER_HOOK_MARK, ORDINARY_MARK]);
    let text_of_a_hook = file_holding(&[AFTER_HOOK_MARK]);
    let both = json!([ORDINARY_NAME, AFTER_HOOK_NAME]);
    let its_bytes_alone = json!([ORDINARY_NAME]);
    vec![
        (
            "an ELF file recognised as one",
            elf.clone(),
            vec![
                Asked::ScanAs(RECOGNISED_NUMBER),
                Asked::Write,
                Asked::HandBack,
            ],
            0,
            both.clone(),
        ),
        (
            "an ELF file as a text",
            elf.clone(),
            vec![Asked::ScanAs(TEXT_NUMBER), Asked::Write, Asked::HandBack],
            0,
            its_bytes_alone.clone(),
        ),
        (
            "a text as an ELF file",
            text.clone(),
            vec![Asked::Write, Asked::ScanAs(ELF_NUMBER), Asked::HandBack],
            0,
            both.clone(),
        ),
        (
            "a text as an ELF file, left when the run ends",
            text.clone(),
            vec![Asked::Write, Asked::ScanAs(ELF_NUMBER)],
            0,
            both.clone(),
        ),
        (
            "a text as an XZ stream, which it is not",
            text.clone(),
            vec![Asked::ScanAs(XZ_NUMBER), Asked::Write, Asked::HandBack],
            0,
            its_bytes_alone.clone(),
        ),
        (
            "content nothing is found in as a text, then the same as an ELF file",
            text_of_a_hook.clone(),
            vec![
                Asked::ScanAs(TEXT_NUMBER),
                Asked::Write,
                Asked::HandBack,
                Asked::ScanAs(ELF_NUMBER),
                Asked::Write,
                Asked::HandBack,
            ],
            0,
            json!([AFTER_HOOK_NAME]),
        ),
        (
            "content as a kind that is passed over",
            text.clone(),
            vec![
                Asked::Write,
                Asked::ScanAs(PASSED_OVER_NUMBER),
                Asked::HandBack,
            ],
            PASSED_OVER,
            json!([]),
        ),
        (
            "content after a number past the last",
            text.clone(),
            vec![
                Asked::ScanAs(ELF_NUMBER),
                Asked::ScanAs(9),
                Asked::Write,
                Asked::HandBack,
            ],
            0,
            both.clone(),
        ),
    ]
}

#[test]
fn what_a_program_writes_as_a_kind_it_chooses_is_scanned_as_that_kind_within_the_same_limits() {
    let requirement =
        "What A Program Writes As A Kind It Chooses Is Scanned As That Kind Within The Same Limits";
    for (case, content, asked, answer, names) in content_as_the_kinds_a_program_chooses() {
        let program = asking_then_naming_when_answered(TYPED_NAME, &content, &asked, answer);
        let image = image_writing_as_chosen_kinds(program, naming(AFTER_HOOK_NAME));
        let scanned = Scanned::under(
            &Image::open(&image).unwrap(),
            &file_holding(&[TYPED_MARK]),
            &every_match(),
        );
        let mut names = names.as_array().unwrap().clone();
        names.push(json!(TYPED_NAME));
        let mut reported = names_reported(&scanned).as_array().unwrap().clone();
        let in_order = |name: &Value| name.to_string();
        names.sort_by_key(in_order);
        reported.sort_by_key(in_order);
        assert_eq!(
            reported,
            names,
            "{requirement}: {case}: {}",
            scanned.native_line()
        );
    }
    a_program_whose_typed_content_starts_it_again_stops_at_the_depth(requirement);
    a_program_whose_typed_content_starts_it_twice_stops_at_the_objects(requirement);
    a_detection_at_the_hook_point_of_typed_content_ends_the_scan(requirement);
    content_of_a_kind_that_is_passed_over_is_charged_as_what_is_scanned(requirement);
}

fn a_detection_at_the_hook_point_of_typed_content_ends_the_scan(requirement: &str) {
    let content = file_holding(&[AFTER_HOOK_MARK]);
    let asked = [Asked::ScanAs(ELF_NUMBER), Asked::Write, Asked::HandBack];
    let program = asking_then_naming_when_answered(TYPED_NAME, &content, &asked, 0);
    let image = image_writing_as_chosen_kinds(program, naming(AFTER_HOOK_NAME));
    let image = Image::open(&image).unwrap();
    for (settings, names) in [
        (ScanSettings::default(), json!([AFTER_HOOK_NAME])),
        (every_match(), json!([AFTER_HOOK_NAME, TYPED_NAME])),
    ] {
        let scanned = Scanned::under(&image, &file_holding(&[TYPED_MARK]), &settings);
        assert_eq!(
            names_reported(&scanned),
            names,
            "{requirement}: {}",
            scanned.native_line()
        );
    }
}

fn content_of_a_kind_that_is_passed_over_is_charged_as_what_is_scanned(requirement: &str) {
    const TIMES: u64 = 1_000;
    const LEAST_FOR_ONE: u64 = 20;
    let work_of = |asked: &[Asked]| {
        let asked = [
            &[Asked::ScanAs(PASSED_OVER_NUMBER)][..],
            &asked.repeat(usize::try_from(TIMES).unwrap()),
        ]
        .concat();
        let program = asking_then_naming_when_answered(TYPED_NAME, b"passed", &asked, 1);
        let image = image_writing_as_chosen_kinds(program, silent());
        report_under(
            &Image::open(&image).unwrap(),
            &file_holding(&[TYPED_MARK]),
            &every_match(),
        )
        .work_spent
    };
    let handed_back = work_of(&[Asked::Write, Asked::HandBack]);
    let kept = work_of(&[Asked::Write, Asked::ScanAs(PASSED_OVER_NUMBER)]);
    assert!(
        handed_back - kept >= TIMES * LEAST_FOR_ONE,
        "{requirement}: {handed_back} against {kept}"
    );
}

fn typed_content_that_starts_its_program_again(length: usize, copies: usize) -> Vec<u8> {
    let mut content = file_holding(&[AFTER_HOOK_MARK]);
    content.resize(length, b' ');
    let writing = [Asked::Write, Asked::HandBack].repeat(copies);
    let asked = [&[Asked::ScanAs(ELF_NUMBER)], writing.as_slice()].concat();
    let again = asking_then_naming_when_answered(AFTER_HOOK_NAME, &content, &asked, TOO_DEEP);
    let mut first = again.clone();
    first.functions[0].instructions.pop();
    first.functions[0].instructions.push(I::ReturnNothing);
    image_writing_as_chosen_kinds(first, again)
}

fn a_program_whose_typed_content_starts_it_again_stops_at_the_depth(requirement: &str) {
    let settings = ScanSettings {
        limits: Limits {
            largest_program_state: Some(64 << 20),
            ..Limits::default()
        },
        ..every_match()
    };
    let levels = u64::from(settings.limits.deepest_level.level());
    let mut work_at_each_length = Vec::new();
    for length in [20_000usize, 200_000, 2_000_000] {
        let image = typed_content_that_starts_its_program_again(length, 1);
        let report = report_under(
            &Image::open(&image).unwrap(),
            &file_holding(&[TYPED_MARK]),
            &settings,
        );
        assert!(
            limits_of(&report).contains(&Limit::DeepestLevel),
            "{requirement}: {length}: {:?}",
            report.limits
        );
        assert!(
            report.most_bytes_kept <= (levels + 1) * u64::try_from(length).unwrap(),
            "{requirement}: {length}: kept {}",
            report.most_bytes_kept
        );
        work_at_each_length.push(report.work_spent);
    }
    for (shorter, longer) in work_at_each_length.iter().zip(&work_at_each_length[1..]) {
        assert!(
            *longer <= shorter * 11,
            "{requirement}: content ten times as long costs at most ten times as much: {work_at_each_length:?}"
        );
    }
}

fn a_program_whose_typed_content_starts_it_twice_stops_at_the_objects(requirement: &str) {
    let most_objects = 500;
    let mut settings = every_match();
    settings.limits.most_files = Some(most_objects);
    let image = typed_content_that_starts_its_program_again(200, 2);
    let mut reached = ObjectsCounted::default();
    let report = scan(
        &Image::open(&image).unwrap(),
        &file_holding(&[TYPED_MARK]).as_slice(),
        &settings,
        &mut reached,
    );
    assert!(
        limits_of(&report).contains(&Limit::MostFiles),
        "{requirement}: {:?}",
        report.limits
    );
    assert!(
        reached.objects <= most_objects,
        "{requirement}: {} objects scanned",
        reached.objects
    );
}

#[test]
fn a_program_reads_what_it_wrote_as_it_reads_its_object_until_it_turns_back() {
    let requirement = "A Program Reads What It Wrote As It Reads Its Object, Until It Turns Back";
    let content = [&[b'.'; 900][..], ORDINARY_MARK].concat();
    let write = Asked::Write;
    let read = Asked::ReadWhatItWrote(1);
    let turn_back = Asked::ReadWhatItWrote(0);
    let find = Asked::FindAllItWrote;
    for (case, asked, answer) in [
        ("it finds what it wrote", vec![write, read, find], 0),
        ("its object does not hold it", vec![write, find], u32::MAX),
        (
            "its object does not hold it once it has turned back",
            vec![write, read, turn_back, find],
            u32::MAX,
        ),
        (
            "it still finds what it handed back",
            vec![write, read, Asked::HandBack, find],
            0,
        ),
        (
            "what it hands back after that is not read in its place",
            vec![
                write,
                read,
                Asked::HandBack,
                Asked::WriteItsName,
                Asked::HandBack,
                Asked::SeekToTheStart,
                find,
            ],
            0,
        ),
        (
            "it finds nothing to read once it has handed everything back",
            vec![write, Asked::HandBack, read],
            u32::MAX,
        ),
    ] {
        let program = asking_then_naming_when_answered(TYPED_NAME, &content, &asked, answer);
        let image = image_writing_as_chosen_kinds(program, silent());
        let scanned = Scanned::under(
            &Image::open(&image).unwrap(),
            &file_holding(&[TYPED_MARK]),
            &every_match(),
        );
        assert_eq!(
            names_reported(&scanned),
            json!([ORDINARY_NAME, TYPED_NAME]),
            "{requirement}: {case}: {}",
            scanned.native_line()
        );
    }
    what_a_program_reads_back_from_the_spill_is_what_it_wrote(requirement);
    content_read_after_it_was_handed_back_stays_within_the_bytes_a_scan_keeps(requirement);
    content_refused_while_it_is_read_can_no_longer_be_read(requirement);
}

fn what_a_program_reads_back_from_the_spill_is_what_it_wrote(requirement: &str) {
    const NEEDLE: usize = 400;
    let mut content: Vec<u8> = (0..3_000_000u32)
        .map(|at| b'a' + u8::try_from(at.wrapping_mul(2_654_435_761) >> 28).unwrap())
        .collect();
    let needle_from = content.len() - NEEDLE;
    content[needle_from..].make_ascii_uppercase();
    let mut program = asking_then_naming_when_answered(
        TYPED_NAME,
        &content,
        &[
            Asked::Write,
            Asked::ReadWhatItWrote(1),
            Asked::FindAllItWrote,
        ],
        u32::try_from(needle_from).unwrap(),
    );
    let function = &mut program.functions[0];
    let find = u32::try_from(function.arguments.len()).unwrap();
    let constant = u32::try_from(function.constants.len()).unwrap();
    let needle_at = program.globals.length - u32::try_from(NEEDLE).unwrap();
    function
        .constants
        .push(pointer_into(GLOBALS_REGION, needle_at));
    function.constants.push(u64::try_from(NEEDLE).unwrap());
    function.frame_bytes += 16;
    function.arguments.extend([
        passing(frame_constant(constant), Width::Double),
        passing(frame_constant(constant + 1), Width::Word),
    ]);
    function.instructions[2] = I::Host {
        call: HostCall::FindInObject,
        width: Width::Word,
        destination: 8,
        arguments: ArgumentRange {
            first: find,
            count: 2,
        },
    };
    let image = image_writing_as_chosen_kinds(program, silent());
    let image = Image::open(&image).unwrap();
    for held in [Some(0), None] {
        let mut settings = every_match();
        settings.limits.largest_program_state = Some(64 << 20);
        settings.limits.most_produced_bytes_held = held;
        let scanned = Scanned::under(&image, &file_holding(&[TYPED_MARK]), &settings);
        assert_eq!(
            names_reported(&scanned),
            json!([TYPED_NAME]),
            "{requirement}: {held:?} bytes held in memory: {}",
            scanned.native_line()
        );
    }
}

fn content_read_after_it_was_handed_back_stays_within_the_bytes_a_scan_keeps(requirement: &str) {
    const CONTENT: usize = 5_000;
    const LARGEST_SCAN: u64 = 400_000;
    for kind in [TEXT_NUMBER, PASSED_OVER_NUMBER] {
        let once = [
            Asked::Write,
            Asked::ReadWhatItWrote(0),
            Asked::ReadWhatItWrote(1),
            Asked::HandBack,
            Asked::SeekToTheStart,
            Asked::FindAllItWrote,
        ];
        let asked = [&[Asked::ScanAs(kind)][..], &once.repeat(1_000)].concat();
        let program = asking_then_naming_when_answered(TYPED_NAME, &[b'x'; CONTENT], &asked, 1);
        let image = image_writing_as_chosen_kinds(program, silent());
        let mut settings = every_match();
        settings.limits.largest_scan = Some(LARGEST_SCAN);
        settings.limits.largest_file = Some(20_000);
        let report = report_under(
            &Image::open(&image).unwrap(),
            &file_holding(&[TYPED_MARK]),
            &settings,
        );
        assert!(
            report.most_bytes_kept <= LARGEST_SCAN + 20_000,
            "{requirement}: kept {}",
            report.most_bytes_kept
        );
        assert!(
            matches!(
                report.verdict,
                Verdict::NothingFound | Verdict::NotWhollyScanned
            ),
            "{requirement}: {:?}",
            report.verdict
        );
    }
}

fn content_refused_while_it_is_read_can_no_longer_be_read(requirement: &str) {
    let content = [&[b'.'; 900][..], ORDINARY_MARK].concat();
    let asked = [
        Asked::Write,
        Asked::ReadWhatItWrote(1),
        Asked::HandBack,
        Asked::FindAllItWrote,
    ];
    let program = asking_then_naming_when_answered(TYPED_NAME, &content, &asked, u32::MAX);
    let image = image_writing_as_chosen_kinds(program, silent());
    let mut settings = every_match();
    settings.limits.deepest_level = DeepestLevel::new(0).unwrap();
    let scanned = Scanned::under(
        &Image::open(&image).unwrap(),
        &file_holding(&[TYPED_MARK]),
        &settings,
    );
    assert_eq!(
        names_reported(&scanned),
        json!([TYPED_NAME]),
        "{requirement}: content past `limits.depth`: {}",
        scanned.native_line()
    );
}

const COMPUTING_PROGRAM: &str = "computes.cbc";
const COMPUTING_MARK: &[u8] = b"COMPUTES-MARK";
const COMPUTED_AS_EXPECTED: &str = "Test.Program.ComputedAsExpected";
const HOST_DESCRIBED: [u32; 3] = [0x0a21_eaea, 0x0800_0000, 0x000e_0200];
const ANY_BYTE: u32 = 0xff;

enum Given<'g> {
    Number(i64),
    Text(&'g [u8]),
}

fn image_naming_what_is_computed_as(
    computation: Computation,
    given: &[Given<'_>],
    answer: u32,
) -> Vec<u8> {
    let mut globals = globals_holding_a_name(COMPUTED_AS_EXPECTED);
    let mut constants = vec![
        pointer_into(GLOBALS_REGION, NAME_AT),
        u64::try_from(COMPUTED_AS_EXPECTED.len()).unwrap(),
        u64::from(answer),
    ];
    let mut arguments = vec![
        passing(frame_constant(0), Width::Double),
        passing(frame_constant(1), Width::Word),
    ];
    for given in given {
        let next = frame_constant(u32::try_from(constants.len()).unwrap());
        match given {
            Given::Number(number) => {
                constants.push(number.cast_unsigned() & u64::from(u32::MAX));
                arguments.push(passing(next, Width::Word));
            }
            Given::Text(text) => {
                constants.push(pointer_into(GLOBALS_REGION, globals.length));
                arguments.push(passing(next, Width::Double));
                globals.spans[0].bytes.extend_from_slice(text);
                globals.length += u32::try_from(text.len()).unwrap();
            }
        }
    }
    let computing = body(
        globals,
        constants,
        vec![
            I::Host {
                call: HostCall::Compute(computation),
                width: Width::Word,
                destination: 8,
                arguments: ArgumentRange {
                    first: 2,
                    count: u32::try_from(given.len()).unwrap(),
                },
            },
            I::Compare {
                comparison: Comparison::Equal,
                width: Width::Word,
                destination: 12,
                left: Operand::Frame(8),
                right: frame_constant(2),
            },
            I::Branch {
                condition: Operand::Frame(12),
                if_set: 3,
                if_clear: 4,
            },
            report_name_at(0),
            I::ReturnNothing,
        ],
        arguments,
    );
    let mut builder = builder_with_kinds();
    let mut rules = rules();
    rules.hooks.host_description = HOST_DESCRIBED
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    rules.hooks.host_answers = HostAnswers {
        host_words: [0, 4, 8]
            .map(|offset| HostWord {
                offset,
                fields: [0, 8, 16, 24].map(|at| ANY_BYTE << at).to_vec(),
            })
            .to_vec(),
        ..HostAnswers::default()
    };
    builder.set_program_rules(rules);
    let id = builder
        .add_signature_program(hook_program(
            COMPUTING_PROGRAM,
            ProgramKind::Logical,
            computing,
        ))
        .unwrap();
    add_trigger(&mut builder, LogicalOutcome::RunProgram(id), COMPUTING_MARK);
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
    builder.finish().unwrap()
}

#[test]
fn a_signature_programs_small_computations_answer_alike_on_every_processor() {
    use Given::{Number, Text};
    let requirement = "A Signature Program's Small Computations Answer Alike On Every Processor";
    let minus_one = u32::MAX;
    let [first, second, third] = HOST_DESCRIBED.map(i64::from);
    for (computation, given, answer) in [
        (
            Computation::BinaryLogarithm,
            vec![Number(10), Number(3)],
            0x06f2_a71c,
        ),
        (
            Computation::BinaryLogarithm,
            vec![Number(0), Number(1)],
            0x8000_0000,
        ),
        (
            Computation::ScaledPower,
            vec![Number(10), Number(-3), Number(1_500)],
            2,
        ),
        (
            Computation::ScaledPower,
            vec![Number(2), Number(40), Number(1)],
            0x8000_0000,
        ),
        (
            Computation::ScaledExponential,
            vec![Number(1), Number(1), Number(1_000)],
            2_718,
        ),
        (
            Computation::ScaledExponential,
            vec![Number(40), Number(1), Number(1)],
            0x2f2e_5d60,
        ),
        (
            Computation::ScaledSine,
            vec![Number(1), Number(1), Number(1_000)],
            841,
        ),
        (
            Computation::ScaledSine,
            vec![Number(0x7fff_ffff), Number(1), Number(0x7fff_ffff)],
            0xa335_ef30,
        ),
        (
            Computation::ScaledCosine,
            vec![Number(1), Number(1), Number(1_000)],
            540,
        ),
        (
            Computation::EntropyOfBytes,
            vec![Text(b"abc"), Number(3)],
            0x0657_0068,
        ),
        (
            Computation::ByteTwoDigitsSpell,
            vec![Number(0x34), Number(0x31)],
            0x41,
        ),
        (
            Computation::ByteTwoDigitsSpell,
            vec![Number(0x38), Number(0x30)],
            0xffff_ff80,
        ),
        (
            Computation::CompareVersions,
            vec![Text(b"1.5.4"), Number(5), Text(b"1.10"), Number(4)],
            minus_one,
        ),
        (
            Computation::CompareVersions,
            vec![Text(b"1.05"), Number(4), Text(b"1.5"), Number(3)],
            1,
        ),
        (
            Computation::HostIsDescribedBy,
            vec![Number(first), Number(-1), Number(third)],
            1,
        ),
        (
            Computation::HostIsDescribedBy,
            vec![Number(first + 1), Number(second), Number(third)],
            0,
        ),
    ] {
        let image = image_naming_what_is_computed_as(computation, &given, answer);
        let image = Image::open(&image).unwrap();
        let scanned = Scanned::of(&image, &file_holding(&[COMPUTING_MARK]));
        assert_eq!(
            names_reported(&scanned),
            json!([COMPUTED_AS_EXPECTED]),
            "{requirement}: {computation:?}, {answer:#x}: {}",
            scanned.native_line()
        );
    }
}

#[test]
fn a_signature_program_asking_for_the_number_a_text_starts_with_is_not_answered_where_there_is_one()
{
    use Given::{Number, Text};
    let requirement = "A Signature Program Asking For The Number A Text Starts With Is Not Answered Where There Is One";
    let scanned = |text: &[u8]| {
        let length = i64::try_from(text.len()).unwrap();
        let image = image_naming_what_is_computed_as(
            Computation::NumberATextStartsWith,
            &[Text(text), Number(length)],
            u32::MAX,
        );
        let image = Image::open(&image).unwrap();
        Scanned::of(&image, &file_holding(&[COMPUTING_MARK]))
    };
    for text in [b"   ".as_slice(), b"-5", b"five"] {
        let scanned = scanned(text);
        assert_eq!(
            names_reported(&scanned),
            json!([COMPUTED_AS_EXPECTED]),
            "{requirement}: {text:?}: {}",
            scanned.native_line()
        );
    }
    for text in [b"5".as_slice(), b"  +42 files"] {
        let line = scanned(text).native_line();
        assert_eq!(line["verdict"], "incomplete", "{requirement}: {line}");
        assert_eq!(
            line["findings"],
            json!([{
                "kind": "not-scanned",
                "what": "signature-program",
                "program": COMPUTING_PROGRAM,
                "cause": "program-fault",
            }]),
            "{requirement}: {line}"
        );
    }
}

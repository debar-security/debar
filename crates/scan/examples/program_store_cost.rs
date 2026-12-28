#![forbid(unsafe_code)]

#[path = "../../formats/examples/program_cost/loops_over_tables.rs"]
mod loops_over_tables;
#[path = "../../formats/examples/program_cost/program_parts.rs"]
mod program_parts;

use std::process::ExitCode;

use debar_image::{
    ByteSet, Category, ContentSubsignature, Expression, Image, ImageBuilder, Indicator,
    KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature, MaskedByte,
    NormalisedTextTrusted, ObjectKind, OwnBytes, Pattern, PatternElement, Placement,
    RecognitionRank, SignatureGroup, SignatureProgram, Subsignature, TextNormalisation,
    TypingRules,
};
use debar_platform::command_line::arguments;
use debar_platform::standard_streams::{say_if_anyone_listens, standard_output};
use debar_scan::{Limit, Limits, ScanSettings, Unobserved, UnsignedPrograms, scan};
use program_parts::{GLOBALS, program, rules, word_argument};

const EVERY_KIND: SignatureGroup = SignatureGroup(0);
const FILE_THAT_IS_NO_TEXT: &[u8] = b"\x01\x00program-store-cost\x00\x01";
const WHERE_BUFFERS_ARE_KEPT: [(&str, Option<u64>); 2] = [("held", None), ("spilled", Some(0))];

type Refused = Box<dyn std::error::Error>;

fn main() -> ExitCode {
    let given: Vec<String> = arguments()
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let [kind, kept, work] = given.as_slice() else {
        say_if_anyone_listens(
            "usage: program_store_cost KIND held|spilled WORK\n  Scans a small file with a signature program that repeats one kind of work on the\n  scan's own byte store until limits.program-work, WORK units, ends it. KIND is one of\n  the loops of crates/formats/examples/program_cost/loops_over_tables.rs; spilled gives\n  the scan no room to hold a buffer's pages in memory.",
        );
        return ExitCode::from(2);
    };
    match scanned(kind, kept, work)
        .and_then(|()| Ok(standard_output().write(&format!("{kind} work {work}\n"))?))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            say_if_anyone_listens(&format!("program_store_cost: {reason}"));
            ExitCode::FAILURE
        }
    }
}

fn scanned(kind: &str, kept: &str, work: &str) -> Result<(), Refused> {
    let program = loops_over_tables::named(kind).ok_or("no such kind of work")?;
    let (_, most_held) = WHERE_BUFFERS_ARE_KEPT
        .iter()
        .find(|(name, _)| *name == kept)
        .ok_or("buffers are held or spilled")?;
    let limits = Limits::default();
    let settings = ScanSettings {
        unsigned_programs: UnsignedPrograms::Run,
        limits: Limits {
            most_program_work: Some(work.parse()?),
            most_produced_bytes_held: most_held.or(limits.most_produced_bytes_held),
            ..limits
        },
        ..ScanSettings::default()
    };
    let bytes = image_running(program)?;
    let image = Image::open(&bytes).map_err(|_| "the image does not read back")?;
    let report = scan(&image, &FILE_THAT_IS_NO_TEXT, &settings, &mut Unobserved);
    let reached: Vec<Limit> = report.limits.iter().map(|event| event.limit).collect();
    if reached != [Limit::ProgramWork] {
        return Err(format!("the program did not end once at its work: {report:?}").into());
    }
    Ok(())
}

fn image_running(program: SignatureProgram) -> Result<Vec<u8>, Refused> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1_024,
        recognition_group: None,
        text_bytes: ByteSet::of(0x09..=u8::MAX),
        wide_text_retry: None,
        most_found_at_offsets: 0,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
    });
    builder.set_text_normalisation(TextNormalisation {
        normalised_in_pieces_of: 131_072,
        of_texts_found_to_be_pages: false,
        trusted: NormalisedTextTrusted::ByItsOwnHashToo,
    });
    for kind in [
        ObjectKind::BinaryData,
        ObjectKind::Text,
        ObjectKind::Untyped,
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![EVERY_KIND],
                recognition: RecognitionRank::default(),
                own_bytes: OwnBytes::Matched {
                    as_kind: None,
                    recognising_types: false,
                },
                matched_again_as: None,
                found_in_full_scan_retypes: Vec::new(),
                found_at_an_offset: None,
                executable: false,
            },
        );
    }
    builder.set_program_rules(rules());
    let id = builder
        .add_signature_program(program)
        .map_err(|refused| format!("the program was not built: {refused:?}"))?;
    builder
        .add_logical_signature(&LogicalSignature {
            outcome: LogicalOutcome::RunProgram(id),
            group: EVERY_KIND,
            category: Category::Malware,
            name: "Program.Store.Cost",
            indicator: Indicator::Strong,
            expression: &Expression::Subsignature {
                index: 0,
                count: None,
            },
            subsignatures: &[Subsignature::Content(ContentSubsignature {
                placement: Placement::Anywhere,
                patterns: vec![Pattern {
                    before: None,
                    elements: b"program-store-cost"
                        .iter()
                        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
                        .collect(),
                    after: None,
                }],
                in_either_case: false,
            })],
            conditions: &LogicalConditions::default(),
        })
        .map_err(|refused| format!("the trigger was not built: {refused:?}"))?;
    builder
        .finish()
        .map_err(|refused| format!("the image was not built: {refused:?}").into())
}

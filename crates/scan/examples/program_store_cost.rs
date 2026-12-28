#![forbid(unsafe_code)]

#[path = "../../formats/examples/program_cost/loops_over_pipes.rs"]
mod loops_over_pipes;
#[path = "../../formats/examples/program_cost/loops_over_streams.rs"]
mod loops_over_streams;
#[path = "../../formats/examples/program_cost/loops_over_tables.rs"]
mod loops_over_tables;
#[path = "../../formats/examples/program_cost/program_parts.rs"]
mod program_parts;

use std::path::Path;
use std::process::ExitCode;

use debar_image::{
    ByteSet, Category, ContentSubsignature, Expression, Image, ImageBuilder, Indicator,
    KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature, MaskedByte, ObjectKind,
    OwnBytes, Pattern, PatternElement, Placement, RecognitionRank, SignatureGroup,
    SignatureProgram, Subsignature, TypingRules,
};
use debar_platform::command_line::arguments;
use debar_platform::filesystem::read_file;
use debar_platform::standard_streams::{say_if_anyone_listens, standard_output};
use debar_scan::{Limit, Limits, ScanSettings, Unobserved, UnsignedPrograms, scan};
use program_parts::{GLOBALS, program, rules, word_argument};

const EVERY_KIND: SignatureGroup = SignatureGroup(0);
const FILE_THAT_IS_NO_TEXT: &[u8] = b"\x01\x00program-store-cost\x00\x01";
const WHERE_BUFFERS_ARE_KEPT: [(&str, Option<u64>); 2] = [("held", None), ("spilled", Some(0))];

const PROGRAM_STATE_BYTES: u64 = 64 << 20;

type Refused = Box<dyn std::error::Error>;

fn main() -> ExitCode {
    let given: Vec<String> = arguments()
        .into_iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let (kind, kept, work, packed) = match given.as_slice() {
        [kind, kept, work] => (kind, kept, work, None),
        [kind, kept, work, packed] => (kind, kept, work, Some(packed)),
        _ => return usage(),
    };
    match scanned(kind, kept, work, packed)
        .and_then(|()| Ok(standard_output().write(&format!("{kind} work {work}\n"))?))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            say_if_anyone_listens(&format!("program_store_cost: {reason}"));
            ExitCode::FAILURE
        }
    }
}

fn usage() -> ExitCode {
    say_if_anyone_listens(
        "usage: program_store_cost KIND held|spilled WORK [STREAM]\n  Scans a file with a signature program that repeats one kind of work on the scan's\n  own byte store until limits.program-work, WORK units, ends it. KIND is one of the\n  loops of loops_over_tables.rs, loops_over_pipes.rs and loops_over_streams.rs in\n  crates/formats/examples/program_cost; the inflate and bzip2 loops decode what the\n  file STREAM holds. spilled gives the scan no room to hold a buffer's pages in\n  memory.",
    );
    ExitCode::from(2)
}

fn looped(kind: &str, packed: Option<&String>) -> Result<(SignatureProgram, Vec<u8>), Refused> {
    if let Some(program) = loops_over_tables::named(kind) {
        return Ok((program, Vec::new()));
    }
    let packed = packed
        .map(|packed| read_file(Path::new(packed)))
        .transpose()?;
    let looped = loops_over_pipes::named(kind)
        .or_else(|| loops_over_streams::named(kind))
        .or_else(|| loops_over_streams::decoding(kind, packed?))
        .ok_or("no such kind of work")?;
    Ok((looped.program, looped.object))
}

fn scanned(kind: &str, kept: &str, work: &str, packed: Option<&String>) -> Result<(), Refused> {
    let (program, mut object) = looped(kind, packed)?;
    object.extend_from_slice(FILE_THAT_IS_NO_TEXT);
    let (_, most_held) = WHERE_BUFFERS_ARE_KEPT
        .iter()
        .find(|(name, _)| *name == kept)
        .ok_or("buffers are held or spilled")?;
    let limits = Limits::default();
    let settings = ScanSettings {
        unsigned_programs: UnsignedPrograms::Run,
        limits: Limits {
            most_program_work: Some(work.parse()?),
            largest_program_state: Some(PROGRAM_STATE_BYTES),
            most_produced_bytes_held: most_held.or(limits.most_produced_bytes_held),
            ..limits
        },
        ..ScanSettings::default()
    };
    let bytes = image_running(program)?;
    let image = Image::open(&bytes).map_err(|_| "the image does not read back")?;
    let report = scan(&image, &object.as_slice(), &settings, &mut Unobserved);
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
    for kind in [
        ObjectKind::BinaryData,
        ObjectKind::Text,
        ObjectKind::TextUtf16LittleEndian,
        ObjectKind::TextUtf16BigEndian,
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
            })],
            conditions: &LogicalConditions::default(),
        })
        .map_err(|refused| format!("the trigger was not built: {refused:?}"))?;
    builder
        .finish()
        .map_err(|refused| format!("the image was not built: {refused:?}").into())
}

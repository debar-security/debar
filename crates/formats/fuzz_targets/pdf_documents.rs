#![forbid(unsafe_code)]
#![no_main]

use std::alloc::System;
use std::sync::OnceLock;

use cap::Cap;
use debar_fuzz::seen_alike_however_many_produced_bytes_are_held;
use debar_image::{
    Argument, ArgumentRange, Arithmetic, ByteSet, Category, DocumentCall, DocumentPhaseAnswers,
    HookRules, HostAnswers, HostCall, Image, ImageBuilder, Indicator, KindDescription, MagicTable,
    MaskedByte, NameClasses, ObjectKind, Operand, OwnBytes, Pattern, PatternElement,
    PatternOutcome, PatternSignature, Placement, PointerNumbering, ProgramBody, ProgramFunction,
    ProgramGlobals, ProgramInstruction, ProgramKind, ProgramRules, RecognitionRank, SectionRecord,
    SignatureGroup, SignatureProgram, TypingRules, Width, X86InstructionRecord,
};
use debar_scan::{
    DEFAULT_MOST_PRODUCED_BYTES_HELD, DeepestLevel, Facts, FinishedObject, FormatModules, Limits,
    Matching, ObjectObserver, ScanSettings, ScanTime, scan_with_modules,
};

#[global_allocator]
static ALLOCATOR: Cap<System> = Cap::new(System, usize::MAX);

const MEMORY_BOUND_BYTES: usize = 32 * 1024 * 1024;
const SETTINGS_BYTES: usize = 2;
const SMALLEST_ROOM_CHOSEN: u64 = 512;
const DEFAULT_ROOM_CHOSEN: u8 = 7;
const DOCUMENT_START: &[u8] = b"%PDF-1.4\n";
const GENERIC: SignatureGroup = SignatureGroup(0);
const DOCUMENTS: SignatureGroup = SignatureGroup(10);
const TEXT: SignatureGroup = SignatureGroup(7);
const DOCUMENT_ID: &str =
    "/ID [<62d0d1d2e3bfa0487ed425879477a8e4><62d0d1d2e3bfa0487ed425879477a8e4>]";
const SECURITY_HANDLERS: [&str; 3] = [
    "<< /Filter /Standard /Length 40 /O <c92422687facee686e373f10b5c7d04738053152f7e2ee30e11c69ec442576ab> /P -4 /R 2 /U <64b9966991e3651422aed66848edf9d378c13e20ea192796d2b5b4554d6b988c> /V 1 >>",
    "<< /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV2 /Length 16 >> >> /Filter /Standard /Length 128 /O <566fa873ee33c797cd3b904fdadf814afa34df9a38f6ed41b984e2c6da2aa6f5> /P -4 /R 4 /StmF /StdCF /StrF /StdCF /U <0c91f823bfd52a9cb6037c5cfdff5b450021446990b9e4114071a4d9104984c1> /V 4 >>",
    "<< /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV3 /Length 32 >> >> /Filter /Standard /Length 256 /O <4ff0ea2ff35b4f1171c9d1488bb44a19f0feab63ee0c2d0bce8620d01f2bd2be99333a56743de94cf6311364f5bca0cb> /OE <4ee68ad66d0112c4b22167685697a8fd4ed5689ba95c272af89716074e399c52> /P -4 /R 6 /StmF /StdCF /StrF /StdCF /U <aef169f7fffb89d8b6c8f16a95b7157dea1520d697dc8ab0a27efd7213976ee6535595213f4b35223e93ff230f49a7a7> /UE <3b4b1a8f6ad70c4f79ee7884842646e19d3b1631114678446d0bfa181e973aa9> /V 5 >>",
];

const GLOBALS: i32 = 7;
const BYTES_A_PROGRAM_READS: u32 = 24;
const WORDS_PAST_THE_HEADER: [u32; 3] = [12, 16, 20];
const RESULT_THAT_STOPS: u32 = 0x40;
const CONSTANTS_AT: u32 = 48;

fn program_rules() -> ProgramRules {
    let name_classes = NameClasses {
        by_prefix: Vec::new(),
        otherwise: Indicator::Strong,
    };
    ProgramRules {
        hooks: HookRules {
            result_that_stops: Some(RESULT_THAT_STOPS),
            host_answers: HostAnswers {
                document_phases: DocumentPhaseAnswers {
                    before_its_objects_are_found: 4,
                    its_objects_are_found: 1,
                    an_object_is_extracted: 2,
                    its_extraction_ended: 3,
                },
                ..HostAnswers::default()
            },
            name_classes: name_classes.clone(),
            ..HookRules::default()
        },
        pointers: PointerNumbering {
            globals: GLOBALS,
            first_buffer: 8,
            first_frame: -1,
            frame_step: -1,
            renumbered_on_return: true,
        },
        facts: Vec::new(),
        section_record: SectionRecord::default(),
        instruction_record: X86InstructionRecord::default(),
        largest_buffer: 1 << 30,
        most_active_frames: 16,
        largest_frame: 65_535,
        name_classes,
    }
}

const fn constant(index: u32) -> Operand {
    Operand::Frame(CONSTANTS_AT.wrapping_add(index.wrapping_mul(8)))
}

fn setting_the_flags_its_object_spells() -> SignatureProgram {
    let at = |offset: u32| u64::from(GLOBALS.cast_unsigned()) << 32 | u64::from(offset);
    let [of_the_document, of_the_choice, of_the_object] = WORDS_PAST_THE_HEADER;
    let word = Width::Word;
    let host = |call, first, count| ProgramInstruction::Host {
        call,
        width: word,
        destination: 40,
        arguments: ArgumentRange { first, count },
    };
    let load = |destination, address| ProgramInstruction::Load {
        width: word,
        destination,
        address,
    };
    let keep = |destination, value, bits| ProgramInstruction::Arithmetic {
        operation: Arithmetic::And,
        width: word,
        destination,
        left: Operand::Frame(value),
        right: bits,
    };
    let given = |value, width| Argument {
        value,
        width,
        to: 0,
    };
    SignatureProgram {
        identifier: "flags.cbc".to_owned(),
        kind: ProgramKind::Pdf,
        from_signed_container: true,
        triggered: false,
        proven_inert: false,
        body: Some(ProgramBody {
            globals: ProgramGlobals {
                length: BYTES_A_PROGRAM_READS,
                spans: Vec::new(),
            },
            functions: vec![ProgramFunction {
                frame_bytes: CONSTANTS_AT.saturating_add(56),
                constants_at: CONSTANTS_AT,
                constants: vec![
                    at(0),
                    u64::from(BYTES_A_PROGRAM_READS),
                    at(of_the_document),
                    at(of_the_choice),
                    at(of_the_object),
                    7,
                    0x7f,
                ],
                instructions: vec![
                    host(HostCall::ReadObject, 0, 2),
                    load(0, constant(2)),
                    load(8, constant(3)),
                    load(16, constant(4)),
                    host(HostCall::OnTheDocument(DocumentCall::SetFlags), 2, 1),
                    keep(24, 8, constant(5)),
                    host(HostCall::OnTheDocument(DocumentCall::SetObjectFlags), 3, 2),
                    keep(32, 8, constant(6)),
                    ProgramInstruction::Return {
                        width: word,
                        value: Operand::Frame(32),
                    },
                ],
                arguments: vec![
                    given(constant(0), Width::Double),
                    given(constant(1), word),
                    given(Operand::Frame(0), word),
                    given(Operand::Frame(24), word),
                    given(Operand::Frame(16), word),
                ],
            }],
        }),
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

fn describe(builder: &mut ImageBuilder, kind: ObjectKind, groups: Vec<SignatureGroup>) {
    builder.describe_object_kind(
        kind,
        KindDescription {
            format_name: format!("{kind:?}"),
            groups,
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

#[expect(clippy::unwrap_used)]
fn compiled_image(programs: Programs) -> &'static [u8] {
    static WITHOUT_PROGRAMS: OnceLock<Vec<u8>> = OnceLock::new();
    static CHANGING_FLAGS: OnceLock<Vec<u8>> = OnceLock::new();
    let image = match programs {
        Programs::None => &WITHOUT_PROGRAMS,
        Programs::ChangeFlags => &CHANGING_FLAGS,
    };
    image.get_or_init(|| {
        let mut builder = ImageBuilder::new();
        builder.set_typing(TypingRules {
            prefix_length: 1024,
            recognition_group: None,
            entries_beyond_the_reference: 0,
            recognition_beyond_the_reference: None,
            text_bytes: ByteSet::of(0x09..=0xff),
            wide_text_retry: None,
            most_found_at_offsets: 10,
        });
        builder.add_type_magic(MagicTable::Files, 0, DOCUMENT_START, ObjectKind::Pdf);
        describe(&mut builder, ObjectKind::Pdf, vec![GENERIC, DOCUMENTS]);
        describe(&mut builder, ObjectKind::Untyped, vec![GENERIC]);
        describe(&mut builder, ObjectKind::BinaryData, vec![GENERIC]);
        describe(&mut builder, ObjectKind::Text, vec![GENERIC, TEXT]);
        for (group, body, name) in [
            (DOCUMENTS, b"/JavaScript".as_slice(), "Test.InTheDocument"),
            (GENERIC, b"decoded".as_slice(), "Test.Decoded"),
            (TEXT, b"page text".as_slice(), "Test.PageText"),
        ] {
            builder
                .add_pattern_signature(&PatternSignature {
                    group,
                    category: Category::Malware,
                    placement: Placement::Anywhere,
                    report_rank: 0,
                    pattern: &exact(body),
                    outcome: PatternOutcome::Detection {
                        name,
                        indicator: Indicator::Strong,
                    },
                })
                .unwrap();
        }
        if programs == Programs::ChangeFlags {
            builder.set_program_rules(program_rules());
            builder
                .add_signature_program(setting_the_flags_its_object_spells())
                .unwrap();
        }
        builder.finish().unwrap()
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Programs {
    None,
    ChangeFlags,
}

struct Bounds {
    deepest_level: u32,
}

impl ObjectObserver for Bounds {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        assert!(
            object.depth <= self.deepest_level,
            "an object at depth {} is beyond the deepest level {}",
            object.depth,
            self.deepest_level
        );
    }
}

#[expect(clippy::unwrap_used)]
fn deepest_level(level: u32) -> DeepestLevel {
    DeepestLevel::new(level).unwrap()
}

#[expect(clippy::unwrap_used)]
fn opened_image(programs: Programs) -> Image<'static> {
    Image::open(compiled_image(programs)).unwrap()
}

#[expect(clippy::unwrap_used)]
fn set_memory_limit(bytes: usize) {
    ALLOCATOR.set_limit(bytes).unwrap();
}

fn fuzzed(input: &[u8]) {
    let Some((chosen, rest)) = input.split_first_chunk::<SETTINGS_BYTES>() else {
        return;
    };
    let [flags, scan_kilobytes] = *chosen;
    let limits = Limits {
        longest_scan: Some(ScanTime::from_milliseconds(1_000)),
        largest_scan: Some(1024u64.saturating_mul(u64::from(scan_kilobytes).saturating_add(1))),
        deepest_level: deepest_level(u32::from(flags >> 4) % 4),
        most_produced_bytes_held: Some(match (flags >> 1) & 7 {
            DEFAULT_ROOM_CHOSEN => DEFAULT_MOST_PRODUCED_BYTES_HELD,
            smaller => SMALLEST_ROOM_CHOSEN << smaller,
        }),
        ..Limits::default()
    };
    let settings = ScanSettings {
        matching: if flags & 1 == 1 {
            Matching::EveryMatch
        } else {
            Matching::FirstMatch
        },
        facts: Facts::Gathered,
        limits,
        ..ScanSettings::default()
    };
    let mut document = [DOCUMENT_START, rest].concat();
    if let Some(handler) = usize::from(flags >> 6)
        .checked_sub(1)
        .and_then(|chosen| SECURITY_HANDLERS.get(chosen))
    {
        document.extend_from_slice(
            format!("\n65000 0 obj\n{handler}\nendobj\ntrailer\n<< /Encrypt 65000 0 R {DOCUMENT_ID} >>\nstartxref\n0\n%%EOF\n")
                .as_bytes(),
        );
    }
    for programs in [Programs::None, Programs::ChangeFlags] {
        scanned_within_bounds(&opened_image(programs), &document, &settings);
    }
}

fn scanned_within_bounds(image: &Image<'_>, document: &[u8], settings: &ScanSettings<'_>) {
    let mut bounds = Bounds {
        deepest_level: settings.limits.deepest_level.level(),
    };
    set_memory_limit(ALLOCATOR.allocated().saturating_add(MEMORY_BOUND_BYTES));
    let report = scan_with_modules(
        image,
        &document,
        settings,
        FormatModules::built_in(),
        &mut bounds,
    );
    drop(report);
    seen_alike_however_many_produced_bytes_are_held(settings, |settings, observer| {
        scan_with_modules(
            image,
            &document,
            settings,
            FormatModules::built_in(),
            observer,
        )
    });
    set_memory_limit(usize::MAX);
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}

#![forbid(unsafe_code)]
#![no_main]

use debar_image::{
    ByteSet, Category, CertificateRule, CertificateTrust, ContentSubsignature, Digest,
    DigestAlgorithm, EngineFeature, ExecutableAnchor, Expression, HashPurpose, HashSignature,
    HashedSize, HookRules, IconGroups, IconMetrics, IconSignature, Image, ImageBuilder, Indicator,
    KindDescription, LogicalConditions, LogicalOutcome, LogicalSignature, MacroGroup,
    MacroSubsignature, MagicTable, MaskedByte, NameClasses, ObjectKind, OwnBytes, PartMemory,
    PartitionKey, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    PointerNumbering, ProgramBody, ProgramFunction, ProgramGlobals, ProgramInstruction,
    ProgramKind, ProgramRules, ProgramsMalformed, RecognitionRank, SectionRecord, SignatureGroup,
    SignatureProgram, SignaturePrograms, Subsignature, TypeFinding, TypingRules, UrlList,
    UrlPattern, UrlRule, UrlVerdict, WideTextRetry, Width, X86InstructionRecord,
};
use debar_matching::{
    ExecutableLayout, ExecutableSection, GroupSelection, ObjectContext, PatternRequest,
    PatternScan, PatternSettings, PlacesMarked, UnwantedCategories,
};
use debar_platform::input::ObjectBytes;

const GENERIC: SignatureGroup = SignatureGroup(0);
const EXECUTABLES: SignatureGroup = SignatureGroup(1);
const RECOGNITION: SignatureGroup = SignatureGroup(2);

const SIGNATURE_COUNT: u8 = 24;

fn digest(seed: u8) -> [u8; 16] {
    let mut bytes = [seed; 16];
    bytes[0] = seed.wrapping_mul(37);
    bytes
}

fn add_carried_sections(builder: &mut ImageBuilder) {
    builder.set_engine_features(&[
        EngineFeature::ArchiveZip,
        EngineFeature::DocumentHtml,
        EngineFeature::PhishingEngine,
    ]);
    builder.add_certificate_rule(CertificateRule {
        reported_name: "Fuzz.Certificate".to_owned(),
        indicator: Indicator::Strong,
        trust: CertificateTrust::Blocked,
        subject: [1; 20],
        serial: [2; 20],
        compares_serial: true,
        modulus: vec![0xc0, 0xff, 0xee],
        exponent: 65_537,
        code_signing: true,
        time_stamping: false,
        certificate_signing: false,
        not_before: 0,
    });
    builder.set_icon_groups(IconGroups {
        first: vec![b"MS".to_vec()],
        second: vec![b"IE".to_vec()],
        signatures: vec![IconSignature {
            name: "Fuzz.Icon".to_owned(),
            first_group: 0,
            second_group: 0,
            metrics: IconMetrics::default(),
        }],
    });
    builder.add_url_rule(UrlRule {
        list: UrlList::Monitored,
        pattern: UrlPattern::Host(b"example.com/".to_vec()),
        never_matches: false,
    });
    builder.add_url_rule(UrlRule {
        list: UrlList::Allowed,
        pattern: UrlPattern::Digest {
            digest: vec![0xab; 32],
            verdict: UrlVerdict::Allowed,
        },
        never_matches: false,
    });
    builder.set_program_rules(ProgramRules {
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
        most_active_frames: 16,
        largest_frame: 1_024,
        name_classes: NameClasses {
            by_prefix: Vec::new(),
            otherwise: Indicator::Strong,
        },
    });
    let _ = builder.add_signature_program(SignatureProgram {
        identifier: "fuzz.cbc".to_owned(),
        kind: ProgramKind::Logical,
        from_signed_container: false,
        triggered: true,
        proven_inert: false,
        body: Some(ProgramBody {
            globals: ProgramGlobals {
                length: 8,
                spans: Vec::new(),
            },
            functions: vec![ProgramFunction {
                frame_bytes: 8,
                constants_at: 0,
                constants: vec![7],
                instructions: vec![ProgramInstruction::Return {
                    width: Width::Word,
                    value: debar_image::Operand::Frame(0),
                }],
                arguments: Vec::new(),
            }],
        }),
    });
}

fn valid_image() -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    add_hash_signatures(&mut builder);
    add_pattern_signatures(&mut builder);
    add_a_macro_and_the_bodies_of_its_group(&mut builder);
    describe_executables(&mut builder);
    add_carried_sections(&mut builder);
    builder.finish().unwrap_or_default()
}

fn add_hash_signatures(builder: &mut ImageBuilder) {
    let names: Vec<String> = (0..SIGNATURE_COUNT)
        .map(|index| format!("Fuzz.Name-{index}"))
        .collect();
    for (index, name) in (0..SIGNATURE_COUNT).zip(&names) {
        let size = if index % 5 == 0 {
            HashedSize::Any
        } else {
            HashedSize::Exactly(u32::from(index % 4) + 1)
        };
        let _ = builder.add_hash_signature(&HashSignature {
            purpose: HashPurpose::WholeObjectDetection,
            category: Category::Malware,
            size,
            digest: Digest::Md5(digest(index)),
            name,
            indicator: Indicator::Strong,
        });
    }
}

fn exact(text: &[u8]) -> Vec<PatternElement> {
    text.iter()
        .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
        .collect()
}

fn add_pattern_signatures(builder: &mut ImageBuilder) {
    let mut chained = exact(b"fuzz");
    chained.push(PatternElement::Gap {
        minimum: 0,
        maximum: None,
    });
    chained.extend(exact(b"zzuf"));
    chained.push(PatternElement::PartBreak {
        minimum: 1,
        maximum: Some(9),
    });
    chained.extend(exact(b"ab"));
    let patterns = [
        (
            Pattern {
                before: None,
                elements: chained,
                after: None,
            },
            Placement::Anywhere,
        ),
        (
            Pattern {
                before: None,
                elements: exact(b"head"),
                after: None,
            },
            Placement::FromStart {
                distance: 0,
                shift: 4,
            },
        ),
        (
            Pattern {
                before: None,
                elements: exact(b"xy"),
                after: None,
            },
            Placement::BeforeEnd {
                distance: 2,
                shift: 0,
            },
        ),
    ];
    for ((pattern, placement), name) in patterns.iter().zip(["Fuzz.A", "Fuzz.B", "Fuzz.C"]) {
        let _ = builder.add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: *placement,
            report_rank: 0,
            pattern,
            outcome: PatternOutcome::Detection {
                name,
                indicator: Indicator::Strong,
            },
        });
    }
    let _ = builder.add_pattern_signature(&PatternSignature {
        group: EXECUTABLES,
        category: Category::Malware,
        placement: Placement::InExecutable {
            anchor: ExecutableAnchor::SectionStart {
                section: 0,
                distance: 1,
            },
            shift: 3,
        },
        report_rank: 0,
        pattern: &Pattern {
            before: None,
            elements: exact(b"of a"),
            after: None,
        },
        outcome: PatternOutcome::Detection {
            name: "Fuzz.D",
            indicator: Indicator::Strong,
        },
    });
    let _ = builder.add_pattern_signature(&PatternSignature {
        group: RECOGNITION,
        category: Category::Malware,
        placement: Placement::Anywhere,
        report_rank: 0,
        pattern: &Pattern {
            before: None,
            elements: exact(b"zzuf"),
            after: None,
        },
        outcome: PatternOutcome::TypeFound(TypeFinding {
            found: ObjectKind::Html,
            required: None,
        }),
    });
    builder.set_part_memory(GENERIC, PartMemory::FirstAndLatestEnds { latest: 8 });
}

fn add_a_macro_and_the_bodies_of_its_group(builder: &mut ImageBuilder) {
    let Some(group) = MacroGroup::numbered(3) else {
        return;
    };
    let matched = |index| Box::new(Expression::Subsignature { index, count: None });
    let pattern = |text: &[u8]| Pattern {
        before: None,
        elements: exact(text),
        after: None,
    };
    let in_two_parts = |first: &[u8], second: &[u8]| {
        let mut elements = exact(first);
        elements.push(PatternElement::PartBreak {
            minimum: 0,
            maximum: Some(9),
        });
        elements.extend(exact(second));
        Pattern {
            before: None,
            elements,
            after: None,
        }
    };
    let _ = builder.add_logical_signature(&LogicalSignature {
        outcome: LogicalOutcome::Detection,
        group: GENERIC,
        category: Category::Malware,
        name: "Fuzz.E",
        indicator: Indicator::Strong,
        expression: &Expression::All(matched(0), matched(1)),
        subsignatures: &[
            Subsignature::Content(ContentSubsignature {
                in_either_case: false,
                placement: Placement::Anywhere,
                patterns: vec![in_two_parts(b" a", b"uz")],
            }),
            Subsignature::Macro(MacroSubsignature {
                group,
                minimum: 2,
                maximum: 5,
            }),
        ],
        conditions: &LogicalConditions::default(),
    });
    for body in [pattern(b"fu"), in_two_parts(b"ab", b"zz")] {
        let _ = builder.add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &body,
            outcome: PatternOutcome::SeenByMacros(group),
        });
    }
}

fn describe_executables(builder: &mut ImageBuilder) {
    builder.describe_object_kind(
        ObjectKind::WindowsExecutable,
        KindDescription {
            format_name: "executable".to_owned(),
            groups: vec![EXECUTABLES, GENERIC],
            recognition: RecognitionRank {
                priority: 7,
                always_replaces: true,
                left_for_the_full_scan: false,
                ends_recognition: false,
                ..RecognitionRank::default()
            },
            own_bytes: OwnBytes::Matched {
                as_kind: None,
                recognising_types: true,
            },
            matched_again_as: None,
            found_at_an_offset: None,
            found_in_full_scan_retypes: vec![ObjectKind::Text],
            executable: true,
        },
    );
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        most_found_at_offsets: 10,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: Some(WideTextRetry {
            found: ObjectKind::Html,
            becomes: ObjectKind::HtmlUtf16,
            in_a_marked_encoding_becomes: Some(ObjectKind::Html),
        }),
    });
    builder.add_type_magic(MagicTable::Files, 0, b"head", ObjectKind::WindowsExecutable);
}

const OBJECT: &[u8] = b"head of a fuzz object, zzuf, a-ab and more; it ends xy";

fn fuzzed(data: &[u8]) {
    let mut bytes = valid_image();
    let Ok(sections) = Image::open(&bytes).map(|image| image.sections().to_vec()) else {
        return;
    };
    let section_bytes: Vec<usize> = sections
        .iter()
        .flat_map(|section| section.range.clone())
        .collect();
    let (changes, _) = data.as_chunks::<3>();
    for &[low, high, flip] in changes {
        let at = usize::from(u16::from_le_bytes([low, high]));
        let byte_to_flip = at
            .checked_rem(section_bytes.len())
            .and_then(|at| section_bytes.get(at))
            .and_then(|offset| bytes.get_mut(*offset));
        if let Some(byte) = byte_to_flip {
            *byte ^= flip;
        }
    }
    let Ok(image) = Image::open(&bytes) else {
        return;
    };
    let key = PartitionKey {
        purpose: HashPurpose::WholeObjectDetection,
        category: Category::Malware,
        algorithm: DigestAlgorithm::Md5,
    };
    let _ = image.databases();
    if let Ok(Some(features)) = image.engine_features() {
        let _ = features.enabled().count();
    }
    if let Ok(Some(rules)) = image.certificate_rules() {
        let _ = rules.rules().count();
    }
    let _ = image.icon_groups();
    if let Ok(Some(rules)) = image.url_rules() {
        let _ = rules.rules().count();
    }
    if let Ok(Some(programs)) = image.signature_programs() {
        let _ = every_part_of(&programs);
    }
    if let Ok(Some(kinds)) = image.object_kinds() {
        let _ = kinds.describe(ObjectKind::WindowsExecutable);
        let _ = kinds.described().count();
    }
    if let Ok(Some(magic)) = image.type_magic() {
        let _ = magic.first_match(MagicTable::Files, OBJECT);
    }
    let settings = PatternSettings {
        bounds: &debar_matching::MatchingBounds::DEFAULT,
        potentially_unwanted: true,
        unwanted_categories: UnwantedCategories::Every,
        every_match: true,
        largest_object_for_regular_expressions: None,
        most_files: None,
        most_extra_files: None,
        most_held_for_finds: None,
    };
    let request = PatternRequest {
        selection: GroupSelection::ForKindRecognisingTypes(ObjectKind::WindowsExecutable),
        settings,
        object_length: ObjectBytes::length(OBJECT),
        context: ObjectContext::TOP_LEVEL,
        image_fuzzy_hash: None,
    };
    let layout = || {
        Ok(Some(ExecutableLayout {
            entry_point: 3,
            sections: vec![ExecutableSection {
                start: 4,
                length: 9,
            }],
            version_information: PlacesMarked::default(),
        }))
    };
    if let Ok(mut scan) = PatternScan::new(&image, request, OBJECT, layout) {
        for chunk in OBJECT.chunks(5) {
            if scan.feed(chunk).is_err() {
                break;
            }
        }
        let _ = scan.finish();
    }
    if let Some(partition) = image.hash_partition(key) {
        for index in 0..SIGNATURE_COUNT {
            if let Ok(Some(name)) =
                partition.lookup_exact_size(u32::from(index % 4) + 1, &digest(index))
            {
                let _ = image.signature_name(name);
            }
            if let Ok(Some(name)) = partition.lookup_any_size(&digest(index)) {
                let _ = image.signature_name(name);
            }
        }
    }
}

#[allow(clippy::disallowed_types)]
mod entry {
    libfuzzer_sys::fuzz_target!(|data: &[u8]| super::fuzzed(data));
}

fn every_part_of(programs: &SignaturePrograms<'_>) -> Result<(), ProgramsMalformed> {
    for program in programs.programs() {
        let Some(body) = program?.body else {
            continue;
        };
        for span in body.globals.spans() {
            span?;
        }
        for function in body.functions() {
            let Ok(function) = function else {
                continue;
            };
            let _ = function.constants().count();
            for index in 0..u32::try_from(function.instruction_count()).unwrap_or(u32::MAX) {
                let _ = function.instruction(index);
                let _ = function.argument(index);
            }
        }
    }
    Ok(())
}

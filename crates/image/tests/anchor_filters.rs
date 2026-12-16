#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use debar_image::{
    ByteSet, Category, Image, ImageBuilder, LongAnchorTable, MaskedByte, MatchingPass, ObjectKind,
    Pattern, PatternElement, PatternOutcome, PatternSignature, Placement, SignatureGroup,
    TypeFinding, TypingRules,
};

const RECOGNITION: SignatureGroup = SignatureGroup(15);
const SPACES: [u8; 4] = [b' '; 4];
const ZEROS: [u8; 4] = [0; 4];

fn exactly(bytes: &[u8]) -> Pattern {
    Pattern {
        before: None,
        elements: bytes
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    }
}

fn add_anywhere(
    builder: &mut ImageBuilder,
    group: SignatureGroup,
    bytes: &[u8],
    found: ObjectKind,
) {
    builder
        .add_pattern_signature(&PatternSignature {
            group,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &exactly(bytes),
            outcome: PatternOutcome::TypeFound(TypeFinding {
                found,
                required: None,
            }),
        })
        .unwrap();
}

fn recognising_types() -> ImageBuilder {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 16,
        recognition_group: Some(RECOGNITION),
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of(0x20..=0x7e),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    builder
}

fn passes_without_an_anchor(table: &LongAnchorTable<'_>, run: [u8; 4]) -> bool {
    !table.is_empty() && table.filter().may_hold(u32::from_le_bytes(run)) && {
        let mut found = false;
        table.each_anchored(run, |_| found = true);
        !found
    }
}

#[test]
fn the_rar_marks_leave_runs_of_spaces_and_zeros_out_of_the_type_recognition_filter() {
    let mut builder = recognising_types();
    add_anywhere(
        &mut builder,
        RECOGNITION,
        b"Rar!\x1a\x07\x01\x00",
        ObjectKind::Rar5SelfExtracting,
    );
    add_anywhere(
        &mut builder,
        RECOGNITION,
        b"Rar!\x1a\x07\x00",
        ObjectKind::Rar,
    );
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let group = image.pattern_group(RECOGNITION).unwrap().unwrap();
    let table = group.anchor_tables(MatchingPass::Main).exact_long();

    for run in [SPACES, ZEROS] {
        assert!(!passes_without_an_anchor(&table, run), "{run:02x?}");
    }
}

#[test]
fn runs_of_spaces_and_zeros_pass_no_long_anchor_filter_whatever_the_patterns() {
    let mut state: u64 = 0x616e_6368_6f72;
    let mut next_byte = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        state.to_le_bytes()[7]
    };
    for patterns in (1..=64).map(|step| step * 17) {
        let mut builder = recognising_types();
        for _ in 0..patterns {
            let bytes: Vec<u8> = (0..8).map(|_| next_byte()).collect();
            add_anywhere(&mut builder, RECOGNITION, &bytes, ObjectKind::Rar);
        }
        let bytes = builder.finish().unwrap();
        let image = Image::open(&bytes).unwrap();
        let group = image.pattern_group(RECOGNITION).unwrap().unwrap();
        let tables = group.anchor_tables(MatchingPass::Main);
        for table in [tables.exact_long(), tables.folded_long()] {
            for run in [SPACES, ZEROS] {
                assert!(
                    !passes_without_an_anchor(&table, run),
                    "{patterns} patterns, {run:02x?}"
                );
            }
        }
    }
}

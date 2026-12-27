#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use debar_clamav_signatures::{
    Account, DatabaseError, DatabaseFile, LineOutcome, MalformedBody, MalformedExpression,
    MalformedLogicalLine, MalformedSubsignature, compile,
};
use debar_image::{
    IconGroup, IconGroupNames, Image, ImageBuilder, InclusiveRange, KindCondition,
    LogicalSignatureId, ObjectKind, SignatureGroup, UnwantedCategory,
};

const GENERIC: SignatureGroup = SignatureGroup(0);

fn compile_ldb(name: &str, text: &str) -> Result<(Vec<u8>, Account), DatabaseError> {
    let files = [DatabaseFile {
        name,
        contents: text.as_bytes(),
    }];
    let mut builder = ImageBuilder::new();
    let account = compile(&files, &mut builder)?;
    Ok((builder.finish().unwrap(), account))
}

fn outcomes(text: &str) -> Vec<LineOutcome> {
    compile_ldb("test.ldb", text).unwrap().1.files[0]
        .lines
        .clone()
}

fn malformed(text: &str) -> MalformedLogicalLine {
    match compile_ldb("test.ldb", text) {
        Err(DatabaseError::MalformedLogicalLine { reason, .. }) => reason,
        other => panic!("expected a malformed line, got {other:?}"),
    }
}

fn holds(expression: &str, subsignatures: usize, counts: &[u64]) -> bool {
    let bodies = vec!["41424344"; subsignatures].join(";");
    let (bytes, _) = compile_ldb(
        "test.ldb",
        &format!("Test.L;Target:0;{expression};{bodies}\n"),
    )
    .unwrap();
    let image = Image::open(&bytes).unwrap();
    let group = image.logical_group(GENERIC).unwrap().unwrap();
    let record = group.signature(LogicalSignatureId(0)).unwrap();
    group
        .expression_holds(LogicalSignatureId(0), &record, |index| {
            counts[usize::from(index)]
        })
        .unwrap()
}

#[test]
fn every_logical_line_has_one_outcome() {
    let text = "\
#a comment
Test.Engine;Engine:51-233,Target:0;0;41424344
Test.Target15;Target:15;0;41424344
Test.Unknown;Target:0,Colour:red;0;41424344
Test.UnknownType;Engine:51-255,Target:0,Container:CL_TYPE_NONSENSE;0;41424344
Test.Regex;Target:0;0&1;41424344;0/abc/
Test.Backreference;Target:0;0&1;41424344;0/(a)\\1/
Test.Macro;Target:0;0&1;41424344;${1-2}0$
Test.Compiled;Engine:51-255,Target:0;0&1;41424344;45464748::i
";
    assert_eq!(
        outcomes(text),
        [
            LineOutcome::Comment,
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::TargetNotLoaded,
            LineOutcome::NotLoaded,
            LineOutcome::NotLoaded,
            LineOutcome::Compiled,
            LineOutcome::Compiled,
            LineOutcome::Compiled,
            LineOutcome::Compiled,
        ]
    );
}

#[test]
fn an_unparenthesised_chain_splits_at_its_first_operator() {
    assert!(holds("0|1&2", 3, &[1, 0, 0]));
    assert!(!holds("0&1|2", 3, &[0, 0, 1]));
    assert!(holds("0&1|2", 3, &[1, 0, 1]));
}

#[test]
fn a_parenthesised_chain_splits_at_its_last_operator() {
    assert!(holds("(0&1|2)", 3, &[0, 0, 1]));
    assert!(!holds("(0|1&2)", 3, &[1, 0, 0]));
}

#[test]
fn count_modifiers_compare_a_leaf_or_a_block() {
    assert!(holds("0>2", 1, &[3]));
    assert!(!holds("0>2", 1, &[2]));
    assert!(holds("0=0&1", 2, &[0, 1]));
    assert!(holds("(0|1)>1,2", 2, &[1, 1]));
    assert!(!holds("(0|1)>1,2", 2, &[2, 0]));
    assert!(holds("0=1,2", 1, &[1]));
}

#[test]
fn text_after_a_leaf_index_that_is_not_a_modifier_is_ignored() {
    assert!(holds("0:0&1", 2, &[1, 1]));
}

#[test]
fn a_number_in_an_expression_ends_at_the_first_byte_that_is_no_digit_spaces_included() {
    for (expression, subsignatures, counts, holding) in [
        ("0 1&2", 3, &[1, 0, 1][..], true),
        ("0 1&2", 3, &[0, 1, 1], false),
        ("0 7", 1, &[1], true),
        ("0 7>0", 1, &[1], true),
        ("0 7>1", 1, &[1], false),
        ("0>2 9", 1, &[3], true),
        ("0> 2", 1, &[2], false),
        ("0=+2x", 1, &[2], true),
        (" 0 |\t1 ", 2, &[0, 1], true),
        ("( 0 | 1 )", 2, &[0, 1], true),
        ("(0|1)> 1", 2, &[1, 1], true),
        ("(0|1)> 1", 2, &[1, 0], false),
        ("((0 7|1)>1)", 2, &[1, 1], true),
        ("4294967296", 1, &[1], true),
    ] {
        assert_eq!(
            holds(expression, subsignatures, counts),
            holding,
            "{expression} over {counts:?}"
        );
    }
}

#[test]
fn a_leaf_whose_last_mark_is_a_closing_parenthesis_before_a_number_never_holds() {
    for expression in ["0()1", "0>0(3)1", "0(1)2"] {
        for count in [0, 1, 3] {
            assert!(!holds(expression, 1, &[count]), "{expression} over {count}");
        }
    }
    assert!(holds("0(1)>0", 1, &[1]));
}

#[test]
fn text_around_a_group_or_after_its_count_fails_the_compile() {
    for expression in [
        " (0|1)",
        "(0|1) ",
        "(0|1) &0",
        "(0|1) >0",
        "(0|1)>0 ",
        "(0|1)>  0",
        "(0|1)>0x",
        "(0|1)>0, 1",
        "(0|1)(0)",
        "0(1|0)",
        "(0) ",
        "((0|1))>0",
        "0)&1",
        "(0&)",
        "()",
        "",
        " ",
    ] {
        let line = format!("T;Target:0;{expression};41424344;45464748\n");
        assert!(
            matches!(malformed(&line), MalformedLogicalLine::Expression(_)),
            "{expression}"
        );
    }
}

#[test]
fn a_malformed_expression_or_count_fails_the_compile() {
    for (text, reason) in [
        (
            "T;Target:0;(0&1;41424344;45464748\n",
            MalformedLogicalLine::Expression(MalformedExpression::UnbalancedParentheses),
        ),
        (
            "T;Target:0;(0)=1;41424344\n",
            MalformedLogicalLine::Expression(MalformedExpression::ModifierOnAGroupWithoutOperator),
        ),
        (
            "T;Target:0;0&1;41424344\n",
            MalformedLogicalLine::SubsignatureCountDisagrees { named: 2, given: 1 },
        ),
        (
            "T;Target:0;0;41424344;45464748\n",
            MalformedLogicalLine::SubsignatureCountDisagrees { named: 1, given: 2 },
        ),
        ("T;Target:0;0\n", MalformedLogicalLine::TooFewFields),
        (
            "T;Engine:51-255;0;41424344\n",
            MalformedLogicalLine::NoTarget,
        ),
        (
            "T;Target:0,Engine:51-255;0;41424344\n",
            MalformedLogicalLine::EngineNotFirst,
        ),
        (
            "T;Target:0,FileSize:1-9;0;41424344\n",
            MalformedLogicalLine::AttributeNeedsEngine,
        ),
        (
            "T;Engine:51-255,Target:0,FileSize:9;0;41424344\n",
            MalformedLogicalLine::MalformedAttribute,
        ),
        (
            "T;Engine:51-255,Target:0,IconGroup1:x;0;41424344\n",
            MalformedLogicalLine::IconGroupOnTarget { target: 0 },
        ),
        (";Target:0;0;41424344\n", MalformedLogicalLine::EmptyName),
        (
            "T;Target:0;0;41424344::z\n",
            MalformedLogicalLine::Subsignature {
                index: 0,
                reason: MalformedSubsignature::UnknownModifier(b'z'),
            },
        ),
    ] {
        assert_eq!(malformed(text), reason, "{text}");
    }
}

#[test]
fn a_line_skipped_by_its_engine_range_still_fails_on_a_bad_expression() {
    assert!(matches!(
        malformed("T;Engine:300-400,Target:0;0&;41424344\n"),
        MalformedLogicalLine::Expression(_)
    ));
    assert_eq!(
        outcomes("T;Engine:300-400,Target:0;0;zz\n"),
        [LineOutcome::OutsideFunctionalityLevel]
    );
}

#[test]
fn a_two_byte_subsignature_body_loads() {
    assert_eq!(outcomes("T;Target:0;0;4142\n"), [LineOutcome::Compiled]);
}

#[test]
fn no_alternatives_are_an_element_a_prefilter_is_made_from_beside_a_modifier() {
    let skipped = "(41|61)(4243|4445)4647";
    let between = "41(41|61)4243";
    for (body, target, loads) in [
        (skipped.to_owned(), 0, false),
        (format!("{skipped}::"), 0, false),
        (format!("{skipped}::i"), 0, true),
        (format!("{skipped}::a"), 0, true),
        (format!("{skipped}::f"), 0, true),
        (format!("{skipped}::w"), 0, true),
        (format!("{skipped}::wa"), 0, true),
        (format!("4142*{skipped}::i"), 0, true),
        (between.to_owned(), 0, true),
        (format!("{between}::w"), 0, true),
        (format!("{between}::i"), 0, false),
        (format!("{between}::a"), 0, false),
        (format!("{between}::f"), 0, false),
        (format!("{between}::wa"), 0, false),
        (format!("{between}::i"), 3, true),
        ("41(41|)4243".to_owned(), 0, false),
        ("41(41|)4243::i".to_owned(), 0, false),
        ("41(41|)4243::w".to_owned(), 0, true),
        ("(41|)(4243|4445)4647::i".to_owned(), 0, true),
        ("(41|)42(4243|4445)4647::i".to_owned(), 0, false),
    ] {
        let line = format!("T;Target:{target};0;{body}\n");
        if loads {
            assert_eq!(outcomes(&line), [LineOutcome::Compiled], "{line}");
        } else {
            assert_eq!(
                malformed(&line),
                MalformedLogicalLine::Subsignature {
                    index: 0,
                    reason: MalformedSubsignature::Body(MalformedBody::NoPrefilterInPart),
                },
                "{line}"
            );
        }
    }
}

#[test]
fn conditions_are_kept_with_the_signature() {
    let (bytes, _) = compile_ldb(
        "test.ldb",
        "T;Engine:51-255,Target:1,FileSize:10-20,Container:CL_TYPE_ZIP,Intermediates:CL_TYPE_ANY>CL_TYPE_ZIP,NumberOfSections:2-3,HandlerType:CL_TYPE_PDF;0;41424344\n",
    )
    .unwrap();
    let image = Image::open(&bytes).unwrap();
    let group = image.logical_group(SignatureGroup(1)).unwrap().unwrap();
    let record = group.signature(LogicalSignatureId(0)).unwrap();
    let conditions = group.conditions(&record).unwrap().unwrap();
    assert_eq!(
        conditions.file_size,
        Some(InclusiveRange {
            lowest: 10,
            highest: 20
        })
    );
    assert_eq!(
        conditions.container,
        Some(KindCondition::Kind(ObjectKind::Zip))
    );
    assert_eq!(
        conditions.intermediates,
        [KindCondition::AnyKind, KindCondition::Kind(ObjectKind::Zip)]
    );
    assert_eq!(
        conditions.number_of_sections,
        Some(InclusiveRange {
            lowest: 2,
            highest: 3
        })
    );
    assert_eq!(conditions.handler_type, Some(ObjectKind::Pdf));
}

#[test]
fn an_icon_group_of_a_star_is_any_group_and_a_name_is_that_group() {
    let (bytes, _) = compile_ldb(
        "test.ldb",
        "Star;Engine:51-255,Target:1,IconGroup1:*;0;41424344\n\
         Named;Engine:51-255,Target:1,IconGroup2:SOME;0;41424344\n",
    )
    .unwrap();
    let image = Image::open(&bytes).unwrap();
    let group = image.logical_group(SignatureGroup(1)).unwrap().unwrap();
    let icon_groups = |id| {
        let record = group.signature(LogicalSignatureId(id)).unwrap();
        group.conditions(&record).unwrap().unwrap().icon_groups
    };
    assert_eq!(
        icon_groups(0),
        IconGroupNames {
            first: Some(IconGroup::Any),
            second: None,
        }
    );
    assert_eq!(
        icon_groups(1),
        IconGroupNames {
            first: None,
            second: Some(IconGroup::Named(b"SOME".as_slice())),
        }
    );
}

#[test]
fn icon_group_names_are_kept_byte_for_byte_in_both_files() {
    let icons = [
        b"Icon.Raw:".as_slice(),
        &[0xC3],
        b":G2:10fe80404fe80804fe80408000000000004000000800ff0000ff0400ff0800ff0000ff0400ff08008c03098c09098c030303060608000013000b64000019\n",
    ]
    .concat();
    let logical = [
        b"Raw;Engine:51-255,Target:1,IconGroup1:".as_slice(),
        &[0xC3],
        b";0;41424344\n",
    ]
    .concat();
    let files = [
        DatabaseFile {
            name: "test.idb",
            contents: &icons,
        },
        DatabaseFile {
            name: "test.ldb",
            contents: &logical,
        },
    ];
    let mut builder = ImageBuilder::new();
    compile(&files, &mut builder).unwrap();
    let bytes = builder.finish().unwrap();
    let image = Image::open(&bytes).unwrap();
    let groups = image.icon_groups().unwrap().unwrap();
    assert_eq!(groups.first, [vec![0xC3]]);
    let group = image.logical_group(SignatureGroup(1)).unwrap().unwrap();
    let record = group.signature(LogicalSignatureId(0)).unwrap();
    let conditions = group.conditions(&record).unwrap().unwrap();
    assert_eq!(
        conditions.icon_groups.first,
        Some(IconGroup::Named([0xC3].as_slice()))
    );
}

#[test]
fn a_potentially_unwanted_line_is_kept_with_its_category() {
    let (bytes, account) = compile_ldb(
        "test.ldu",
        "PUA.Win.Packer.Thing-1;Target:0;0;41424344\nPUA.Lonely;Target:0;0;45464748\n",
    )
    .unwrap();
    assert_eq!(
        account.files[0].kind,
        "logical signatures, potentially unwanted"
    );
    let image = Image::open(&bytes).unwrap();
    let group = image.logical_group(GENERIC).unwrap().unwrap();
    let categories: Vec<Option<UnwantedCategory<'_>>> = (0..2)
        .map(|id| {
            let record = group.signature(LogicalSignatureId(id)).unwrap();
            image.unwanted_category(record.name).unwrap()
        })
        .collect();
    assert_eq!(
        categories,
        [
            Some(UnwantedCategory::Named(".Win.Packer.")),
            Some(UnwantedCategory::Unnamed)
        ]
    );
}

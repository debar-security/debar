#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;
use std::path::Path;

use acceptance::{
    CompiledImage, comparison_report, comparison_report_with, compile, detections,
    scratch_directory, write_file,
};

fn loose_databases(
    test: &str,
    files: &[(&str, &str)],
) -> (acceptance::ScratchDirectory, CompiledImage) {
    let directory = scratch_directory(test).unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    for (name, text) in files {
        write_file(&databases.join(name), text.as_bytes()).unwrap();
    }
    let compiled = compile(&databases, &directory, "loose").unwrap();
    (directory, compiled)
}

fn file_with(pieces: &[&[u8]]) -> Vec<u8> {
    let mut contents = b"..........".to_vec();
    for piece in pieces {
        contents.extend_from_slice(piece);
        contents.extend_from_slice(b"..........");
    }
    contents
}

fn detected(directory: &Path, image: &Path, pieces: &[&[u8]]) -> Vec<String> {
    let input = directory.join("input");
    write_file(&input, &file_with(pieces)).unwrap();
    detections(&comparison_report(image, &input, directory).unwrap())
}

fn wide(text: &[u8]) -> Vec<u8> {
    text.iter().flat_map(|byte| [*byte, 0]).collect()
}

const EXPRESSIONS: &str = "\
Test.Both;Target:0;0&1;414243444546;4748494a
Test.Either;Target:0;0|1;4b4c4d4e;4f505152
Test.MoreThanTwo;Target:0;0>2;53545556
Test.ExactlyTwo;Target:0;0=2;5758595a
Test.FewerThanTwo;Target:0;0&1<2;31323334;35363738
Test.Block;Target:0;(0|1)>2,2;696a6b6c;6d6e6f70
";

const BYTES_OR_NONE: &str = "\
Test.Behind;Target:0;0;2d2d2d(41|)42434445
Test.BehindTwice;Target:0;0=2;2d2d2d(41|)42434445
Test.BeforeOnce;Target:0;0=1;2b2b(2b|)46474849
Test.BeforeAbsent;Target:0;0=0&1;2b2b(2b|)46474849;5a5a5a5a
Test.BehindInEitherCase;Target:0;0=1;4c4c(41|)::i
Test.BeforeZerosInEitherCase;Target:0;0=1;4d4d(41|)000000(4e|)50::i
Test.NoBytesAtAll;Target:0;0;515253(|)5455::i
Test.NoBytesAtAllAbsent;Target:0;0=0&1;515253((|))5455;58585858
";

#[test]
fn a_file_is_detected_under_a_logical_signatures_name_exactly_when_its_expression_holds() {
    const REQUIREMENT: &str =
        "A File Is Detected Under A Logical Signature's Name Exactly When Its Expression Holds";
    let (directory, compiled) =
        loose_databases("logical-expressions", &[("local.ldb", EXPRESSIONS)]);
    let scan = |pieces: &[&[u8]]| detected(&directory, &compiled.image, pieces);

    assert_eq!(
        scan(&[b"ABCDEF", b"GHIJ"]),
        ["Test.Both.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(scan(&[b"ABCDEF"]), Vec::<String>::new(), "{REQUIREMENT}");
    assert_eq!(
        scan(&[b"OPQR"]),
        ["Test.Either.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&[b"STUV", b"STUV"]),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&[b"STUV", b"STUV", b"STUV"]),
        ["Test.MoreThanTwo.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&[b"WXYZ", b"WXYZ"]),
        ["Test.ExactlyTwo.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&[b"WXYZ", b"WXYZ", b"WXYZ"]),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&[b"1234", b"5678"]),
        ["Test.FewerThanTwo.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&[b"1234", b"5678", b"5678"]),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&[b"ijkl", b"ijkl", b"mnop"]),
        ["Test.Block.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&[b"ijkl", b"ijkl", b"ijkl"]),
        Vec::<String>::new(),
        "{REQUIREMENT}: two distinct subsignatures are asked for"
    );
    let (directory, bytes_or_none) =
        loose_databases("logical-bytes-or-none", &[("local.ldb", BYTES_OR_NONE)]);
    for (contents, expected) in [
        (&b"..---BCDE.."[..], &["Behind"][..]),
        (b"..---ABCDE..---BCDE..", &["Behind", "BehindTwice"]),
        (b"..++++FGHI..", &["BeforeOnce"]),
        (b"..++FGHI..ZZZZ..", &["BeforeAbsent"]),
        (b"..lL..", &["BehindInEitherCase"]),
        (b"..mMa\0\0\0p..", &["BeforeZerosInEitherCase"]),
        (b"..mM\0\0\0p..", &[]),
        (b"..QRSTU..", &[]),
        (b"..QRSTU..XXXX..", &["NoBytesAtAllAbsent"]),
    ] {
        let expected: BTreeSet<String> = expected
            .iter()
            .map(|name| format!("Test.{name}.UNOFFICIAL"))
            .collect();
        assert_eq!(
            scanned(&directory, &bytes_or_none.image, &[], contents)
                .into_iter()
                .collect::<BTreeSet<String>>(),
            expected,
            "{REQUIREMENT}: {}",
            contents.escape_ascii()
        );
    }
    let input = directory.join("input");
    write_file(&input, &file_with(&[b"ABCDEF", b"GHIJ"])).unwrap();
    assert_eq!(
        comparison_report(&compiled.image, &input, &directory).unwrap()["verdict"],
        "strong_indicator",
        "{REQUIREMENT}"
    );
}

fn counted_up_to_three(name: &str, body: &str) -> String {
    [1, 2, 3]
        .map(|count| format!("Test.{name}.{count};Target:0;0={count};{body}\n"))
        .concat()
}

#[test]
fn a_body_in_several_parts_is_counted_once_for_each_match_of_its_last_part() {
    const REQUIREMENT: &str =
        "A Body In Several Parts Is Counted Once For Each Match Of Its Last Part";
    let signatures = [
        counted_up_to_three("Repeats", "4142*4344(45|4646)5d5d5d5d5d5d5d5d"),
        counted_up_to_three("Begins", "4748*(49|4a4b)4c4d4e"),
        counted_up_to_three("ByStart", "5051*525354(55|555656)565656"),
        counted_up_to_three("ByEnd", "6162*6364(65|656666)666666"),
        counted_up_to_three("Ends", "7879*7a77(74|747575)"),
        counted_up_to_three("OneEnd", "3031*(32|3332)343536"),
        counted_up_to_three("Between", "2122*(23|24)252627(28|2829)"),
        counted_up_to_three("Fewer", "5859*61(61|62)6161(6161|61)62"),
        counted_up_to_three("Zeros", "2a2b*000000(2c|002c)2d2e2f"),
        counted_up_to_three("LoneByte", "3c3d*61[1-3]000041(4141|41)414141"),
        counted_up_to_three("ZerosFirst", "3e3f*00000000(0000|00)410000::i"),
        counted_up_to_three("ZerosBefore", "4041*000000(2c|002c)2d2e2f::i"),
        counted_up_to_three("BothForms", "6869*6162(41|4242)610062::wa"),
        counted_up_to_three("BothForLetters", "6a6b*6162(41|4242)610062::iwa"),
        counted_up_to_three("BoundaryAndLone", "6e6f*61[0-2](W)000041(4141|41)414141"),
        counted_up_to_three("RestFailsOnce", "7071*616161(62|6362)5d5d5d5d5d5d"),
        counted_up_to_three("RestHoldsTwice", "7072*616161(62|6162)5d5d5d5d5d5d"),
        counted_up_to_three("BesideABoundary", "7073*(B)616161(62|6162)5d5d5d5d5d5d"),
    ]
    .concat();
    let (directory, compiled) = loose_databases("logical-counts", &[("local.ldb", &signatures)]);
    for (object, expected) in [
        (&b"AB..CDE]]]]]]]]]]]]."[..], "Repeats.1"),
        (b"AB..CDFF]]]]]]]]]]]].", "Repeats.1"),
        (b"AB..CDE]]]]]]]]]]]]..CDFF]]]]]]]]]].", "Repeats.2"),
        (b"GH..ILMN.", "Begins.1"),
        (b"GH..ILMN.JKLMN.", "Begins.2"),
        (b"PQ..RSTUVVVVV.", "ByStart.1"),
        (b"ab..cdefffff.", "ByEnd.2"),
        (b"ab..cdefffff.cdefff.", "ByEnd.3"),
        (b"xy..zwtuu.", "Ends.1"),
        (b"01..32456.", "OneEnd.1"),
        (b"!\"..#%&'().", "Between.1"),
        (b"!\"..#%&'()..$%&'().", "Between.2"),
        (b"XY.aaaaaab.", "Fewer.2"),
        (b"*+\0\0\0\0,-./.", "Zeros.1"),
        (b"<=.a.\0\0AAAAAAA.", "LoneByte.1"),
        (b">?\0\0\0\0\0\0A\0\0.", "ZerosFirst.2"),
        (b"@A\0\0\0\0,-./.", "ZerosBefore.2"),
        (b"h\0i\0hiabAa\0b\0A\0a\0\0\0b\0.", "BothForms.2"),
        (b"j\0k\0jkabAa\0b\0A\0a\0\0\0b\0.", "BothForLetters.2"),
        (b"no.a.\0\0AAAAAAA.", "BoundaryAndLone.1"),
        (b"pq..aaaab]]]]]].", "RestFailsOnce.1"),
        (b"pr..aaaab]]]]]].", "RestHoldsTwice.2"),
        (b"ps..aaaab]]]]]].", "BesideABoundary.1"),
    ] {
        assert_eq!(
            detected(&directory, &compiled.image, &[object]),
            [format!("Test.{expected}.UNOFFICIAL")],
            "{REQUIREMENT}: {}",
            object.escape_ascii()
        );
    }
}

#[test]
fn a_logical_expression_is_read_without_operator_precedence() {
    const REQUIREMENT: &str = "A Logical Expression Is Read Without Operator Precedence";
    let (directory, compiled) = loose_databases(
        "logical-precedence",
        &[(
            "local.ldb",
            "Test.First;Target:0;0|1&2;71727374;75767778;797a3031\n\
             Test.Last;Target:0;(0&1|2);41424344;45464748;494a4b4c\n",
        )],
    );
    let scan = |pieces: &[&[u8]]| detected(&directory, &compiled.image, pieces);

    assert_eq!(scan(&[b"qrst"]), ["Test.First.UNOFFICIAL"], "{REQUIREMENT}");
    assert_eq!(scan(&[b"uvwx"]), Vec::<String>::new(), "{REQUIREMENT}");
    assert_eq!(scan(&[b"IJKL"]), ["Test.Last.UNOFFICIAL"], "{REQUIREMENT}");
    assert_eq!(scan(&[b"ABCD"]), Vec::<String>::new(), "{REQUIREMENT}");
}

#[test]
fn a_subsignatures_modifiers_match_as_the_signature_format_defines_them() {
    const REQUIREMENT: &str =
        "A Subsignature's Modifiers Match As The Signature Format Defines Them";
    let (directory, compiled) = loose_databases(
        "logical-modifiers",
        &[(
            "local.ldb",
            "Test.Nocase;Target:0;0;4e4f43415345::i\n\
             Test.Wide;Target:0;0;57494445::w\n\
             Test.WideGap;Target:0;0;4741{2}5021::w\n\
             Test.WideWord;Target:0;0;(W)45444745(W)::w\n\
             Test.Both;Target:0;0;424f5448::wa\n\
             Test.Word;Target:0;0;574f5244::f\n",
        )],
    );
    let scan = |pieces: &[&[u8]]| detected(&directory, &compiled.image, pieces);

    assert_eq!(
        scan(&[b"nOcAsE"]),
        ["Test.Nocase.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&[&wide(b"WIDE")]),
        ["Test.Wide.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(scan(&[b"WIDE"]), Vec::<String>::new(), "{REQUIREMENT}");
    assert_eq!(
        scan(&[b"G\0A\0zzP\0!\0"]),
        ["Test.WideGap.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&[b"G\0A\0z\0z\0P\0!\0"]),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
    for (piece, found) in [
        (&b"EDGE"[..], true),
        (b"-EDGE", true),
        (b"xEDGE", false),
        (b"EDGEx", false),
        (b"EDGE-", true),
    ] {
        assert_eq!(
            scan(&[&wide(piece)]),
            Vec::from_iter(found.then_some("Test.WideWord.UNOFFICIAL")),
            "{REQUIREMENT}: {}",
            piece.escape_ascii()
        );
    }
    let at_the_end = |last: &[u8]| {
        let contents = [&b".........."[..], &wide(b"EDGE"), last].concat();
        scanned(&directory, &compiled.image, &[], &contents)
    };
    assert_eq!(
        at_the_end(b"-"),
        ["Test.WideWord.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(at_the_end(b"x"), Vec::<String>::new(), "{REQUIREMENT}");
    assert_eq!(scan(&[b"BOTH"]), ["Test.Both.UNOFFICIAL"], "{REQUIREMENT}");
    assert_eq!(
        scan(&[&wide(b"BOTH")]),
        ["Test.Both.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&[b" WORD "]),
        ["Test.Word.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(scan(&[b"SWORDS"]), Vec::<String>::new(), "{REQUIREMENT}");
}

#[test]
fn a_potentially_unwanted_signature_is_reported_only_when_potentially_unwanted_detection_is_on() {
    const REQUIREMENT: &str = "A Potentially Unwanted Signature Is Reported Only When Potentially Unwanted Detection Is On";
    let (directory, compiled) = loose_databases(
        "logical-unwanted",
        &[("local.ldu", "PUA.Win.Packer.Thing-1;Target:0;0;50554131\n")],
    );
    let input = directory.join("input");
    write_file(&input, &file_with(&[b"PUA1"])).unwrap();
    let report = |options: &[&str]| {
        comparison_report_with(&compiled.image, options, &input, &directory).unwrap()
    };

    let off = report(&[]);
    assert_eq!(detections(&off), Vec::<String>::new(), "{REQUIREMENT}");
    assert_eq!(off["verdict"], "nothing_found", "{REQUIREMENT}");
    let on = report(&["--potentially-unwanted"]);
    assert_eq!(
        detections(&on),
        ["PUA.Win.Packer.Thing-1.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(on["verdict"], "potentially_unwanted", "{REQUIREMENT}");
    assert_eq!(
        detections(&report(&[
            "--potentially-unwanted",
            "--unwanted-category-containing",
            ".Packer."
        ])),
        ["PUA.Win.Packer.Thing-1.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        detections(&report(&[
            "--potentially-unwanted",
            "--unwanted-category-containing",
            ".Tool."
        ])),
        Vec::<String>::new(),
        "{REQUIREMENT}"
    );
}

fn scanned(directory: &Path, image: &Path, options: &[&str], contents: &[u8]) -> Vec<String> {
    let input = directory.join("input");
    write_file(&input, contents).unwrap();
    let every_match: Vec<&str> = std::iter::once("--every-match")
        .chain(options.iter().copied())
        .collect();
    detections(&comparison_report_with(image, &every_match, &input, directory).unwrap())
}

const REGULAR_EXPRESSIONS: &str = "\
Test.Trigger;Target:0;1;4d41524b;0/x[0-9]+y/
Test.Anchored;Target:0;1;4d41524b;16:0/abc/
Test.Shifted;Target:0;1;4d41524b;16,2:0/def/
Test.Encompassed;Target:0;1;4d41524b;16,4:0/gh.*k/e
Test.Global;Target:0;1=3;4d41524b;0/qq/g
Test.Single;Target:0;1>1;4d41524b;0/qq/
Test.Dollar;Target:0;1;4d41524b;0/zz$/
Test.Space;Target:0;1;4d41524b;0/v\\sv/
Test.Dot;Target:0;1;4d41524b;0/n.n/
Test.Fold;Target:0;1;4d41524b;0/case\\xe9/i
";

#[test]
fn a_logical_signature_with_a_regular_expression_is_detected_when_its_trigger_holds_and_the_expression_matches()
 {
    const REQUIREMENT: &str = "A Logical Signature With A Regular Expression Is Detected When Its Trigger Holds And The Expression Matches";
    let (directory, compiled) =
        loose_databases("regular-expressions", &[("local.ldb", REGULAR_EXPRESSIONS)]);
    let scan = |contents: &[u8]| scanned(&directory, &compiled.image, &[], contents);
    let found =
        |contents: &[u8], name: &str| scan(contents).contains(&format!("{name}.UNOFFICIAL"));

    assert!(found(b"MARK....x123y", "Test.Trigger"), "{REQUIREMENT}");
    assert!(!found(b"........x123y", "Test.Trigger"), "{REQUIREMENT}");
    assert!(
        found(b"MARK............abc", "Test.Anchored"),
        "{REQUIREMENT}"
    );
    assert!(
        !found(b"MARK.............abc", "Test.Anchored"),
        "{REQUIREMENT}"
    );
    assert!(
        found(b"MARK..............def", "Test.Shifted"),
        "{REQUIREMENT}"
    );
    assert!(
        !found(b"MARK...............def", "Test.Shifted"),
        "{REQUIREMENT}"
    );
    assert!(
        found(b"MARK............ghxk....", "Test.Encompassed"),
        "{REQUIREMENT}"
    );
    assert!(
        !found(b"MARK............ghxxxk..", "Test.Encompassed"),
        "{REQUIREMENT}"
    );
    assert!(found(b"MARK qq qq qq", "Test.Global"), "{REQUIREMENT}");
    assert!(!found(b"MARK qq qq qq", "Test.Single"), "{REQUIREMENT}");
    assert!(found(b"MARK.....zz\n", "Test.Dollar"), "{REQUIREMENT}");
    assert!(!found(b"MARK.....zz\n\n", "Test.Dollar"), "{REQUIREMENT}");
    assert!(found(b"MARK v\x0bv", "Test.Space"), "{REQUIREMENT}");
    assert!(found(b"MARK n\rn", "Test.Dot"), "{REQUIREMENT}");
    assert!(!found(b"MARK n\nn", "Test.Dot"), "{REQUIREMENT}");
    assert!(found(b"MARK CASE\xe9", "Test.Fold"), "{REQUIREMENT}");
    assert!(!found(b"MARK case\xc9", "Test.Fold"), "{REQUIREMENT}");
}

#[test]
fn regular_expressions_are_not_matched_in_a_file_larger_than_the_regular_expression_limit() {
    const REQUIREMENT: &str =
        "Regular Expressions Are Not Matched In A File Larger Than The Regular-Expression Limit";
    let (directory, compiled) = loose_databases(
        "regular-expression-limit",
        &[(
            "local.ldb",
            "Test.Limited;Target:0;1;4d41524b;0/abc/\nTest.Content;Target:0;0;4d41524b\n",
        )],
    );
    let contents = b"MARK.......abc";
    let size = contents.len().to_string();
    let smaller = (contents.len() - 1).to_string();
    let scan = |options: &[&str]| scanned(&directory, &compiled.image, options, contents);
    let both = ["Test.Limited.UNOFFICIAL", "Test.Content.UNOFFICIAL"];
    assert_eq!(scan(&[]), both, "{REQUIREMENT}");
    assert_eq!(
        scan(&["--largest-regular-expression-object", &size]),
        both,
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&["--largest-regular-expression-object", &smaller]),
        ["Test.Content.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert_eq!(
        scan(&["--largest-regular-expression-object", "0"]),
        both,
        "{REQUIREMENT}"
    );
}

const BYTE_COMPARISONS: &str = "\
Test.Binary;Target:0;1;4d41524b;0(>>4#ib2#>512)
Test.Little;Target:0;1;4d41524b;0(>>4#il2#=258)
Test.Hex;Target:0;1;4d41524b;0(>>4#hb2#=0x1F)
Test.Decimal;Target:0;1;4d41524b;0(>>4#d3#>99,<200)
Test.Back;Target:0;1;4d41524b;0(<<1#ib1#=65)
";

#[test]
fn a_byte_comparison_holds_when_the_bytes_after_its_subsignatures_last_match_compare_as_it_states()
{
    const REQUIREMENT: &str = "A Byte Comparison Holds When The Bytes After Its Subsignature's Last Match Compare As It States";
    let (directory, compiled) =
        loose_databases("byte-comparisons", &[("local.ldb", BYTE_COMPARISONS)]);
    let scan = |contents: &[u8]| scanned(&directory, &compiled.image, &[], contents);
    let found =
        |contents: &[u8], name: &str| scan(contents).contains(&format!("{name}.UNOFFICIAL"));

    assert!(found(b"..MARK\x02\x01..", "Test.Binary"), "{REQUIREMENT}");
    assert!(!found(b"..MARK\x02\x00..", "Test.Binary"), "{REQUIREMENT}");
    assert!(
        !found(b"..MARK\x02\x01MARK\x00\x00", "Test.Binary"),
        "{REQUIREMENT}"
    );
    assert!(found(b"..MARK\x02\x01..", "Test.Little"), "{REQUIREMENT}");
    assert!(found(b"..MARK1F..", "Test.Hex"), "{REQUIREMENT}");
    assert!(found(b"..MARK150..", "Test.Decimal"), "{REQUIREMENT}");
    assert!(!found(b"..MARK250..", "Test.Decimal"), "{REQUIREMENT}");
    assert!(found(b".AMARK.....", "Test.Back"), "{REQUIREMENT}");
    assert!(!found(b"AMARK.....", "Test.Back"), "{REQUIREMENT}");
    assert!(!found(b"......MARK\x02", "Test.Binary"), "{REQUIREMENT}");
}

const BACKTRACKING_EXPRESSIONS: &str = "\
Test.Numbered;Target:0;0&1;4d41524b;0/var (\\w+)=\\1;/
Test.Named;Target:0;0&1;4d41524b;0/(?P<f>\\w+)\\(\\).{0,20}?(?P=f)\\(\\)/
Test.Ahead;Target:0;0&1;4d41524b;0/load(?!ed)/
Test.Behind;Target:0;0&1;4d41524b;0/(?<!\\w)inject\\w+\\.java/
Test.Atomic;Target:0;0&1;4d41524b;0/\\[(?>a+)ab\\]/
Test.Exhausting;Target:0;0&1;4d41524b;0/(a+)+\\1b/
";

#[test]
fn a_logical_signature_whose_regular_expression_holds_a_backreference_or_lookaround_is_detected_when_it_matches()
 {
    const REQUIREMENT: &str = "A Logical Signature Whose Regular Expression Holds A Backreference Or Lookaround Is Detected When It Matches";
    let (directory, compiled) =
        loose_databases("backtracking", &[("local.ldb", BACKTRACKING_EXPRESSIONS)]);
    let scan = |contents: &[u8]| scanned(&directory, &compiled.image, &[], contents);
    let found =
        |contents: &[u8], name: &str| scan(contents).contains(&format!("{name}.UNOFFICIAL"));

    assert!(
        found(b"MARK var abc=abc;", "Test.Numbered"),
        "{REQUIREMENT}"
    );
    assert!(
        !found(b"MARK var abc=abd;", "Test.Numbered"),
        "{REQUIREMENT}"
    );
    assert!(
        found(b"MARK run() then run()", "Test.Named"),
        "{REQUIREMENT}"
    );
    assert!(
        !found(b"MARK run() then walk()", "Test.Named"),
        "{REQUIREMENT}"
    );
    assert!(found(b"MARK loader", "Test.Ahead"), "{REQUIREMENT}");
    assert!(!found(b"MARK loaded", "Test.Ahead"), "{REQUIREMENT}");
    assert!(
        found(b"MARK injectAll.java", "Test.Behind"),
        "{REQUIREMENT}"
    );
    assert!(
        !found(b"MARK reinjectAll.java", "Test.Behind"),
        "{REQUIREMENT}"
    );
    assert!(!found(b"MARK [aaab]", "Test.Atomic"), "{REQUIREMENT}");
    let mut exhausting = b"MARK ".to_vec();
    exhausting.extend([b'a'; 25]);
    exhausting.extend_from_slice(b"c ab");
    assert!(found(b"MARK aaab", "Test.Exhausting"), "{REQUIREMENT}");
    assert!(!found(&exhausting, "Test.Exhausting"), "{REQUIREMENT}");
}

const MACRO_SUBSIGNATURES: &str = "\
Test.Followed;Target:0;1;414243;${3-6}1$
Test.FollowedTwice;Target:0;1>1;414243;${3-6}1$
Test.TwoLeft;Target:0;0=2&(1=0|1>0);414243;${3-6}1$
Test.WrittenFirst;Target:0;0&1;${3-6}1$;5a5a5a5a
Test.FollowedInAnotherGroup;Target:0;0&1;515253;${3-6}2$
Test.InThreeParts;Target:0;0&1;616263{0-3}646566*676869;${9-12}1$
Test.FollowedByALaterPart;Target:0;0&1;71727374;${4-7}3$
Test.FollowedByASharedBody;Target:0;0&1;6b6c6d6e;${4-7}4$
";

const GROUP_BODIES: &str = "\
Test.Group:0:$1$:5859
Test.AnotherGroup:0:$2$:5657
Test.AnotherTarget:3:$1$:5657
Test.SharedBody:0:$2$:5859
Test.InTwoParts:0:$3$:4a4b4c*4d4e4f
Test.AsFarAsItsSecondPart:0:*:757677*7a7a7a*787878
Test.GivenToAGroup:0:$4$:262626
Test.GivenUnderAName:0:*:262626
";

fn found_once_each(directory: &Path, image: &Path, pieces: &[&[u8]]) -> BTreeSet<String> {
    scanned(directory, image, &[], &file_with(pieces))
        .into_iter()
        .collect()
}

fn a_body_of_parts_in_reach_is_counted_as_the_format_counts_it(requirement: &str) {
    let (directory, compiled) = loose_databases(
        "logical-macros-of-parts-in-reach",
        &[
            (
                "local.ldb",
                "Test.BeforeAMacro;Target:0;0&(1=0|1>0);41616161{60-64}42626262;${0-9}1$\n\
                 Test.WithoutAMacro;Target:0;0;41616161{60-64}42626262\n",
            ),
            ("local.ndb", GROUP_BODIES),
        ],
    );
    for (too_close, names) in [
        (
            7,
            &[
                "Test.BeforeAMacro.UNOFFICIAL",
                "Test.WithoutAMacro.UNOFFICIAL",
            ][..],
        ),
        (9, &["Test.WithoutAMacro.UNOFFICIAL"]),
    ] {
        let mut between = b"\x01Aaaa".repeat(too_close);
        between.resize(61, b'-');
        let object = [
            b"\x03\x00Aaaa".as_slice(),
            &[b'.'; 60],
            b"Aaaa",
            &between,
            b"Bbbb.",
        ]
        .concat();
        assert_eq!(
            scanned(&directory, &compiled.image, &[], &object)
                .into_iter()
                .collect::<BTreeSet<String>>(),
            names.iter().map(|name| (*name).to_owned()).collect(),
            "{requirement}: {too_close} occurrences too close"
        );
    }
}

#[test]
fn a_macro_subsignature_counts_the_matches_of_the_subsignature_before_it_that_a_body_of_its_group_follows()
 {
    const REQUIREMENT: &str = "A Macro Subsignature Counts The Matches Of The Subsignature Before It That A Body Of Its Group Follows";
    const FOLLOWED: &str = "Test.Followed.UNOFFICIAL";
    const FOLLOWED_TWICE: &str = "Test.FollowedTwice.UNOFFICIAL";
    const TWO_LEFT: &str = "Test.TwoLeft.UNOFFICIAL";
    const IN_ANOTHER_GROUP: &str = "Test.FollowedInAnotherGroup.UNOFFICIAL";
    const IN_THREE_PARTS: &str = "Test.InThreeParts.UNOFFICIAL";
    const BY_A_LATER_PART: &str = "Test.FollowedByALaterPart.UNOFFICIAL";
    const BY_A_SHARED_BODY: &str = "Test.FollowedByASharedBody.UNOFFICIAL";
    const GIVEN_UNDER_A_NAME: &str = "Test.GivenUnderAName.UNOFFICIAL";
    let (directory, compiled) = loose_databases(
        "logical-macros",
        &[
            ("local.ldb", MACRO_SUBSIGNATURES),
            ("local.ndb", GROUP_BODIES),
        ],
    );
    for (pieces, names) in [
        (&[&b"ABCXY"[..]][..], &[][..]),
        (&[b"XY"], &[]),
        (&[b"ABCXY", b"ABCXY"], &[FOLLOWED]),
        (&[b"ABC...XY", b"ABC...XY"], &[FOLLOWED]),
        (&[b"ABC....XY", b"ABC....XY"], &[]),
        (&[b"ABCXY", b"ABC"], &[FOLLOWED, FOLLOWED_TWICE, TWO_LEFT]),
        (&[b"ABCVW", b"ABCVW"], &[]),
        (&[b"XY.ABC", b"ABC"], &[]),
        (
            &[b"ABCXY", b"ABCXY", b"ABCXY"],
            &[FOLLOWED, FOLLOWED_TWICE, TWO_LEFT],
        ),
        (&[b"ZZZZZXY", b"ZZZZZXY"], &[]),
        (&[b"QRSXY", b"QRSXY"], &[IN_ANOTHER_GROUP]),
        (&[b"abcdefghiXY", b"abcdefghiXY"], &[IN_THREE_PARTS]),
        (
            &[b"abcdefghi", b"abcdefghiXY", b"abcdefghiXY"],
            &[IN_THREE_PARTS],
        ),
        (&[b"abcdefghi", b"abcdefghiXY"], &[]),
        (&[b"abc", b"defghiXY", b"abcdefghi", b"abcdefghi"], &[]),
        (&[b"qrstJKL", b"qrstJKL"], &[BY_A_LATER_PART]),
        (&[b"JKL", b"qrstMNO", b"qrstMNO"], &[]),
        (&[b"uvw", b"qrstMNO", b"qrstMNO"], &[BY_A_LATER_PART]),
        (&[b"qrstMNO", b"qrstMNO", b"uvw"], &[]),
        (
            &[b"klmn&&&", b"klmn&&&"],
            &[BY_A_SHARED_BODY, GIVEN_UNDER_A_NAME],
        ),
    ] {
        assert_eq!(
            found_once_each(&directory, &compiled.image, pieces),
            names.iter().map(|name| (*name).to_owned()).collect(),
            "{REQUIREMENT}: {}",
            file_with(pieces).escape_ascii()
        );
    }
    let (directory, compiled) = loose_databases(
        "logical-macros-beside-a-type-mark",
        &[
            ("local.ldb", MACRO_SUBSIGNATURES),
            ("local.ndb", "Test.InTwoParts:0:$3$:4a4b4c*4d4e4f\n"),
            (
                "local.ftm",
                "1:*:757677*7a7a7a:HTML data:CL_TYPE_ANY:CL_TYPE_HTML\n",
            ),
        ],
    );
    for (pieces, names) in [
        (
            &[&b"uvw"[..], b"qrstMNO", b"qrstMNO"][..],
            &[BY_A_LATER_PART][..],
        ),
        (&[b"qrstMNO", b"qrstMNO"], &[]),
    ] {
        assert_eq!(
            found_once_each(&directory, &compiled.image, pieces),
            names.iter().map(|name| (*name).to_owned()).collect(),
            "{REQUIREMENT}: beside a type mark, {}",
            file_with(pieces).escape_ascii()
        );
    }
    a_body_of_parts_in_reach_is_counted_as_the_format_counts_it(REQUIREMENT);
}

type Form = (&'static str, &'static str, &'static [u8], &'static [u8]);

const FORMS_OF_REGULAR_EXPRESSIONS: &[Form] = &[
    (r"q\Qa.\E+z", "", b"qa..z", b"qa.a.z"),
    (r"q\Qa\E\Q\E{2}z", "", b"qaaz", b"qaz"),
    (r"q a (?# seen ) + z", "x", b"qaaz", b"qz"),
    (r"qa{,2}z", "", b"qaaz", b"qaaaz"),
    (r"qa{ 1, 2 }z", "", b"qaz", b"qz"),
    (r"qa{,}z", "", b"qa{,}z", b"qaz"),
    (r"q[\Qa-c\E]z", "", b"q-z", b"qbz"),
    (r"q[[:^lower:]]z", "i", b"q1z", b"qAz"),
    (r"q[\w-]z", "", b"q-z", b"q z"),
    (r"q(?[ [a-f] - [c] + \d ])z", "", b"q7z", b"qcz"),
    (r"q(a|b\1)+z", "", b"qabaz", b"qabbz"),
    (r"q(?|(a)|(b))\1z", "", b"qbbz", b"qabz"),
    (r"q(?xx:[a c])z", "", b"qcz", b"q z"),
    (r"q\n^", "m", b"q\nz", b"q\n"),
    (r"q(?<=(a|xb)q)z", "", b"xbqz", b"bbqz"),
    (r"[[:<:]]qz[[:>:]]", "", b"-qz-", b"aqz"),
    (r"(?<=(a|ba)b)c\1z", "", b"babcbaz", b"babcaz"),
    (r"q(a|ab)(?<=\1)z", "", b"qabz", b"qbz"),
    (r"q(?|(a)|(b)(c))(d)\3z", "", b"qaddz", b"qadaz"),
    (r"q\x{ 7a }", "", b"qz", b"qx"),
    (r"q\Rz", "", b"q\r\nz", b"q\n\rz"),
    (r"(*BSR_ANYCRLF)q\Rz", "", b"q\rz", b"q\x0bz"),
    (r"q\Xz", "", b"q\r\nz", b"q\n\rz"),
    (r"q\p{Lu}\P{L}z", "", b"qA1z", b"qa1z"),
    (r"(*UCP)q\wz", "", b"q\xe9z", b"q\xd7z"),
    (r"(*UCP)q\xe9z", "i", b"q\xc9z", b"q\xe8z"),
    (r"(*UCP)q(?aW)\wz", "", b"qaz", b"q\xe9z"),
    (r"(*CR)q$", "m", b"q\rz", b"q\nz"),
    (r"(*NO_JIT)(*LIMIT_MATCH=100000)q+z", "", b"qqz", b"qaz"),
    (r"(*NOTEMPTY)(?=qz)|xz", "", b"xz", b"qz"),
    (r"(*NOTEMPTY)qz\K|xz", "", b"xz", b"qz"),
    (r"q(*FAIL)|a(*MARK:m)z", "", b"az", b"qz"),
    (r"q(?C7)(?C{text})z", "", b"qz", b"qaz"),
    (r"q(?=a){2}(?<!b)+az", "", b"qaz", b"qbz"),
    (r"q(*pla:a)a(*nlb:b)z", "", b"qaz", b"qbz"),
    (r"q(*atomic:a+)(*sr:b)z", "", b"qaabz", b"qaaz"),
    (r"q(?n:(a))(b)\1z", "", b"qabbz", b"qabaz"),
    (r"q(?^:A)z", "i", b"QAz", b"qaz"),
    (r"q(?J:(?<n>a)|(?<n>b))\k<n>z", "", b"qbbz", b"qabz"),
    (r"q(?(VERSION>=10.4)a|b)z", "", b"qaz", b"qbz"),
    (r"q(?(DEFINE)(a))z", "", b"qz", b"qaz"),
    (r"\GMARK qz", "", b"qz", b"MARK qz"),
    (r"q\Ka\Kz", "", b"qaz", b"qz"),
    (r"(*NOTEMPTY)qa\K(?:z|)", "", b"qaz", b"qab"),
    (r"(?!x?(y)?+x)x12", "", b"start x12 end", b"start x1 end"),
    (r"(?!x?(?>y|())x)[xz]12", "", b"z12", b"x12"),
    (r"(?!x?(z|)(y)?+x)x12", "", b"x12", b"x1"),
    (r"q(\S+)\hz(?1)?", "", b"qx\xa0z", b"qxyz"),
    (r"q(\S+)\hz(?2)?(?(DEFINE)(x))", "", b"qx\xa0z", b"qxyz"),
    (r"(*NO_AUTO_POSSESS)x?(y)?+x12", "", b"x12", b"x13"),
    (r"(?!\S+\h)q\xa0()", "", b"q\xa0", b"q "),
    (r"(?!.+\R)q\x85z", "", b"q\x85z", b"q\nz"),
    (r"(?!\P{Zs}+\P{Nd})qa", "", b"qa", b"qb"),
    (r"(?!\p{Xan}+\P{L&})q1", "", b"q1", b"q "),
    (r"q\R+\n()z", "", b"q\r\n\nz", b"q\r\nz"),
    (r"q\X+?\x0a()z", "", b"q\r\n\nz", b"q\r\nz"),
];

const CALLS_OF_GROUPS: &[Form] = &[
    (r"q(a|b)(?1)z", "", b"qabz", b"qaz"),
    (r"q(a|b)\g<1>z", "", b"qabz", b"qacz"),
    (r"q(a|b)\g'-1'z", "", b"qbaz", b"qaz"),
    (r"q(?+1)(a|b)z", "", b"qabz", b"qaz"),
    (r"q(?<n>a|b)(?&n)(?P>n)\g<n>z", "", b"qabbaz", b"qabbz"),
    (r"q(\((?:[^()]|(?1))*\))z", "", b"q(a(b)())z", b"q(a(b)z"),
    (r"q(?:(?R)|a)z", "", b"qqazz", b"qqz"),
    (r"q((a)|b)(?1)\2z", "", b"qabaz", b"qbaaz"),
    (r"q(?1){2,}+y(|b)", "", b"qby", b"qbb"),
    (r"q(a(b)c)(?1)(?2)z", "", b"qabcabcbz", b"qabcabbz"),
    (r"q(a+)b(?1)az", "", b"qabaaz", b"qabaz"),
    (r"q((?:(?(R)a|b(?1))?)*)z", "", b"qbaabaz", b"qbaabcz"),
    (r"q((?>(?:(?(R)a|b(?1))?)*))z", "", b"qbbz", b"qbby"),
    (
        r"q(?:(a(?2))){2}z(?(DEFINE)(\1b|c))",
        "",
        b"qacaacbz",
        b"qacaabz",
    ),
    (r"q\w+(?1)!(?(DEFINE)(a))", "", b"qbba!", b"qbb!"),
    (
        r"a(?R)?b+",
        "",
        b"aaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbb",
        b"aaaaaaaaaaaaaaaaaaa",
    ),
    (
        r"c(?R)*b+",
        "",
        b"cccbbccbbccbbbbbbbcccbbbcbbcbbbbbcbcc",
        b"cccccccccccccccccccc",
    ),
    (
        r"q(?(DEFINE)(?<h>[0-9a-f]{2}))(?&h)-(?&h)z",
        "",
        b"q1f-a0z",
        b"q1f-gz",
    ),
    (r"q(a|ab)(?1)bz", "", b"qaabbz", b"qaaz"),
];

const CONDITIONS: &[Form] = &[
    (r"q(a)?(?(1)b|c)z", "", b"qabz", b"qacz"),
    (r"q(?<n>a)?(?(<n>)b|c)z", "", b"qcz", b"qbz"),
    (r"q(a)?(?(1)b)z", "", b"qz", b"qaz"),
    (r"q(?(?=a)a|b)z", "", b"qbz", b"qcz"),
    (r"q(?(?<!q)a|b)z", "", b"qbz", b"qaz"),
    (r"q(?(?=(a))a|b)\1z", "", b"qaaz", b"qbz"),
    (r"(?(?=(a|bc))\1|q)(?<=(?1))z", "", b"bcz", b"qz"),
    (r"q(a(?(R)b|c)(?1)?)z", "", b"qacabz", b"qabacz"),
    (r"q(?<n>a(?(R&n)b|c)(?&n)?)z", "", b"qacabz", b"qabz"),
    (r"q(a(?>(?(R1)b|c)))(?1)z", "", b"qacabz", b"qacacz"),
    (r"(q)?(?(1)aaaaaa|xz)", "", b"xz", b"xy"),
    (r"(x)?qa+(?(1)|ab)", "", b"qaaab", b"qab"),
    (r"q(?(VERSION=10.4)a|b)z", "", b"qbz", b"qaz"),
];

fn each_form_is_detected_only_where_it_matches(requirement: &str, name: &str, forms: &[Form]) {
    let signatures = forms
        .iter()
        .enumerate()
        .map(|(number, (expression, flags, _, _))| {
            format!("Test.Form{number};Target:0;0&1;4d41524b;0/{expression}/{flags}")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let (directory, compiled) = loose_databases(name, &[("local.ldb", &signatures)]);
    let found = |number: usize, text: &[u8]| {
        scanned(
            &directory,
            &compiled.image,
            &[],
            &[b"MARK ".as_slice(), text].concat(),
        )
        .contains(&format!("Test.Form{number}.UNOFFICIAL"))
    };

    for (number, (expression, flags, matching, other)) in forms.iter().enumerate() {
        assert!(
            found(number, matching),
            "{requirement}: /{expression}/{flags} misses {:?}",
            matching.escape_ascii().to_string()
        );
        assert!(
            !found(number, other),
            "{requirement}: /{expression}/{flags} matches {:?}",
            other.escape_ascii().to_string()
        );
    }
}

#[test]
fn a_regular_expression_is_read_as_the_signature_format_reads_it() {
    const REQUIREMENT: &str = "A Regular Expression Is Read As The Signature Format Reads It";
    each_form_is_detected_only_where_it_matches(
        REQUIREMENT,
        "expression-forms",
        FORMS_OF_REGULAR_EXPRESSIONS,
    );
}

#[test]
fn a_call_of_a_group_matches_the_groups_expression_again() {
    const REQUIREMENT: &str = "A Call Of A Group Matches The Group's Expression Again";
    each_form_is_detected_only_where_it_matches(REQUIREMENT, "calls-of-groups", CALLS_OF_GROUPS);

    let (directory, compiled) = loose_databases(
        "calls-without-an-end",
        &[(
            "local.ldb",
            "Test.Endless;Target:0;0&1;4d41524b;0/((?1)a|b)/\n\
             Test.Beside;Target:0;0;4d41524b\n",
        )],
    );
    let input = directory.join("input");
    write_file(&input, b"MARK ba").unwrap();
    let report =
        comparison_report_with(&compiled.image, &["--every-match"], &input, &directory).unwrap();
    assert_eq!(
        detections(&report),
        ["Test.Beside.UNOFFICIAL"],
        "{REQUIREMENT}"
    );
    assert!(
        report.to_string().contains("regular-expression-choices"),
        "{REQUIREMENT}: {report}"
    );
}

#[test]
fn a_condition_chooses_the_branch_of_a_regular_expression_that_is_tried() {
    const REQUIREMENT: &str =
        "A Condition Chooses The Branch Of A Regular Expression That Is Tried";
    each_form_is_detected_only_where_it_matches(REQUIREMENT, "conditions", CONDITIONS);
}

const EXPRESSIONS_PASSED_OVER: &str = "\
Test.Possessive;Target:0;0&1;4d41524b;0/(.*?)++(e)/
Test.Never.Taken;Target:0;0&1;4d41524b;0/(|(^)){0}d/
Test.Class.Behind;Target:0;0&1;4d41524b;0/(?<=(?[ [a-d] - [c] ]))x/
Test.Refers.To.Itself;Target:0;0&1;4d41524b;0/(]|\\1*)}/
Test.Takes.The.Same.Byte;Target:0;0&1;4d41524b;0/\\v?\\Sa/
Test.Lowers.Its.Own.Limit;Target:0;0&1;4d41524b;0/(*LIMIT_MATCH=5)(?:a|b)*c/
Test.Calls.Itself.Without.End;Target:0;0&1;4d41524b;0/((?1)a|b)/
Test.Behind.A.Call.Without.End;Target:0;0&1;4d41524b;0/qaz/
";

#[test]
fn a_regular_expression_is_matched_where_the_reference_scanner_passes_a_match_over() {
    const REQUIREMENT: &str =
        "A Regular Expression Is Matched Where The Reference Scanner Passes A Match Over";
    let (directory, compiled) = loose_databases(
        "expressions-passed-over",
        &[("local.ldb", EXPRESSIONS_PASSED_OVER)],
    );
    for (contents, name) in [
        (b"x MARK e".as_slice(), "Test.Possessive"),
        (b"MARK d", "Test.Never.Taken"),
        (b"MARK dx", "Test.Class.Behind"),
        (b"MARK }", "Test.Refers.To.Itself"),
        (b"MARK \x85a", "Test.Takes.The.Same.Byte"),
        (b"MARK ababc", "Test.Lowers.Its.Own.Limit"),
        (b"MARK qaz", "Test.Behind.A.Call.Without.End"),
    ] {
        assert!(
            scanned(&directory, &compiled.image, &[], contents)
                .contains(&format!("{name}.UNOFFICIAL")),
            "{REQUIREMENT}: {name}"
        );
    }
}

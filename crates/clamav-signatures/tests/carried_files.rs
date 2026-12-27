#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation
)]

#[path = "../../../acceptance/tests/builders/signature_program_text.rs"]
#[allow(dead_code)]
mod signature_program_text;

use std::collections::BTreeSet;

use debar_clamav_signatures::{
    Account, CertificateDatesRule, DatabaseError, DatabaseFile, LineOutcome,
    MalformedCertificateLine, MalformedIconLine, MalformedProgram, MalformedSwitchLine,
    MalformedUrlLine, ProgramReadiness, compile, compile_within,
};
use debar_image::{
    CertificateTrust, DetectsOnlyWith, EngineFeature, Image, ImageBuilder, Indicator, ProgramKind,
    ProgramProofBounds, RecordedUrlPattern, UrlList, UrlVerdict, compile_text_read_backwards,
};

use signature_program_text::{
    A_CALL_NO_DEBAR_KNOWS, A_CALL_NOT_BUILT_YET, METADATA_HOOK, PLACES_NOT_BUILT_YET, START_UP,
    TRIGGERED, for_a_later_functionality_level, that_stops_what_runs_it,
    using_a_call_no_debar_knows, using_a_call_not_built_yet,
};

struct Compiled {
    image: Vec<u8>,
    account: Account,
}

fn compile_files(files: &[(&str, &[u8])]) -> Result<Compiled, DatabaseError> {
    let files: Vec<DatabaseFile<'_>> = files
        .iter()
        .map(|(name, contents)| DatabaseFile { name, contents })
        .collect();
    let mut builder = ImageBuilder::new();
    let account = compile(&files, &mut builder)?;
    Ok(Compiled {
        image: builder.finish().unwrap(),
        account,
    })
}

fn outcomes(compiled: &Compiled, file: &str) -> Vec<LineOutcome> {
    compiled
        .account
        .files
        .iter()
        .find(|account| account.file == file)
        .unwrap()
        .lines
        .clone()
}

#[test]
fn switches_that_apply_at_the_functionality_level_replace_the_word_of_their_module() {
    let compiled = compile_files(&[(
        "daily.cfg",
        b"# comment\nPE:0x0:51:51\nPHISHING:0x2\nOTHER:0x0:235\nDOCUMENT:0x1:0:234\nFOO:0x1\n",
    )])
    .unwrap();
    assert_eq!(
        outcomes(&compiled, "daily.cfg"),
        [
            LineOutcome::Comment,
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::Compiled,
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::Compiled,
            LineOutcome::NotASignature,
        ]
    );
    let image = Image::open(&compiled.image).unwrap();
    let features = image.engine_features().unwrap().unwrap();
    assert!(features.contains(EngineFeature::UnpackUpx));
    assert!(!features.contains(EngineFeature::PhishingEngine));
    assert!(features.contains(EngineFeature::PhishingEntityConversion));
    assert!(features.contains(EngineFeature::OtherJpeg));
    assert!(features.contains(EngineFeature::DocumentHtml));
    assert!(!features.contains(EngineFeature::DocumentPdf));
    assert!(!features.contains(EngineFeature::ExecutableSwizzorCheck));
}

#[test]
fn without_switch_files_every_feature_keeps_its_default() {
    let compiled =
        compile_files(&[("x.hdb", b"44d88612fea8a8f36de82e1278abb02f:68:Eicar\n")]).unwrap();
    let image = Image::open(&compiled.image).unwrap();
    let enabled: Vec<EngineFeature> = image
        .engine_features()
        .unwrap()
        .unwrap()
        .enabled()
        .collect();
    assert_eq!(enabled.len(), EngineFeature::ALL.len() - 5);
    for off in [
        EngineFeature::ExecutableSwizzorCheck,
        EngineFeature::OtherMydoomLog,
        EngineFeature::ProgramCompilerArm,
        EngineFeature::StatisticsOff,
        EngineFeature::SectionStatisticsOff,
    ] {
        assert!(!enabled.contains(&off), "{off:?}");
    }
}

#[test]
fn a_switch_line_whose_bits_are_not_hexadecimal_fails_the_compile_only_when_it_applies() {
    assert!(compile_files(&[("daily.cfg", b"PE:zz:999\n")]).is_ok());
    for line in [&b"PE:zz\n"[..], b"PE:0X0\n", b"PE: 0x0\n"] {
        assert!(matches!(
            compile_files(&[("daily.cfg", line)]),
            Err(DatabaseError::MalformedSwitchLine {
                reason: MalformedSwitchLine,
                ..
            })
        ));
    }
}

const SUBJECT: &str = "1111111111111111111111111111111111111111";
const SERIAL_A: &str = "2222222222222222222222222222222222222222";
const SERIAL_B: &str = "3333333333333333333333333333333333333333";

fn certificate_line(
    name: &str,
    trusted: &str,
    serial: &str,
    modulus: &str,
    levels: &str,
) -> String {
    format!("{name};{trusted};{SUBJECT};{serial};{modulus};010001;1;0;0;;comment{levels}\n")
}

fn html_and_pdf_after(value: &str) -> Result<(bool, bool), DatabaseError> {
    let line = format!("DOCUMENT:{value}\n");
    let compiled = compile_files(&[("daily.cfg", line.as_bytes())])?;
    let image = Image::open(&compiled.image).unwrap();
    let features = image.engine_features().unwrap().unwrap();
    Ok((
        features.contains(EngineFeature::DocumentHtml),
        features.contains(EngineFeature::DocumentPdf),
    ))
}

#[test]
fn a_switch_value_is_hexadecimal_after_0x_with_spaces_a_sign_or_a_second_0x_before_it() {
    let neither = Some((false, false));
    let html_alone = Some((true, false));
    let both = Some((true, true));
    for (value, on) in [
        ("0x0", neither),
        ("0x1", html_alone),
        ("0x+1", html_alone),
        ("0x 1", html_alone),
        ("0x0x1", html_alone),
        ("0x+0X1", html_alone),
        ("0x1z", html_alone),
        ("0x100000001", html_alone),
        ("0x-1", both),
        ("0xffffffffffffffff", both),
        ("0x10000000000000000", both),
        ("0x-10000000000000000", both),
        ("0x100000000", neither),
        ("0x0x", neither),
        ("0x0xz", neither),
        ("0x", None),
        ("0xz", None),
        ("0x+", None),
        ("0x- 1", None),
        ("0x+-1", None),
        ("0X1", None),
        ("1", None),
        (" 0x1", None),
    ] {
        assert_eq!(html_and_pdf_after(value).ok(), on, "{value}");
    }
}

#[test]
fn a_switch_applies_only_when_each_level_it_gives_starts_with_a_digit_and_holds() {
    let applied = Some((true, false));
    let left_as_it_was = Some((true, true));
    for (levels, on) in [
        ("", applied),
        (":1", applied),
        (":1x", applied),
        (":1:234", applied),
        ("::1", applied),
        (":4294967296", applied),
        (":x", left_as_it_was),
        (": 1", left_as_it_was),
        (":+1", left_as_it_was),
        (":1:x", left_as_it_was),
        (":235", left_as_it_was),
        (":1:233", left_as_it_was),
    ] {
        assert_eq!(
            html_and_pdf_after(&format!("0x1{levels}")).ok(),
            on,
            "{levels}"
        );
    }
}

#[test]
fn certificate_rules_load_with_their_fields_and_a_blank_serial_stops_later_serial_comparison() {
    let text = [
        "# There must always be one line in the file\n".to_owned(),
        certificate_line("Blocked.One", "0", SERIAL_A, "00C0FFEE", ""),
        certificate_line("Blocked.Two", "0", "", "BEEF", ""),
        certificate_line("Blocked.Three", "0", SERIAL_A, "C0FFEE", ""),
        certificate_line("Blocked.Four", "0", SERIAL_B, "C0FFEE", ""),
        certificate_line("Trusted.Later", "1", SERIAL_B, "ABCD", ";235"),
        certificate_line("Trusted.Bounded", "1x", SERIAL_B, "ABCD", ";0;234"),
    ]
    .concat();
    let compiled = compile_files(&[("local.crb", text.as_bytes())]).unwrap();
    assert_eq!(
        outcomes(&compiled, "local.crb"),
        [
            LineOutcome::Comment,
            LineOutcome::Compiled,
            LineOutcome::Compiled,
            LineOutcome::ShadowedByDuplicate,
            LineOutcome::Compiled,
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::Compiled,
        ]
    );
    let image = Image::open(&compiled.image).unwrap();
    let rules: Vec<_> = image
        .certificate_rules()
        .unwrap()
        .unwrap()
        .rules()
        .map(Result::unwrap)
        .collect();
    let names: Vec<_> = rules
        .iter()
        .map(|rule| rule.reported_name.clone())
        .collect();
    assert_eq!(
        names,
        [
            "Trusted.Bounded",
            "Blocked.Four",
            "Blocked.Two",
            "Blocked.One"
        ]
    );
    assert_eq!(rules[0].trust, CertificateTrust::Trusted);
    assert!(!rules[1].compares_serial);
    assert!(rules[3].compares_serial);
    assert_eq!(rules[3].modulus, [0xc0, 0xff, 0xee]);
    assert_eq!(rules[3].exponent, 65_537);
    assert!(rules[3].code_signing && !rules[3].time_stamping);
}

#[test]
fn a_malformed_certificate_rule_fails_the_compile() {
    let cases: [(String, MalformedCertificateLine); 5] = [
        (
            "a;0;b;c\n".to_owned(),
            MalformedCertificateLine::FieldCount(4),
        ),
        (
            certificate_line("X", "2", SERIAL_A, "AB", ""),
            MalformedCertificateLine::TrustNotOneOrZero,
        ),
        (
            certificate_line("X", "0", "12", "AB", ""),
            MalformedCertificateLine::SerialLength,
        ),
        (
            certificate_line("X", "0", SERIAL_A, "zz", ""),
            MalformedCertificateLine::PublicKeyNotHexadecimal,
        ),
        (
            certificate_line("X", "0", SERIAL_A, "AB", ";a"),
            MalformedCertificateLine::LowestLevelNotANumber,
        ),
    ];
    for (line, expected) in cases {
        match compile_files(&[("local.crb", line.as_bytes())]) {
            Err(DatabaseError::MalformedCertificateLine {
                reason, line: 1, ..
            }) => {
                assert_eq!(reason, expected, "{line}");
            }
            other => panic!("{line}: {:?}", other.map(|_| ())),
        }
    }
}

#[test]
fn certificate_rules_are_not_loaded_when_a_switch_turns_certificates_off() {
    let compiled =
        compile_files(&[("daily.cfg", b"PE:0x0\n"), ("local.crb", b"garbage\n")]).unwrap();
    assert_eq!(outcomes(&compiled, "local.crb"), [LineOutcome::SwitchedOff]);
}

fn icon_hash(edge_length: u8, colour_x: u8, spread: &str) -> String {
    let point3 = format!("{:03x}{colour_x:02x}01", 0x100);
    let point2 = "100101";
    format!(
        "{edge_length:02x}{}{}{}{}{}{}{spread}",
        point3.repeat(3),
        point3.repeat(3),
        point2.repeat(3),
        point2.repeat(3),
        point2.repeat(3),
        point2.repeat(3)
    )
}

#[test]
fn icon_signatures_load_into_two_group_namespaces() {
    let good = icon_hash(24, 21, "01020364");
    assert_eq!(good.len(), 124);
    let text = format!(
        "# There must always be one line in the file\nIcon.One:MS:IE:{good}\nIcon.Two:DOCUMENT:IE:{good}\nIcon.Three:MS:MS:{good}\nIcon.Ignored:MS:IE:{good}\n"
    );
    let compiled = compile_files(&[
        ("local.ign2", b"Icon.Ignored\n"),
        ("local.idb", text.as_bytes()),
    ])
    .unwrap();
    assert_eq!(
        outcomes(&compiled, "local.idb"),
        [
            LineOutcome::Comment,
            LineOutcome::Compiled,
            LineOutcome::Compiled,
            LineOutcome::Compiled,
            LineOutcome::Ignored,
        ]
    );
    let groups = Image::open(&compiled.image)
        .unwrap()
        .icon_groups()
        .unwrap()
        .unwrap();
    assert_eq!(groups.first, [b"MS".to_vec(), b"DOCUMENT".to_vec()]);
    assert_eq!(groups.second, [b"IE".to_vec(), b"MS".to_vec()]);
    let placed: Vec<(u16, u16)> = groups
        .signatures
        .iter()
        .map(|signature| (signature.first_group, signature.second_group))
        .collect();
    assert_eq!(placed, [(0, 0), (1, 0), (0, 1)]);
    assert_eq!(groups.signatures[0].metrics.edge_length, 24);
    assert_eq!(groups.signatures[0].metrics.colour[0].average, 0x100);
    assert_eq!(groups.signatures[0].metrics.colour_count, 100);
}

#[test]
fn a_malformed_icon_signature_fails_the_compile() {
    let cases = [
        ("\n".to_owned(), MalformedIconLine::WrongFieldCount),
        (
            format!("a:b:c:{}\n", "0".repeat(123)),
            MalformedIconLine::WrongLength,
        ),
        (
            format!("a:b:c:{}\n", icon_hash(48, 1, "01020364")),
            MalformedIconLine::EdgeLength,
        ),
        (
            format!("a:b:c:{}\n", icon_hash(24, 22, "01020364")),
            MalformedIconLine::Colour,
        ),
        (
            format!("a:b:c:{}\n", icon_hash(24, 21, "68000000")),
            MalformedIconLine::Spread,
        ),
    ];
    for (line, expected) in cases {
        match compile_files(&[("local.idb", line.as_bytes())]) {
            Err(DatabaseError::MalformedIconLine { reason, .. }) => assert_eq!(reason, expected),
            other => panic!("{line}: {:?}", other.map(|_| ())),
        }
    }
}

#[test]
fn url_rules_load_by_kind_into_the_monitored_and_allowed_lists() {
    let monitored = b"# c\n\nH:paypal.com\nR:evil\\.example\\.com\nS1:F:abcd\nS:P:00112233\nH:a.com:300-\nH:b.com:-\n";
    let allowed = b"M:evil.example.com:www.paypal.com\nX:.+\\.example\\.com([/?].*)?:www\\.paypal\\.com([/?].*)?\nX:.+\\.example\\.com:www\\.paypal\\.co[m]{1}([/?].*)?\nS:W:abcd\n";
    let compiled = compile_files(&[("local.pdb", monitored), ("local.wdb", allowed)]).unwrap();
    assert_eq!(
        outcomes(&compiled, "local.pdb"),
        [
            LineOutcome::Comment,
            LineOutcome::Comment,
            LineOutcome::Compiled,
            LineOutcome::Compiled,
            LineOutcome::Compiled,
            LineOutcome::Compiled,
            LineOutcome::OutsideFunctionalityLevel,
            LineOutcome::Compiled,
        ]
    );
    let image = Image::open(&compiled.image).unwrap();
    let rules: Vec<_> = image
        .url_rules()
        .unwrap()
        .unwrap()
        .rules()
        .map(Result::unwrap)
        .collect();
    assert_eq!(rules.len(), 9);
    assert_eq!(rules[0].list, UrlList::Monitored);
    assert_eq!(rules[0].pattern, RecordedUrlPattern::Host(b"paypal.com/"));
    assert!(matches!(
        rules[1].pattern,
        RecordedUrlPattern::Expression {
            text: b"evil\\.example\\.com/",
            ..
        }
    ));
    assert_eq!(
        rules[2].pattern,
        RecordedUrlPattern::Digest {
            digest: &[0xab, 0xcd],
            verdict: UrlVerdict::Blocked
        }
    );
    assert!(rules[3].never_matches);
    assert_eq!(rules[4].pattern, RecordedUrlPattern::Host(b"b.com/"));
    assert_eq!(rules[5].list, UrlList::Allowed);
    let RecordedUrlPattern::Expression { text, .. } = rules[6].pattern else {
        panic!("an expression");
    };
    assert_eq!(text, b".+\\.example\\.com([/?].*)?:www\\.paypal\\.com/");
    assert!(!rules[6].never_matches);
    assert!(matches!(
        rules[7].pattern,
        RecordedUrlPattern::Expression {
            ending: Some(_),
            ..
        }
    ));
}

const CLASSES_IN_A_TAIL: usize = 60;

fn text_an_allowed_address_must_also_hold(pattern: &str) -> Option<String> {
    let line = format!("X:{pattern}\n");
    let compiled = compile_files(&[("local.wdb", line.as_bytes())]).unwrap();
    assert_eq!(outcomes(&compiled, "local.wdb"), [LineOutcome::Compiled]);
    let image = Image::open(&compiled.image).unwrap();
    let rule = image
        .url_rules()
        .unwrap()
        .unwrap()
        .rules()
        .next()
        .unwrap()
        .unwrap();
    assert!(!rule.never_matches, "{pattern}");
    let RecordedUrlPattern::Expression { ending, .. } = rule.pattern else {
        panic!("an expression");
    };
    ending.map(|ending| ending.text.to_owned())
}

#[test]
fn a_url_pattern_ending_in_many_small_classes_is_judged_without_listing_every_tail() {
    let classes = "[ab]".repeat(CLASSES_IN_A_TAIL);
    assert_eq!(
        text_an_allowed_address_must_also_hold(&format!("x{classes}")),
        None
    );
}

#[test]
fn a_url_pattern_ending_in_a_group_of_many_small_classes_is_judged_without_listing_every_tail() {
    let classes = "[ab]".repeat(CLASSES_IN_A_TAIL);
    assert_eq!(
        text_an_allowed_address_must_also_hold(&format!("x({classes}|c)")),
        None
    );
}

#[test]
fn a_url_pattern_with_one_short_branch_after_many_classes_is_refused_as_too_short() {
    let classes = "[ab]".repeat(CLASSES_IN_A_TAIL);
    let line = format!("R:({classes}|.)\n");
    assert!(matches!(
        compile_files(&[("local.pdb", line.as_bytes())]),
        Err(DatabaseError::MalformedUrlLine {
            reason: MalformedUrlLine::PatternTooShort,
            ..
        })
    ));
}

#[test]
fn a_url_pattern_of_many_groups_that_start_its_ending_anew_is_looked_up_by_a_text_a_scan_can_read()
{
    for groups in [
        "(ab|c.)",
        "((ab|c.)d|e)",
        "(ab|c.)d+",
        "(b|.)",
        "(ab|c+)(d|e)",
    ] {
        let pattern = format!("^shop{}[.]org", groups.repeat(8_000 / groups.len()));
        let ending = text_an_allowed_address_must_also_hold(&pattern).unwrap();
        assert!(compile_text_read_backwards(&ending).is_ok(), "{groups}");
    }
}

#[test]
fn a_url_pattern_is_looked_up_by_the_text_the_signature_format_takes_from_its_end() {
    for pattern in [
        r"\<shop.+org",
        r"[[:<:]]shop.+org",
        r"[[:alpha:]]hop.+org",
        r"shop\.org",
        r"shop\.o[rg]g",
        r"[a-g]hop.+org",
        r".+\.org",
        r"(shop|sale)\.org",
        r"[a-[.c.]]hop.+org",
    ] {
        assert!(
            text_an_allowed_address_must_also_hold(pattern).is_none_or(|text| !text.contains('h')),
            "{pattern}"
        );
    }
    for pattern in [
        r"shop\.or[a-g]",
        r"shop\.org\>",
        r"^shop\.org",
        r"(?i)shop\.org",
        r"sho{1}p\.org",
        r"sho+p\.org",
        r"shop\.[[:alpha:]]rg",
        r"shop\.org[[:>:]]",
        r"shop\.org$",
        "shop)",
        r"^(shop)\.org",
        r"(shop\.org$)",
        r"(shop$|sale)\.org",
        r"[a-c.]hop\.org",
        r"[X-[]hop\.org",
    ] {
        assert!(
            text_an_allowed_address_must_also_hold(pattern).is_some(),
            "{pattern}"
        );
    }
    assert_eq!(
        text_an_allowed_address_must_also_hold(r"[a-[.c.]]hop\.org"),
        None
    );
}

#[test]
fn a_url_pattern_that_gives_no_text_to_look_up_is_refused() {
    for (pattern, expected) in [
        ("()shop", MalformedUrlLine::NoTextToLookUp),
        ("shop(())", MalformedUrlLine::NoTextToLookUp),
        ("$shop", MalformedUrlLine::NoTextToLookUp),
        ("a)shop", MalformedUrlLine::PatternTooShort),
        ("a$shop", MalformedUrlLine::PatternTooShort),
        ("shop[a-r]", MalformedUrlLine::PatternTooShort),
        ("g([/?].*)", MalformedUrlLine::PatternTooShort),
        ("g([/?].*)?", MalformedUrlLine::PatternTooShort),
    ] {
        let line = format!("R:{pattern}\n");
        match compile_files(&[("local.pdb", line.as_bytes())]) {
            Err(DatabaseError::MalformedUrlLine { reason, .. }) => {
                assert_eq!(reason, expected, "{pattern}");
            }
            other => panic!("{pattern}: {:?}", other.map(|_| ())),
        }
    }
}

#[test]
fn a_url_pattern_with_a_path_tail_after_two_bytes_loads() {
    for pattern in ["rg([/?].*)", "rg([/?].*)?"] {
        let line = format!("R:{pattern}\n");
        let compiled = compile_files(&[("local.pdb", line.as_bytes())]).unwrap();
        assert_eq!(
            outcomes(&compiled, "local.pdb"),
            [LineOutcome::Compiled],
            "{pattern}"
        );
    }
}

#[test]
fn an_allowed_digest_loaded_first_shadows_the_same_digest_listed_later() {
    let compiled = compile_files(&[("local.gdb", b"S:W:abcd\nS:F:abcd\n")]).unwrap();
    assert_eq!(
        outcomes(&compiled, "local.gdb"),
        [LineOutcome::Compiled, LineOutcome::ShadowedByDuplicate]
    );
}

#[test]
fn a_malformed_url_rule_fails_the_compile() {
    let cases: [(&str, &[u8], MalformedUrlLine); 6] = [
        ("local.pdb", b"Hpaypal.com\n", MalformedUrlLine::NoSeparator),
        (
            "local.pdb",
            b"X:a\\.com\n",
            MalformedUrlLine::KindNotAccepted(b'X'),
        ),
        (
            "local.wdb",
            b"H:a.com\n",
            MalformedUrlLine::KindNotAccepted(b'H'),
        ),
        ("local.pdb", b"R:.*\n", MalformedUrlLine::PatternTooShort),
        ("local.pdb", b"H:\n", MalformedUrlLine::PatternTooShort),
        (
            "local.pdb",
            b"S:Q:abcd\n",
            MalformedUrlLine::DigestType(b'Q'),
        ),
    ];
    for (name, line, expected) in cases {
        match compile_files(&[(name, line)]) {
            Err(DatabaseError::MalformedUrlLine { reason, .. }) => assert_eq!(reason, expected),
            other => panic!(
                "{:?}: {:?}",
                String::from_utf8_lossy(line),
                other.map(|_| ())
            ),
        }
    }
    assert!(matches!(
        compile_files(&[("local.pdb", b"R:a(b\n")]),
        Err(DatabaseError::MalformedUrlLine {
            reason: MalformedUrlLine::Expression(_),
            ..
        })
    ));
}

#[test]
fn url_rules_are_not_loaded_when_a_switch_turns_the_phishing_engine_off() {
    let compiled = compile_files(&[
        ("daily.cfg", b"PHISHING:0x2:0:255\n"),
        ("local.pdb", b"Q:bad\n"),
    ])
    .unwrap();
    assert_eq!(outcomes(&compiled, "local.pdb"), [LineOutcome::SwitchedOff]);
}

fn number(value: u64) -> String {
    if value == 0 {
        return "`".to_owned();
    }
    let mut nibbles = String::new();
    let mut rest = value;
    while rest > 0 {
        nibbles.push(char::from(0x60 + (rest & 0xf) as u8));
        rest >>= 4;
    }
    format!("{}{nibbles}", char::from(0x60 + nibbles.len() as u8))
}

fn fixed(value: u64, width: u32) -> String {
    (0..width)
        .map(|index| char::from(0x60 + ((value >> (4 * index)) & 0xf) as u8))
        .collect()
}

const BREAK_VALUE: u64 = 0x000c_ea5e;

fn constant(value: u64) -> String {
    let mut written = number(value);
    written.replace_range(..1, &char::from(written.as_bytes()[0] - 0x20).to_string());
    written
}

fn empty_string() -> String {
    format!("|{}", number(0))
}

fn program(kind: u64, levels: (u64, u64), trigger: &str, opcode: u64) -> String {
    let block = format!("BT{}{}@dE", fixed(opcode, 2), number(32));
    program_of_one_block(kind, levels, trigger, 1, &block)
}

fn program_of_one_block(
    kind: u64,
    levels: (u64, u64),
    trigger: &str,
    instructions: u64,
    block: &str,
) -> String {
    let header = [
        "ClamBC".to_owned(),
        number(7),
        number(0),
        empty_string(),
        number(0),
        number(kind),
        number(levels.0),
        number(levels.1),
        number(0),
        empty_string(),
        number(5),
        number(1),
        number(0x53e5_493e_9f3d_1c30),
        fixed(42, 2),
        ":4096".to_owned(),
    ]
    .concat();
    let function = format!(
        "A{}{}L{}F{}{}",
        fixed(0, 1),
        number(32),
        number(0),
        number(instructions),
        number(1)
    );
    format!(
        "{header}\n{trigger}\nT{}\nE{}{}\nG{}{}\n{function}\n{block}\nS source\n",
        fixed(69, 2),
        number(0),
        number(0),
        number(0),
        number(0)
    )
}

const TRIGGER: &str = "Test.Program;Engine:51-255,Target:0;0;41424344";

const IS_BIG_ENDIAN: u64 = 44;
const RETURN_VOID: u64 = 20;

#[test]
fn a_destination_past_every_slot_of_its_function_fails_the_compile() {
    let return_nothing = format!("BT{}E", fixed(RETURN_VOID, 2));
    let alone = program_of_one_block(256, (51, 0), TRIGGER, 1, &return_nothing);
    assert!(
        compile_files(&[("test.cbc", alone.as_bytes())]).is_ok(),
        "a function with no slots that only returns"
    );
    let writing = format!(
        "B{}{}{}T{}E",
        number(8),
        number(0),
        fixed(IS_BIG_ENDIAN, 2),
        fixed(RETURN_VOID, 2)
    );
    let writing = program_of_one_block(256, (51, 0), TRIGGER, 2, &writing);
    match compile_files(&[("test.cbc", writing.as_bytes())]) {
        Err(DatabaseError::MalformedProgram { reason, .. }) => assert_eq!(
            reason,
            MalformedProgram::NotPrepared("a destination out of range")
        ),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn a_program_proven_inert_carries_its_code_only_when_it_runs_beside_others_at_a_hook_point() {
    const A_LOGICAL_SIGNATURE: u64 = 256;
    const EVERY_ELF_FILE: u64 = 261;
    const EVERY_PDF: u64 = 258;
    let return_nothing = format!("BT{}E", fixed(RETURN_VOID, 2));
    for (kind, carried) in [
        (A_LOGICAL_SIGNATURE, false),
        (EVERY_PDF, false),
        (EVERY_ELF_FILE, true),
    ] {
        let inert = program_of_one_block(kind, (51, 0), TRIGGER, 1, &return_nothing);
        let compiled = compile_files(&[("test.cbc", inert.as_bytes())]).unwrap();
        let image = Image::open(&compiled.image).unwrap();
        let programs: Vec<_> = image
            .signature_programs()
            .unwrap()
            .unwrap()
            .programs()
            .map(Result::unwrap)
            .collect();
        assert_eq!(programs.len(), 1);
        assert!(programs[0].proven_inert);
        assert_eq!(programs[0].body.is_some(), carried, "a program of {kind}");
    }
}

#[test]
fn a_signature_program_compiles_with_its_trigger_as_a_logical_signature() {
    let returning_the_break_value = format!(
        "BT{}{}{}dE",
        fixed(19, 2),
        number(32),
        constant(BREAK_VALUE)
    );
    let text = program_of_one_block(256, (51, 0), TRIGGER, 1, &returning_the_break_value);
    let compiled = compile_files(&[("test.cbc", text.as_bytes())]).unwrap();
    assert!(
        outcomes(&compiled, "test.cbc")
            .iter()
            .all(|outcome| *outcome == LineOutcome::Compiled)
    );
    let image = Image::open(&compiled.image).unwrap();
    let programs: Vec<_> = image
        .signature_programs()
        .unwrap()
        .unwrap()
        .programs()
        .map(Result::unwrap)
        .collect();
    assert_eq!(programs.len(), 1);
    assert_eq!(programs[0].kind, ProgramKind::Logical);
    assert!(programs[0].triggered);
    assert!(!programs[0].from_signed_container);
    let body = programs[0].body.unwrap();
    assert_eq!(body.function_count(), 1);
    assert_eq!(body.function(0).unwrap().instruction_count(), 1);
    let logical = image
        .logical_group(debar_image::SignatureGroup(0))
        .unwrap()
        .unwrap();
    assert_eq!(logical.signature_count(), 1);
}

#[test]
fn a_name_a_program_reports_is_classed_by_its_prefix_as_the_reference_classes_it() {
    let text = program(256, (51, 0), TRIGGER, 19);
    let compiled = compile_files(&[("test.cbc", text.as_bytes())]).unwrap();
    let image = Image::open(&compiled.image).unwrap();
    let programs = image.signature_programs().unwrap().unwrap();
    let classes = &programs.rules().name_classes;
    let expected: [(&[u8], Indicator); 6] = [
        (b"BC.Heuristics.X", Indicator::PotentiallyUnwanted),
        (b"PUA.X", Indicator::PotentiallyUnwanted),
        (b"Heuristics.X", Indicator::PotentiallyUnwanted),
        (b"Weak.X", Indicator::Weak),
        (b"BC.Legacy.Exploit.X", Indicator::Strong),
        (b"Win.Trojan.X", Indicator::Strong),
    ];
    for (name, indicator) in expected {
        assert_eq!(classes.class_of(name), indicator);
    }
}

#[test]
fn a_hook_program_without_a_trigger_compiles_and_a_program_outside_the_level_is_left_out() {
    let hook = program(258, (0, 0), "PDF.Hook", 19);
    let late = program(256, (235, 0), TRIGGER, 19);
    let compiled =
        compile_files(&[("hook.cbc", hook.as_bytes()), ("late.cbc", late.as_bytes())]).unwrap();
    assert!(
        outcomes(&compiled, "hook.cbc")
            .iter()
            .all(|outcome| *outcome == LineOutcome::Compiled)
    );
    assert!(
        outcomes(&compiled, "late.cbc")
            .iter()
            .all(|outcome| *outcome == LineOutcome::OutsideFunctionalityLevel)
    );
    let image = Image::open(&compiled.image).unwrap();
    let programs: Vec<_> = image
        .signature_programs()
        .unwrap()
        .unwrap()
        .programs()
        .map(Result::unwrap)
        .collect();
    assert_eq!(programs.len(), 1);
    assert_eq!(programs[0].kind, ProgramKind::Pdf);
    assert!(!programs[0].triggered);
}

fn of_format_9(program: &str) -> String {
    let format = |level| format!("ClamBC{}", number(level));
    program.replacen(&format(7), &format(9), 1)
}

#[test]
fn a_program_debar_cannot_run_yet_is_left_out_with_what_it_needs() {
    let call = A_CALL_NOT_BUILT_YET.needs;
    let mut cases = vec![
        (using_a_call_not_built_yet(TRIGGER), vec![call]),
        (
            using_a_call_no_debar_knows(TRIGGER),
            vec![A_CALL_NO_DEBAR_KNOWS.needs],
        ),
        (
            that_stops_what_runs_it(TRIGGERED, TRIGGER, None).replacen(
                &format!("\nG{}", number(0)),
                &format!("\nG{}", number(0x9000)),
                1,
            ),
            vec!["engine values up to number 36864, where this Debar knows 32773"],
        ),
        (
            of_format_9(&that_stops_what_runs_it(TRIGGERED, TRIGGER, None)),
            vec!["program format 9, unknown to this Debar"],
        ),
        (
            that_stops_what_runs_it(
                TRIGGERED,
                "Own;Engine:51-255,Target:0;0&1;41424344;0/(?(?=a)b|c)/",
                None,
            ),
            vec!["a trigger of this form"],
        ),
    ];
    for place in &PLACES_NOT_BUILT_YET {
        let attached = |trigger, call| that_stops_what_runs_it(place.number, trigger, call);
        cases.extend([
            (attached("", None), vec![place.needs]),
            (
                attached("", Some(&A_CALL_NOT_BUILT_YET)),
                vec![place.needs, call],
            ),
        ]);
    }
    for (kind, trigger) in [(263, ""), (263, TRIGGER), (TRIGGERED, "")] {
        cases.push((
            that_stops_what_runs_it(kind, trigger, Some(&A_CALL_NO_DEBAR_KNOWS)),
            vec![A_CALL_NO_DEBAR_KNOWS.needs],
        ));
    }
    for (program, needs) in cases {
        let compiled = compile_files(&[("own.cbc", program.as_bytes())]).unwrap();
        assert!(
            outcomes(&compiled, "own.cbc")
                .iter()
                .all(|outcome| *outcome == LineOutcome::NotYetCompiled),
            "{needs:?}"
        );
        let left_out = compiled.account.signatures_left_out();
        assert_eq!(left_out.len(), 1, "{needs:?}");
        assert_eq!(left_out[0].needs, needs);
        assert!(!left_out[0].signed_by_the_publisher, "{needs:?}");
        let programs = &compiled.account.programs;
        assert_eq!(programs.len(), 1, "{needs:?}");
        assert_eq!(programs[0].container, "own.cbc");
        assert!(matches!(&programs[0].readiness,
            ProgramReadiness::NotYetRunnable(awaited) if awaited.len() == needs.len()));
        assert!(!holds_a_signature(&[("own.cbc", program.as_bytes())]));
    }
    for later in [
        for_a_later_functionality_level(TRIGGER),
        of_format_9(&for_a_later_functionality_level(TRIGGER)),
    ] {
        let compiled = compile_files(&[("own.cbc", later.as_bytes())]).unwrap();
        assert_eq!(compiled.account.signatures_left_out(), Vec::new());
        assert_eq!(compiled.account.programs, Vec::new());
    }
    let runnable = that_stops_what_runs_it(TRIGGERED, TRIGGER, None);
    let compiled = compile_files(&[("own.cbc", runnable.as_bytes())]).unwrap();
    assert_eq!(compiled.account.signatures_left_out(), Vec::new());
}

#[test]
fn a_program_of_a_kind_that_never_runs_is_accepted_whatever_it_needs() {
    const TRIGGER_NOT_MATCHED_YET: &str = "Own;Engine:51-255,Target:0;0&1;41424344;0/(?(?=a)b|c)/";
    let beside = that_stops_what_runs_it(TRIGGERED, TRIGGER, None);
    for (kind, readiness) in [
        (METADATA_HOOK, ProgramReadiness::NeverRuns),
        (START_UP, ProgramReadiness::NotObeyed),
    ] {
        let attached = |trigger, call| that_stops_what_runs_it(kind, trigger, call);
        for (case, program) in [
            ("alone", attached("", None)),
            ("with a trigger", attached(TRIGGER, None)),
            (
                "with a trigger not matched yet",
                attached(TRIGGER_NOT_MATCHED_YET, None),
            ),
            (
                "with a call not built yet",
                attached("", Some(&A_CALL_NOT_BUILT_YET)),
            ),
            (
                "with a call beyond those known",
                attached("", Some(&A_CALL_NO_DEBAR_KNOWS)),
            ),
            (
                "with a value beyond those known",
                attached("", None).replacen(
                    &format!("\nG{}", number(0)),
                    &format!("\nG{}", number(0x9000)),
                    1,
                ),
            ),
        ] {
            let case = format!("kind {kind} {case}");
            let files = [
                ("beside.cbc", beside.as_bytes()),
                ("first.cbc", program.as_bytes()),
                ("second.cbc", program.as_bytes()),
            ];

            let compiled = compile_files(&files).unwrap();

            assert_eq!(compiled.account.signatures_left_out(), Vec::new(), "{case}");
            for file in ["first.cbc", "second.cbc"] {
                assert!(
                    outcomes(&compiled, file)
                        .iter()
                        .all(|outcome| *outcome == LineOutcome::NeverReports),
                    "{case}"
                );
                let listed: Vec<_> = compiled
                    .account
                    .programs
                    .iter()
                    .filter(|program| program.identifier == file)
                    .collect();
                assert_eq!(listed.len(), 1, "{case}");
                assert_eq!(listed[0].readiness, readiness, "{case}");
                assert_eq!(listed[0].image_program, None, "{case}");
            }
            assert_eq!(
                compiled.image,
                compile_files(&files[..1]).unwrap().image,
                "{case}: the image is the one without it"
            );
            assert!(!holds_a_signature(&files[1..]), "{case}");
        }
        let of_an_unknown_format =
            compile_files(&[("own.cbc", of_format_9(&attached("", None)).as_bytes())]).unwrap();
        assert!(
            matches!(
                of_an_unknown_format.account.programs[0].readiness,
                ProgramReadiness::NotYetRunnable(_)
            ),
            "kind {kind}: what a program of an unknown format says of its kind is not known"
        );
        let malformed = attached("", None).replacen("\nA", "\nX", 1);
        assert!(
            matches!(
                compile_files(&[("own.cbc", malformed.as_bytes())]),
                Err(DatabaseError::MalformedProgram { .. })
            ),
            "kind {kind}"
        );
        let later = attached("", None).replacen(
            &format!("{}{}", number(kind), number(51)),
            &format!("{}{}", number(kind), number(1_000)),
            1,
        );
        let compiled = compile_files(&[("own.cbc", later.as_bytes())]).unwrap();
        assert_eq!(compiled.account.programs, Vec::new(), "kind {kind}");
    }
}

#[test]
fn only_a_program_on_metadata_or_on_the_loading_of_the_databases_is_one_that_never_runs() {
    for (kind, trigger, never_runs) in [
        (START_UP, "", Some(ProgramReadiness::NotObeyed)),
        (TRIGGERED, TRIGGER, None),
        (257, "", None),
        (258, "", None),
        (259, "", None),
        (METADATA_HOOK, "", Some(ProgramReadiness::NeverRuns)),
        (261, "", None),
        (262, "", None),
    ] {
        let program = that_stops_what_runs_it(kind, trigger, None);

        let compiled = compile_files(&[("own.cbc", program.as_bytes())]).unwrap();

        let readiness = &compiled.account.programs[0].readiness;
        match never_runs {
            Some(expected) => assert_eq!(*readiness, expected, "kind {kind}"),
            None => assert!(
                !matches!(
                    readiness,
                    ProgramReadiness::NeverRuns | ProgramReadiness::NotObeyed
                ) && !outcomes(&compiled, "own.cbc").contains(&LineOutcome::NeverReports),
                "kind {kind}: {readiness:?}"
            ),
        }
    }
}

#[test]
fn the_trigger_of_a_program_that_never_runs_is_read_like_any_other() {
    const LACKS_A_SUBSIGNATURE: &str = "Test.Program;Engine:51-255,Target:0;0&1;41424344";
    for kind in [TRIGGERED, START_UP, METADATA_HOOK] {
        let program = that_stops_what_runs_it(kind, LACKS_A_SUBSIGNATURE, None);

        let compiled = compile_files(&[("own.cbc", program.as_bytes())]);

        assert!(compiled.is_err(), "kind {kind}");
    }
}

#[test]
fn a_program_that_never_runs_whose_name_is_ignored_is_ignored() {
    for kind in [START_UP, METADATA_HOOK] {
        let program = that_stops_what_runs_it(kind, TRIGGER, None);

        let compiled = compile_files(&[
            ("own.cbc", program.as_bytes()),
            ("own.ign2", b"Test.Program\n"),
        ])
        .unwrap();

        assert!(
            outcomes(&compiled, "own.cbc")
                .iter()
                .all(|outcome| *outcome == LineOutcome::Ignored),
            "kind {kind}"
        );
        assert_eq!(compiled.account.programs, Vec::new(), "kind {kind}");
    }
}

#[test]
fn a_malformed_signature_program_fails_the_compile() {
    let cases = [
        (
            program(256, (51, 0), TRIGGER, 19).replace("ClamBC", "ClamBX"),
            MalformedProgram::MissingFileMagic,
        ),
        (
            program(256, (51, 0), "Test.Program", 19),
            MalformedProgram::MissingTrigger,
        ),
        (
            program(0, (51, 0), TRIGGER, 19),
            MalformedProgram::UnhandledKind(0),
        ),
        (
            program(256, (51, 0), TRIGGER, 51),
            MalformedProgram::InvalidOpcode(51),
        ),
        (
            program(256, (51, 0), TRIGGER, 0),
            MalformedProgram::NotPrepared("unhandled opcode"),
        ),
    ];
    for (text, expected) in cases {
        match compile_files(&[("test.cbc", text.as_bytes())]) {
            Err(DatabaseError::MalformedProgram { reason, .. }) => assert_eq!(reason, expected),
            other => panic!("{expected:?}: {:?}", other.map(|_| ())),
        }
    }
    assert!(matches!(
        compile_files(&[(
            "test.cbc",
            program(256, (51, 0), &TRIGGER.replace("51-255", "51-60"), 19).as_bytes()
        )]),
        Err(DatabaseError::ProgramTriggerNotLoaded { .. })
    ));
}

#[test]
fn a_signature_program_runs_whatever_bytes_its_trigger_s_name_holds() {
    let text = program(256, (51, 0), TRIGGER, 19);
    let mut text = text.into_bytes();
    let name_at = text
        .windows(TRIGGER.len())
        .position(|bytes| bytes == TRIGGER.as_bytes())
        .unwrap();
    text[name_at] = 0xe4;

    let compiled = compile_files(&[("test.cbc", &text)]).unwrap();

    assert!(
        outcomes(&compiled, "test.cbc")
            .iter()
            .all(|outcome| *outcome == LineOutcome::Compiled)
    );
    let image = Image::open(&compiled.image).unwrap();
    let logical = image
        .logical_group(debar_image::SignatureGroup(0))
        .unwrap()
        .unwrap();
    assert_eq!(logical.signature_count(), 1);
}

fn holds_a_signature(files: &[(&str, &[u8])]) -> bool {
    holds_a_signature_within(files, ProgramProofBounds::DEFAULT)
}

fn holds_a_signature_within(files: &[(&str, &[u8])], proof_bounds: ProgramProofBounds) -> bool {
    let image = image_within(files, proof_bounds);
    Image::open(&image).unwrap().holds_a_signature().unwrap()
}

fn image_within(files: &[(&str, &[u8])], proof_bounds: ProgramProofBounds) -> Vec<u8> {
    let files: Vec<DatabaseFile<'_>> = files
        .iter()
        .map(|(name, contents)| DatabaseFile { name, contents })
        .collect();
    let mut builder = ImageBuilder::new();
    compile_within(
        &files,
        &mut builder,
        proof_bounds,
        CertificateDatesRule::NO_CERTIFICATE_IS_VALID,
    )
    .unwrap();
    builder.finish().unwrap()
}

const NOTHING_PROVEN: ProgramProofBounds = ProgramProofBounds {
    steps_per_database: 0,
};

#[test]
fn what_every_signature_needs_is_judged_by_the_signatures_that_can_detect() {
    const UNWANTED: &[u8] = b"Own.Unwanted:0:*:41424344\n";
    const HASH: &[u8] = b"44d88612fea8a8f36de82e1278abb02f:68:Own.Hash\n";
    const OTHER_HASH: &[u8] = b"54d88612fea8a8f36de82e1278abb02f:68:Own.Other\n";
    let trusted = certificate_line("Own.Trusted", "1", SERIAL_A, "C0FFEE", "");
    let blocked = certificate_line("Own.Blocked", "0", SERIAL_A, "C0FFEE", "");
    let block = format!("BT{}E", fixed(RETURN_VOID, 2));
    let program = program_of_one_block(256, (51, 0), TRIGGER, 1, &block);
    let unwanted = DetectsOnlyWith::PotentiallyUnwantedSignatures;
    let unsigned = DetectsOnlyWith::UnsignedPrograms;
    let needed = |bounds: ProgramProofBounds, beside: &[(&str, &[u8])]| {
        let files = [&[("own.ndu", UNWANTED)][..], beside].concat();
        let image = image_within(&files, bounds);
        let image = Image::open(&image).unwrap();
        image.needed_by_every_signature().unwrap()
    };
    let proven = ProgramProofBounds::DEFAULT;

    for (what, bounds, beside, expected) in [
        ("nothing", proven, &[][..], &[unwanted][..]),
        (
            "a cancelled hash",
            proven,
            &[("own.hdb", HASH), ("own.fp", HASH)],
            &[unwanted],
        ),
        (
            "a trusted certificate",
            proven,
            &[("own.crb", trusted.as_bytes())],
            &[unwanted],
        ),
        (
            "an inert program",
            proven,
            &[("own.cbc", program.as_bytes())],
            &[unwanted],
        ),
        (
            "a program that may report",
            NOTHING_PROVEN,
            &[("own.cbc", program.as_bytes())],
            &[unwanted, unsigned],
        ),
        (
            "an unwanted hash",
            proven,
            &[("own.hdu", HASH)],
            &[unwanted],
        ),
        (
            "a hash no other cancels",
            proven,
            &[("own.hdb", HASH), ("own.fp", OTHER_HASH)],
            &[],
        ),
        (
            "a blocked certificate",
            proven,
            &[("own.crb", blocked.as_bytes())],
            &[],
        ),
        (
            "a content signature",
            proven,
            &[("own.ndb", b"Own.Plain:0:*:45464748\n")],
            &[],
        ),
    ] {
        let expected: BTreeSet<DetectsOnlyWith> = expected.iter().copied().collect();
        assert_eq!(needed(bounds, beside), expected, "beside {what}");
    }
}

#[test]
fn a_blocked_certificate_or_a_container_signature_alone_is_a_signature() {
    let blocked = certificate_line("Own.Blocked", "0", SERIAL_A, "C0FFEE", "");
    let trusted = certificate_line("Own.Trusted", "1", SERIAL_A, "C0FFEE", "");
    for (file, contents, holds) in [
        ("own.crb", blocked.as_bytes(), true),
        ("own.crb", trusted.as_bytes(), false),
        (
            "own.cdb",
            b"Test.Zip:CL_TYPE_ZIP:*:a.txt:*:*:*:*:*:*\n",
            true,
        ),
    ] {
        assert_eq!(holds_a_signature(&[(file, contents)]), holds, "{file}");
    }
}

#[test]
fn a_program_is_a_signature_unless_it_is_proven_to_report_nothing() {
    let block = format!("BT{}E", fixed(RETURN_VOID, 2));
    let inert = program_of_one_block(256, (51, 0), TRIGGER, 1, &block);

    let compiled = compile_files(&[("own.cbc", inert.as_bytes())]).unwrap();

    assert_eq!(
        compiled.account.programs[0].readiness,
        ProgramReadiness::Inert
    );
    assert!(!holds_a_signature(&[("own.cbc", inert.as_bytes())]));
    let unproven = holds_a_signature_within(&[("own.cbc", inert.as_bytes())], NOTHING_PROVEN);
    assert!(unproven);
}

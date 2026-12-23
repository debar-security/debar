#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "../../../fuzz/src/mail_message_from_fuzz_input.rs"]
mod mail_message_from_fuzz_input;

use debar_image::{
    ByteSet, Category, Image, ImageBuilder, Indicator, KindDescription, MagicTable, MaskedByte,
    ObjectKind, OwnBytes, Pattern, PatternElement, PatternOutcome, PatternSignature, Placement,
    RecognitionRank, SignatureGroup, TypingRules,
};
use debar_scan::{
    Completion, FormatModules, Limit, Matching, ScanSettings, Unobserved, Verdict,
    scan_with_modules,
};
use mail_message_from_fuzz_input::{
    MAIL_MARKER, MailShape, STARTS_OF_MAIL, base64, mail_message_with_a_marker_from,
    quoted_printable,
};

const MESSAGES_TRIED: u64 = 20_000;
const CHOICES_FOR_EACH_MESSAGE: usize = 200;
const GENERIC: SignatureGroup = SignatureGroup(0);
const BINHEX_NOTICE: &[u8] = b"(This file must be converted with BinHex 4.0)";

fn image_with_a_signature_for(content: &[u8]) -> Vec<u8> {
    let mut builder = ImageBuilder::new();
    builder.set_typing(TypingRules {
        prefix_length: 1024,
        recognition_group: None,
        entries_beyond_the_reference: 0,
        recognition_beyond_the_reference: None,
        text_bytes: ByteSet::of((0x20..=0x7e).chain(*b"\t\n\r")),
        wide_text_retry: None,
        most_found_at_offsets: 10,
    });
    for start in STARTS_OF_MAIL {
        builder.add_type_magic(MagicTable::Files, 0, start, ObjectKind::Mail);
    }
    builder.add_type_magic(MagicTable::Files, 0, BINHEX_NOTICE, ObjectKind::BinHex);
    for kind in [
        ObjectKind::Text,
        ObjectKind::TextUtf8,
        ObjectKind::TextUtf16LittleEndian,
        ObjectKind::TextUtf16BigEndian,
        ObjectKind::BinaryData,
        ObjectKind::Mail,
        ObjectKind::BinHex,
    ] {
        builder.describe_object_kind(
            kind,
            KindDescription {
                format_name: format!("{kind:?}"),
                groups: vec![GENERIC],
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
    let pattern = Pattern {
        before: None,
        elements: content
            .iter()
            .map(|byte| PatternElement::Byte(MaskedByte::exactly(*byte)))
            .collect(),
        after: None,
    };
    builder
        .add_pattern_signature(&PatternSignature {
            group: GENERIC,
            category: Category::Malware,
            placement: Placement::Anywhere,
            report_rank: 0,
            pattern: &pattern,
            outcome: PatternOutcome::Detection {
                name: "Test.Marker",
                indicator: Indicator::Strong,
            },
        })
        .unwrap();
    builder.finish().unwrap()
}

fn choices_numbered(number: u64) -> Vec<u8> {
    let mut state = number.wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    (0..CHOICES_FOR_EACH_MESSAGE)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[4]
        })
        .collect()
}

fn verdicts_of_messages(
    shape: MailShape,
    signature_of: &[u8],
    expected: impl Fn(Verdict) -> bool,
) -> u32 {
    let image = image_with_a_signature_for(signature_of);
    let image = Image::open(&image).unwrap();
    let mut detected = 0u32;
    for number in 0..MESSAGES_TRIED {
        let choices = choices_numbered(number);
        let Some(message) = mail_message_with_a_marker_from(shape, &choices) else {
            continue;
        };
        let report = scan_with_modules(
            &image,
            &message.as_slice(),
            &ScanSettings::default(),
            FormatModules::built_in(),
            &mut Unobserved,
        );
        assert!(
            expected(report.verdict) && !matches!(report.completion, Completion::Incomplete(_)),
            "message {number} is {:?}, {:?}, {:?}, {:?}:\n{}",
            report.verdict,
            report.completion,
            report.limits,
            report.not_scanned,
            String::from_utf8_lossy(&message)
        );
        detected = detected.saturating_add(u32::from(report.verdict == Verdict::StrongIndicator));
    }
    detected
}

#[test]
fn a_marker_planted_anywhere_in_a_message_is_detected_or_the_message_is_not_clean() {
    let detected = verdicts_of_messages(MailShape::AnyDamage, MAIL_MARKER, |verdict| {
        matches!(
            verdict,
            Verdict::StrongIndicator | Verdict::NotWhollyScanned
        )
    });
    assert!(detected > 0);
}

#[test]
fn a_marker_planted_anywhere_in_a_well_formed_message_is_detected() {
    let detected = verdicts_of_messages(MailShape::WellFormed, MAIL_MARKER, |verdict| {
        verdict == Verdict::StrongIndicator
    });
    assert!(detected > 0);
}

#[test]
fn a_well_formed_message_holding_nothing_a_signature_matches_is_clean() {
    let detected = verdicts_of_messages(
        MailShape::WellFormed,
        b"NOWHERE IN ANY MESSAGE",
        |verdict| verdict == Verdict::NothingFound,
    );
    assert_eq!(detected, 0);
}

const FIRST_LINE_IN_BASE64: &str =
    "aGFybWxlc3Mgd29yZHMgb2YgdGhlIG1lc3NhZ2UsIGZpZnR5LXNldmVuIGJ5dGVzIG9mIGl0Li4u";
const MARKER_IN_BASE64: &str = "bW9yZSB3b3JkcyBQTEFOVEVETUFSS0VSIHdvcmRzIGVuZA==";
const MARKER_IN_QUOTED_PRINTABLE: &str = "=50=4C=41=4E=54=45=44=4D=41=52=4B=45=52";
const MARKER_UUENCODED: &str = r"B;6]R92!W;W)D<R!03$%.5$5$34%22T52('=O<F1S(&5N9```";
const ESCAPED_LETTER_IN_YENC: u8 = 0xba;
const PLACE_OF_THE_ESCAPED_LETTER: char = '\u{1}';
const MARKER_IN_YENC: &str = "=\u{1}vkx~onwk|uo|";
const HEAD: &str = "From: a@b.c\nSubject: s\nMIME-Version: 1.0\n";
const DATED: &str = "From a@b.c Sat Jan  3 01:05:34 2026\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    Detected,
    DetectedAndNamed,
    Named,
    Clean,
}

fn section(parts: &str) -> String {
    format!("{HEAD}Content-Type: multipart/mixed; boundary=\"abcd\"\n\n{parts}")
}

fn attachment(encoding: &str, content: &str) -> String {
    format!(
        "--abcd\nContent-Type: application/octet-stream\n\
Content-Transfer-Encoding: {encoding}\n\n{content}\n--abcd--\n"
    )
}

fn in_one_part(encoding: &str, content: &str) -> String {
    section(&attachment(encoding, content))
}

fn text(content: &str) -> String {
    format!("{HEAD}Content-Type: text/plain\n\nwords\n{content}\n")
}

fn uuencoded_behind(lines: &str) -> String {
    format!("begin 644 a.exe\n{lines}{MARKER_UUENCODED}\n`\nend\n")
}

fn yenc(content: &str) -> String {
    format!("=ybegin line=128 size=9 name=a\n{content}\n=yend size=9")
}

fn base64_around(line: &str) -> String {
    in_one_part(
        "base64",
        &format!("{FIRST_LINE_IN_BASE64}\n{line}{MARKER_IN_BASE64}"),
    )
}

fn beside_an_attachment(text_part: &str) -> String {
    let attachment = attachment(
        "base64",
        &format!("{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}"),
    );
    section(&format!(
        "--abcd\nContent-Type: text/plain\n\n{text_part}\n{attachment}"
    ))
}

fn quoted_printable_after(bytes: usize) -> String {
    in_one_part(
        "quoted-printable",
        &format!("{}{MARKER_IN_QUOTED_PRINTABLE}", "a".repeat(bytes)),
    )
}

fn delimiters_readers_disagree_on() -> Vec<(&'static str, String, Found)> {
    use Found::{Detected, DetectedAndNamed, Named};
    let two_boundaries = |message: String| message.replace("\"abcd\"", "abcd; boundary=zz");
    vec![
        ("a base64 part", base64_around(""), Detected),
        ("another case", base64_around("--ABCD\n"), Named),
        ("closing, another case", base64_around("--ABCD--\n"), Named),
        ("a comment", base64_around("--abcd(wxyz)\n"), Named),
        (
            "a form feed",
            base64_around("--abcd\x0c\n"),
            DetectedAndNamed,
        ),
        ("one dash", base64_around("-abcd\n"), DetectedAndNamed),
        (
            "a section's type behind a comment, stating an encoding",
            section(&format!("--abcd\n{MARKER_IN_QUOTED_PRINTABLE}\n")).replace(
                "Content-Type: multipart",
                "Content-Transfer-Encoding: quoted-printable\nContent-Type: (c) multipart",
            ),
            Named,
        ),
        (
            "a report holding an encoded message of its own",
            format!(
                "{HEAD}Content-Type: message/disposition-notification\n\n\
Content-Transfer-Encoding:\n base64\n{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}\n"
            ),
            Named,
        ),
        (
            "a section that is also a text, stating an encoding",
            in_one_part("7bit", "words").replace(
                "Content-Type: multipart",
                "Content-Transfer-Encoding: base64\nContent-Type: text/plain\nContent-Type: multipart",
            ),
            Named,
        ),
        (
            "headers behind a line of blanks and a stray line",
            section(&format!(
                "--abcd\n\t\n stray\nContent-Transfer-Encoding: base64\n\
{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}\n--abcd--\n"
            )),
            Named,
        ),
        (
            "two boundaries stated, both used",
            two_boundaries(base64_around("--zz\n")),
            Named,
        ),
        (
            "two boundaries stated, one used",
            two_boundaries(base64_around("")),
            Detected,
        ),
    ]
}

fn nested_too_deep_in_a_section_gone_past(nested: impl Fn(usize) -> String) -> String {
    let nested: String = (0..70).map(nested).collect();
    section(&format!("--abcd\n{nested}\nwords\n")).replace(
        "multipart/mixed; boundary=\"abcd\"",
        "multipart/html; boundary=\"abcd\"",
    )
}

fn headers_readers_disagree_on() -> Vec<(&'static str, String, Found)> {
    use Found::{Detected, DetectedAndNamed};
    vec![
        (
            "two stray lines among the headers",
            format!(
                "{HEAD}stray line\nanother one\nContent-Transfer-Encoding: base64\n\n\
{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}\n"
            ),
            DetectedAndNamed,
        ),
        (
            "a stray line and its folded end among the headers of a signed message",
            base64_around("").replace(
                "Content-Type: multipart/mixed",
                "stray line\n and its end\nContent-Type: multipart/signed",
            ),
            DetectedAndNamed,
        ),
        (
            "an attached message behind a line of blanks",
            section(&format!(
                "--abcd\nContent-Type: message/rfc822\n\n\t\nSubject: s\n\
Content-Transfer-Encoding: base64\n\n{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}\n--abcd--\n"
            )),
            Detected,
        ),
        (
            "a section that states an encoding its delimiters are not written in",
            section(&format!(
                "--abcd\nContent-Type: text/html\n\n{MARKER_IN_QUOTED_PRINTABLE}\n--abcd--\n"
            ))
            .replace(
                "Content-Type: multipart",
                "Content-Transfer-Encoding: quoted-printable\nContent-Type: multipart",
            ),
            Detected,
        ),
    ]
}

fn structure_readers_disagree_on() -> Vec<(&'static str, String, Found)> {
    use Found::{Detected, DetectedAndNamed, Named};
    let words = "--abcd\nContent-Type: text/plain\n\nwords\n";
    vec![
        (
            "a delimiter with junk before a header",
            base64_around("--abcdjunk\nContent-Type: text/plain\n\n"),
            Named,
        ),
        (
            "a delimiter with junk before more content",
            base64_around("--abcdjunk\n"),
            DetectedAndNamed,
        ),
        (
            "text after a closing delimiter with junk",
            section(&format!("{words}--abcd--junk\nwords\n")),
            Named,
        ),
        (
            "a part behind a delimiter no header states",
            section(&attachment("base64", MARKER_IN_BASE64).replacen("--abcd", "--efgh", 1)),
            DetectedAndNamed,
        ),
        (
            "a section closed before any part",
            section("words\n--abcd--\n"),
            Named,
        ),
        (
            "a NUL in a header",
            in_one_part("ba\0se64", MARKER_IN_BASE64),
            DetectedAndNamed,
        ),
        (
            "a header name with a blank in it",
            in_one_part("base64\nX Other: words", MARKER_IN_BASE64),
            DetectedAndNamed,
        ),
        (
            "a blank before the colon of a header",
            in_one_part("base64\nX-Other : words", MARKER_IN_BASE64),
            DetectedAndNamed,
        ),
        (
            "a part after the end behind a delimiter no header states",
            section(&format!(
                "{words}--abcd--\n{}",
                attachment("base64", MARKER_IN_BASE64).replace("--abcd", "--efgh")
            )),
            DetectedAndNamed,
        ),
        (
            "a message that is also a section without its boundary",
            format!(
                "{HEAD}Content-Type: message/rfc822\nContent-Type: multipart/mixed\n\n{HEAD}\nwords\n"
            ),
            Named,
        ),
        (
            "a byte order mark before a message with a part gone past",
            format!(
                "\u{feff}{}",
                in_one_part("base64", MARKER_IN_BASE64)
                    .replace("multipart/mixed", "multipart/html")
                    .replacen(HEAD, "", 1)
            ),
            Detected,
        ),
        (
            "a CommuniGate message with a part gone past",
            format!(
                "P I 12-01-2026\nS <a@b.c>\n\n{}",
                in_one_part("base64", MARKER_IN_BASE64)
                    .replace("multipart/mixed", "multipart/html")
            ),
            Detected,
        ),
    ]
}

fn mailbox_lines_readers_disagree_on() -> Vec<(&'static str, String, Found)> {
    use Found::{Clean, Detected, DetectedAndNamed, Named};
    let mailbox = |text_part: &str| format!("{DATED}{}", beside_an_attachment(text_part));
    vec![
        (
            "prose starting like a separator",
            mailbox("Hi\n\nFrom 14 March 2026 at 10:30 we moved.\nNote: see attached\n\nBye"),
            Detected,
        ),
        (
            "a separator quoted in a part",
            mailbox(&format!("Hi\n\n{DATED}note: x\n\nBye")),
            DetectedAndNamed,
        ),
        (
            "an undated separator before content headers",
            mailbox("Hi\n\nFrom Bob\nTo: x\nContent-Type: text/plain\n\nBye"),
            DetectedAndNamed,
        ),
        (
            "a separator quoted in a message stated to be encoded",
            format!(
                "{DATED}{HEAD}Content-Type: message/rfc822\n\
Content-Transfer-Encoding: base64\n\n{}",
                section(&format!(
                    "This is MIME\n\n{DATED}{}",
                    attachment(
                        "base64",
                        &format!("{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}")
                    )
                ))
            ),
            DetectedAndNamed,
        ),
        (
            "a separator inside encoded content",
            format!(
                "{DATED}{}",
                base64_around(&format!("\n{DATED}Subject: x\n\n"))
            ),
            Named,
        ),
        (
            "a stray line right after a separator",
            format!("{DATED}{HEAD}\nwords\n\n{DATED}stray\nSubject: x\n\nwords\n"),
            Named,
        ),
        (
            "a mailbox of plain messages",
            format!("{DATED}{HEAD}\nwords\n\n{DATED}{HEAD}\nwords\n"),
            Clean,
        ),
        (
            "a separator after no blank line",
            format!("{DATED}{HEAD}\nwords\n{DATED}{HEAD}\nwords\n"),
            Named,
        ),
    ]
}

fn encoded_content_readers_disagree_on() -> Vec<(&'static str, String, Found)> {
    use Found::{Detected, DetectedAndNamed};
    vec![
        (
            "an escape before the cut",
            quoted_printable_after(990),
            Detected,
        ),
        (
            "an escape over the cut",
            quoted_printable_after(989),
            Detected,
        ),
        (
            "an escape cut after a digit",
            quoted_printable_after(988),
            Detected,
        ),
        (
            "the last escape over the cut",
            quoted_printable_after(962),
            Detected,
        ),
        (
            "a soft line break over the cut",
            in_one_part(
                "quoted-printable",
                &format!("{}=50LANTED=  \nMARKER", "a".repeat(988)),
            ),
            Detected,
        ),
        (
            "a soft line break before blanks past several cuts",
            in_one_part(
                "quoted-printable",
                &format!("=50LANTED={}\nMARKER", " ".repeat(9_000)),
            ),
            Detected,
        ),
        (
            "a yEnc escape over the cut",
            text(&yenc(&format!("{}{MARKER_IN_YENC}", "a".repeat(998)))),
            Detected,
        ),
        ("a yEnc escape", text(&yenc(MARKER_IN_YENC)), Detected),
        (
            "a yEnc escape in a part that states an encoding",
            in_one_part("7bit", &yenc(MARKER_IN_YENC)),
            Detected,
        ),
        (
            "a yEnc block that never ends",
            text(&format!("=ybegin line=128 size=9 name=a\n{MARKER_IN_YENC}")),
            DetectedAndNamed,
        ),
        (
            "yEnc behind an unended base64 block",
            text(&format!("begin-base64 644 x\n{}", yenc(MARKER_IN_YENC))),
            DetectedAndNamed,
        ),
        (
            "uuencoded behind an unended yEnc block",
            text(&format!(
                "=ybegin line=1 name=x\nkk\n{}",
                uuencoded_behind("")
            )),
            DetectedAndNamed,
        ),
    ]
}

fn uuencoded_content_readers_disagree_on() -> Vec<(&'static str, String, Found)> {
    use Found::{Clean, Detected, DetectedAndNamed};
    vec![
        (
            "a uuencoded part, two lines not decoding",
            in_one_part("x-uuencode", &uuencoded_behind("M:&%R\nM:&%R\n")),
            DetectedAndNamed,
        ),
        (
            "uuencoded text, two lines not decoding",
            text(&uuencoded_behind("M:&%R\nM:&%R\n")),
            DetectedAndNamed,
        ),
        (
            "uuencoded text whose last line lacks its blanks",
            text("begin 644 a.exe\n-4$Q!3E1%1$U!4DM%4@\n`\nend"),
            Detected,
        ),
        (
            "uuencoded text, two lines cut to their count",
            text(&uuencoded_behind("M\nM\n")),
            DetectedAndNamed,
        ),
        (
            "uuencoded data after a line of no bytes",
            text(&uuencoded_behind("#86)C\n`\n")),
            DetectedAndNamed,
        ),
        (
            "a delimiter left out with a uuencoded block",
            section(&format!(
                "--abcd\nContent-Type: message/rfc822\n\nTo: z\n\
Content-Type: multipart/mixed; boundary=\"----=_Next_2\"\n\n------=_Next_2\n\n\
begin 644 a b.txt\n------=_Next_2\n\
Content-Type: multipart/mixed; boundary=efgh\n\n--efgh\n\
Content-Transfer-Encoding: base64\n\n\
{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}\n--efgh--\n------=_Next_2--\n--abcd--\n"
            )),
            Detected,
        ),
        (
            "a line of base64 left out with a uuencoded block",
            in_one_part(
                "base64",
                "d29yZHMg\nbegin 644 abcd\nd29yZHMgUExBTlRFRE1BUktFUiB3b3Jk\nd29yZHMg",
            ),
            Detected,
        ),
        (
            "a delimiter that ends a uuencoded block left out",
            section(&format!(
                "--abcd\nContent-Type: message/rfc822\n\nTo: z\n\
Content-Type: multipart/report; boundary=\"abcd4\"\n\n--abcd4\n\n\
begin 644 a b.txt\n--abcd4\nContent-Transfer-Encoding: BASE64\n\
{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}\n"
            )),
            DetectedAndNamed,
        ),
        (
            "prose starting like a uuencoded block",
            text("begin 100 days of work\nand then rest\nfor one hundred more\nand so on"),
            Clean,
        ),
    ]
}

fn encoded_blocks() -> [(&'static str, String, Found); 6] {
    let uuencoded = uuencoded_behind("");
    let quoted = uuencoded
        .lines()
        .fold(String::new(), |all, line| all + "> " + line + "\n");
    [
        (
            "yEnc",
            format!("{}\n", yenc("zvkx~onwk|uo|")),
            Found::Detected,
        ),
        (
            "begin-base64",
            format!("begin-base64 644 x\n{MARKER_IN_BASE64}\n====\n"),
            Found::Detected,
        ),
        ("uuencoded", uuencoded, Found::Detected),
        ("quoted uuencoded", quoted, Found::Named),
        (
            "PGP",
            "-----BEGIN PGP MESSAGE-----\n\nabc\n-----END PGP MESSAGE-----\n".to_owned(),
            Found::Named,
        ),
        (
            "BinHex",
            "(This file must be converted with BinHex 4.0)\n\n:abc:\n".to_owned(),
            Found::Named,
        ),
    ]
}

#[test]
fn an_encoded_block_is_found_in_every_text_a_message_yields() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let encoded = |lines: Vec<u8>| String::from_utf8(lines).unwrap();
    let mut wrong = Vec::new();
    for (block, text, expected) in encoded_blocks() {
        for before in ["", "words\n\n"] {
            let text = format!("{before}{text}");
            for (place, message) in [
                ("a body", in_one_part("7bit", &text)),
                (
                    "the text before the first delimiter",
                    section(&format!("{text}--abcd\n\nwords\n--abcd--\n")),
                ),
                (
                    "the text after the last delimiter",
                    section(&format!("--abcd\n\nwords\n--abcd--\n{text}")),
                ),
                (
                    "base64",
                    in_one_part("base64", &encoded(base64(text.as_bytes()))),
                ),
                (
                    "quoted-printable",
                    in_one_part(
                        "quoted-printable",
                        &encoded(quoted_printable(text.as_bytes())),
                    ),
                ),
            ] {
                let found = found_in(&image, message.as_bytes());
                if found != expected {
                    wrong.push(format!("{block} in {place} after {before:?}: {found:?}"));
                }
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

fn found_in(image: &Image<'_>, message: &[u8]) -> Found {
    let report = scan_with_modules(
        image,
        &message,
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        },
        FormatModules::built_in(),
        &mut Unobserved,
    );
    let named = !report.limits.is_empty() || !report.not_scanned.is_empty();
    match (report.verdict == Verdict::StrongIndicator, named) {
        (true, true) => Found::DetectedAndNamed,
        (true, false) => Found::Detected,
        (false, true) => Found::Named,
        (false, false) => Found::Clean,
    }
}

#[test]
fn a_message_readers_read_differently_is_read_both_ways_or_named() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let mut wrong = Vec::new();
    for (name, message, expected) in [
        delimiters_readers_disagree_on(),
        headers_readers_disagree_on(),
        structure_readers_disagree_on(),
        mailbox_lines_readers_disagree_on(),
        encoded_content_readers_disagree_on(),
        uuencoded_content_readers_disagree_on(),
    ]
    .concat()
    {
        for (line_end, usual) in [("\n", true), ("\r\n", true), ("\r", false), ("\n\r", false)] {
            let bytes: Vec<u8> = message
                .replace('\n', line_end)
                .bytes()
                .map(|byte| {
                    if char::from(byte) == PLACE_OF_THE_ESCAPED_LETTER {
                        ESCAPED_LETTER_IN_YENC
                    } else {
                        byte
                    }
                })
                .collect();
            let found = found_in(&image, &bytes);
            let as_expected = if usual {
                found == expected
            } else {
                (found == Found::Clean) == (expected == Found::Clean)
            };
            if !as_expected {
                wrong.push(format!("{name}, {line_end:?}: {found:?}, not {expected:?}"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

#[test]
fn a_nul_left_out_of_an_attached_message_scanned_as_an_object_is_named() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let attached = |text: &str| {
        section(&format!(
            "--abcd\nContent-Type: message/rfc822\n\nFrom: a@b.c\n\
Content-Transfer-Encoding: 8bit\n\n{text}\n--abcd--\n"
        ))
    };
    assert_eq!(
        found_in(&image, attached("words\0words").as_bytes()),
        Found::Named
    );
    assert_eq!(
        found_in(&image, attached("words words").as_bytes()),
        Found::Clean
    );
}

#[test]
fn nesting_too_deep_in_a_section_gone_past_names_the_level() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let sections = nested_too_deep_in_a_section_gone_past(|level| {
        format!("Content-Type: multipart/mixed; boundary=in{level}\n\n--in{level}\n")
    });
    let messages = nested_too_deep_in_a_section_gone_past(|_| {
        "Content-Type: message/rfc822\n\nFrom: a@b.c\n".to_owned()
    });
    for message in [sections, messages] {
        let report = scan_with_modules(
            &image,
            &message.as_bytes(),
            &ScanSettings::default(),
            FormatModules::built_in(),
            &mut Unobserved,
        );
        assert!(
            report
                .limits
                .iter()
                .any(|reached| reached.limit == Limit::DeepestLevel),
            "{:?}",
            report.limits
        );
    }
}

#[test]
fn a_soft_line_break_ended_by_two_returns_gives_no_line_end() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let message = in_one_part("quoted-printable", "words PLANTED=\r\r\nMARKER words");
    assert_eq!(found_in(&image, message.as_bytes()), Found::Detected);
}

#[test]
fn a_header_behind_a_lone_return_in_a_message_of_other_line_ends_is_named() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let message = section(&format!(
        "--abcd\nContent-Type: message/rfc822\n\nTo: a@b.c\n\rContent-Transfer-Encoding: base64\n\n\
{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}\n--abcd--\n"
    ))
    .replace("multipart/mixed", "multipart/signed")
    .replace('\n', "\r\n");
    assert_eq!(found_in(&image, message.as_bytes()), Found::Named);
}

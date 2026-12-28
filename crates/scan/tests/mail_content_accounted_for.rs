#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

#[path = "../../../fuzz/src/mail_message_from_fuzz_input.rs"]
mod mail_message_from_fuzz_input;

use debar_image::{
    ByteSet, Category, ContainerSignature, Image, ImageBuilder, Indicator, KindCondition,
    KindDescription, MagicTable, MaskedByte, ObjectKind, OwnBytes, Pattern, PatternElement,
    PatternOutcome, PatternSignature, Placement, RecognitionRank, SignatureGroup, SizeCondition,
    TypingRules,
};
use debar_scan::{
    Completion, FinishedObject, FormatModules, Limit, Limits, Matching, ObjectObserver,
    ScanSettings, Sight, Unobserved, Verdict, matched_content, scan_with_modules,
};
use mail_message_from_fuzz_input::{
    MAIL_MARKER, MailShape, STARTS_OF_MAIL, base64, mail_message_with_a_marker_from,
    quoted_printable, uuencoded, yenc as in_yenc,
};

use regex_syntax::parse;

const MESSAGES_TRIED: u64 = 20_000;
const CHOICES_FOR_EACH_MESSAGE: usize = 200;
const GENERIC: SignatureGroup = SignatureGroup(0);
const BINHEX_NOTICE: &[u8] = b"(This file must be converted with BinHex 4.0)";

fn image_with_a_signature_for(content: &[u8]) -> Vec<u8> {
    image_of(ImageBuilder::new(), content)
}

fn image_of(mut builder: ImageBuilder, content: &[u8]) -> Vec<u8> {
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
        ObjectKind::Html,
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
const MARKER_IN_BASE64_WITHOUT_PADDING: &str = "bW9yZSB3b3JkcyBQTEFOVEVETUFSS0VSIHdvcmRzIGVuZGVk";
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
            DetectedAndNamed,
        ),
        (
            "a report holding an encoded message of its own",
            format!(
                "{HEAD}Content-Type: message/disposition-notification\n\n\
Content-Transfer-Encoding:\n base64\n{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}\n"
            ),
            DetectedAndNamed,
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
            DetectedAndNamed,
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
            "a section of an empty boundary",
            section("--\n\nwords\n----\n").replace("\"abcd\"", ""),
            Named,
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
            Clean,
        ),
        (
            "a separator after no blank line and before no message",
            format!("{DATED}{HEAD}\nwords\n{DATED}words\n"),
            Named,
        ),
        (
            "a text whose first line starts like a separator",
            "From my experience of mail\nwe went on\n\nand on\n".to_owned(),
            Clean,
        ),
        (
            "a body whose first line starts like a separator",
            in_one_part("base64", "RnJvbSBteSBleHBlcmllbmNlCndlIHdlbnQgb24K"),
            Clean,
        ),
    ]
}

fn mailboxes_whose_first_message_is_encoded() -> Vec<(&'static str, String, Found)> {
    use Found::Clean;
    vec![
        (
            "a mailbox whose first message ends in the padding of its base64",
            format!(
                "{DATED}{HEAD}Content-Transfer-Encoding: base64\n\nd29yZA==\n\n\
{DATED}{HEAD}\n{}",
                base64_marker_at_every_place_in_a_group()
            ),
            Clean,
        ),
        (
            "a mailbox of an encoded message and one with an attachment and a block",
            format!(
                "{DATED}{HEAD}Content-Transfer-Encoding: quoted-printable\n\nwords\n\n\
{DATED}Received: from a by b\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n\
{FIRST_LINE_IN_BASE64}\n\n{DATED}{}",
                section(
                    "--abcd\nContent-Type: text/plain\n\nbegin 644 b\n#0V%T\n`\nend\n--abcd--\n"
                )
            ),
            Clean,
        ),
        (
            "a mailbox whose first message is encoded",
            format!(
                "{DATED}{HEAD}Content-Transfer-Encoding: quoted-printable\n\nwords=20\n\n\
{DATED}{HEAD}\nwords\n"
            ),
            Clean,
        ),
    ]
}

#[test]
fn a_block_behind_an_encoded_message_is_clean_whatever_its_lines_look_like() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let line_holding = |letters: &str| format!("M{letters}{}\n", "1".repeat(60 - letters.len()));
    for (name, block) in [
        ("an escaped letter", line_holding("=41")),
        ("an escaped line end", line_holding("11111=0A")),
        ("an escaped return", line_holding("11111=0D")),
        (
            "a last letter that is an escape",
            format!("M{}=\n", "1".repeat(59)),
        ),
    ] {
        let mailbox = format!(
            "{DATED}{HEAD}Content-Transfer-Encoding: quoted-printable\n\nwords\n\n\
{DATED}{HEAD}\nbegin 644 a.bin\n{}{block}{}`\nend\n\nwords\n\n{DATED}{HEAD}\nwords\n",
            line_holding("1"),
            line_holding("2")
        );
        assert_eq!(found_in(&image, mailbox.as_bytes()), Found::Clean, "{name}");
    }
    let padded = format!(
        "{DATED}{HEAD}Content-Transfer-Encoding: quoted-printable\n\nwords\n\n\
{DATED}{HEAD}\nbegin-base64 644 a.bin\nd29yZHM=\n====\n\nwords\n"
    );
    assert_eq!(found_in(&image, padded.as_bytes()), Found::Clean);
}

fn attached_messages_sent_as_they_are() -> Vec<(&'static str, String, Found)> {
    use Found::{Detected, DetectedAndNamed};
    let attached = |encoding: &str, message: &str| {
        format!(
            "{HEAD}Content-Type: message/rfc822\nContent-Transfer-Encoding: {encoding}\n\n{message}"
        )
    };
    let encoded = format!(
        "{HEAD}Content-Transfer-Encoding: quoted-printable\n\n{MARKER_IN_QUOTED_PRINTABLE}\n"
    );
    let two_parts = |first: &str| {
        section(&format!(
            "--abcd\nContent-Transfer-Encoding: base64\n\n{first}\n--abcd\n\
Content-Transfer-Encoding: base64\n\n{MARKER_IN_BASE64}\n--abcd--\n"
        ))
    };
    vec![
        (
            "a message sent as it is that states base64",
            attached("base64", &encoded),
            Detected,
        ),
        (
            "a message sent as it is that states an encoding nobody knows",
            attached("words", &encoded),
            Detected,
        ),
        (
            "one that states quoted-printable, whose padding stands before a delimiter",
            attached("quoted-printable", &two_parts("d29yZHM=")),
            Detected,
        ),
        (
            "one that states quoted-printable and holds what is no escape",
            attached("quoted-printable", &two_parts("d29yZA==")),
            Detected,
        ),
        (
            "one that states quoted-printable, whose section never begins",
            attached(
                "quoted-printable",
                &two_parts("d29yZHM").replace("\"abcd\"", "\"other\""),
            ),
            DetectedAndNamed,
        ),
        (
            "a damaged one that states quoted-printable, with a block",
            attached(
                "quoted-printable",
                &text(&format!("begin 644 a\n#0V%T\n~~\n{}", uuencoded_behind(""))),
            ),
            DetectedAndNamed,
        ),
    ]
}

fn mailboxes_whose_section_never_closes() -> Vec<(&'static str, String, Found)> {
    use Found::Clean;
    let never_closed = |encoding: &str, content: &str| {
        format!(
            "{DATED}{HEAD}Content-Type: multipart/mixed; boundary=open\n\n--open\n\
Content-Type: text/html\nContent-Transfer-Encoding: {encoding}\n\n{content}\n"
        )
    };
    let next = format!("{DATED}{HEAD}\nwords\n");
    let everywhere = base64_marker_at_every_place_in_a_group();
    vec![
        (
            "a section that never closes before the next message",
            format!("{}\n{next}", never_closed("base64", FIRST_LINE_IN_BASE64)),
            Clean,
        ),
        (
            "sections that never close, one message after another",
            format!(
                "{0}\n{0}\n{next}",
                never_closed("quoted-printable", "words=20\n")
            ),
            Clean,
        ),
        (
            "a part of such a section that ends at its delimiter in a later message",
            format!(
                "{}\n{next}\n{next}--open--\n{everywhere}",
                never_closed("base64", FIRST_LINE_IN_BASE64)
            ),
            Clean,
        ),
        (
            "a separator behind no blank line in a section that never closes",
            format!("{}{next}", never_closed("base64", FIRST_LINE_IN_BASE64)),
            Clean,
        ),
        (
            "a separator inside a part whose section closes behind it",
            format!(
                "{}\n{next}--open--\n",
                never_closed("base64", FIRST_LINE_IN_BASE64)
            ),
            Clean,
        ),
    ]
}

fn base64_marker_at_every_place_in_a_group() -> String {
    ["", "A", "AA", "AAA"]
        .map(|before| format!("{before}{MARKER_IN_BASE64}\n"))
        .concat()
        .replace('=', "")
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

fn in_lines(text: Vec<u8>) -> String {
    String::from_utf8(text).unwrap().replace('\r', "")
}

fn uuencoded_marker() -> String {
    let marked = format!("words {} words", String::from_utf8_lossy(MAIL_MARKER));
    in_lines(uuencoded(marked.as_bytes()))
}

fn yenc_marker() -> String {
    format!("{}\n", yenc("zvkx~onwk|uo|"))
}

fn base64_marker() -> String {
    format!("begin-base64 644 x\n{MARKER_IN_BASE64}\n====\n")
}

fn whole_blocks() -> Vec<(&'static str, String, Found)> {
    use Found::{Clean, Detected};
    let uuencoded_marker = uuencoded_marker();
    let base64_marker = base64_marker();
    let harmless = in_lines(uuencoded(b"words"));
    vec![
        ("whole uuencoded", uuencoded_marker.clone(), Detected),
        (
            "uuencoded behind a mark",
            format!("\u{feff}{uuencoded_marker}"),
            Detected,
        ),
        (
            "an encoded name",
            uuencoded_marker.replace("begin 644 a.bin", "begin-encoded 644 YQ=="),
            Detected,
        ),
        (
            "a base64 block of an encoded name",
            base64_marker.replace("begin-base64 644 x", "begin-base64-encoded 644 YQ=="),
            Detected,
        ),
        (
            "a base64 block behind a tab",
            base64_marker.replace("begin-base64 ", "begin-base64\t"),
            Detected,
        ),
        (
            "a base64 block that goes on after its padding",
            format!("begin-base64 644 x\naGk=\n{MARKER_IN_BASE64}\n====\n"),
            Detected,
        ),
        (
            "a base64 block with padding inside its data",
            base64_marker.replace("bW9yZ", "bW9yZ="),
            Detected,
        ),
        (
            "a base64 block of one long line that goes on after its padding",
            format!(
                "begin-base64 644 x\n{}bQ=={MARKER_IN_BASE64}\n====\n",
                "bW9y".repeat(50_000)
            ),
            Detected,
        ),
        (
            "a signature after uuencoded data",
            format!("{harmless}-- \nJOHN\n"),
            Clean,
        ),
        (
            "capitals after uuencoded data",
            format!("{harmless}\nREGARDS\n"),
            Clean,
        ),
    ]
}

fn damaged_blocks() -> Vec<(&'static str, String, Found)> {
    use Found::{DetectedAndNamed, Named};
    let uuencoded_marker = uuencoded_marker();
    let base64_marker = base64_marker();
    let yenc_marker = yenc_marker();
    let data = uuencoded_marker.lines().nth(1).unwrap();
    vec![
        (
            "a base64 block holding the opening line of another",
            format!("begin-base64 644 x\nbegin 644 b\nend\n{MARKER_IN_BASE64}\n====\n"),
            Named,
        ),
        (
            "a lone return in the opening line of a base64 block",
            base64_marker.replace("644 x\n", "644 x\rab\n"),
            Named,
        ),
        (
            "a return after the opening line",
            uuencoded_marker.replace("a.bin\n", "a.bin\n\r"),
            DetectedAndNamed,
        ),
        (
            "data after the end of the data",
            format!("begin 644 x\n`\n{data}\n`\nend\n"),
            DetectedAndNamed,
        ),
        (
            "data that ends behind a line of another kind",
            format!("begin 644 x\nno data\nno data\n{data}\n`\nend\n"),
            DetectedAndNamed,
        ),
        (
            "data of a count no letter gives",
            format!("begin 644 x\n\u{1}{}\n`\nend\n", data.get(1..).unwrap()),
            Named,
        ),
        (
            "a lone return in a block",
            uuencoded_marker.replace("a.bin\n", "a.b\rin\n"),
            DetectedAndNamed,
        ),
        (
            "a NUL in a block",
            uuencoded_marker.replace(data, &format!("\0{data}")),
            DetectedAndNamed,
        ),
        (
            "a yEnc block that never ends",
            yenc_marker.replace("=yend", "yend"),
            DetectedAndNamed,
        ),
        (
            "a yEnc block of a bare end",
            yenc_marker.replace("=yend size", "=yend_size"),
            DetectedAndNamed,
        ),
        (
            "a yEnc block cut by another",
            format!("=ybegin line=1 size=1 name=b\nk\n{yenc_marker}"),
            DetectedAndNamed,
        ),
        (
            "a base64 block that never ends",
            base64_marker.replace("====\n", ""),
            DetectedAndNamed,
        ),
        (
            "a base64 block cut by words",
            base64_marker.replace("====", "words, words"),
            DetectedAndNamed,
        ),
        (
            "a base64 block cut by a uuencoded one",
            format!("begin-base64 644 x\naGk=\n{uuencoded_marker}"),
            DetectedAndNamed,
        ),
    ]
}

fn quoted_and_encrypted_text() -> Vec<(&'static str, String, Found)> {
    use Found::{Clean, Named};
    let uuencoded_marker = uuencoded_marker();
    let base64_marker = base64_marker();
    let yenc_marker = yenc_marker();
    let quoted = |text: &str| {
        text.lines()
            .fold(String::new(), |all, line| all + "> " + line + "\n")
    };
    let pgp = |start: &str| format!("{start}\nVersion: 1\n\nabc\n");
    vec![
        (
            "PGP cut short",
            "words\n-----BEGIN PGP MESSAGE-----".to_owned(),
            Named,
        ),
        ("quoted uuencoded", quoted(&uuencoded_marker), Named),
        ("quoted base64", quoted(&base64_marker), Named),
        ("quoted yEnc", quoted(&yenc_marker), Named),
        (
            "a quoted start of nothing",
            quoted("begin 644 x\nwords, words\n"),
            Clean,
        ),
        ("PGP", pgp("-----BEGIN PGP MESSAGE-----"), Named),
        ("quoted PGP", pgp("> -----BEGIN PGP MESSAGE-----"), Named),
        (
            "a part of PGP",
            pgp("-----BEGIN PGP MESSAGE, PART 1/2-----"),
            Named,
        ),
        (
            "PGP before a control",
            pgp("-----BEGIN PGP MESSAGE-----\u{b}"),
            Named,
        ),
        (
            "a PGP signature",
            pgp("-----BEGIN PGP SIGNATURE-----"),
            Clean,
        ),
        (
            "quoted BinHex",
            "> (This file must be converted with BinHex 4.0)\n>\n> :abc:\n".to_owned(),
            Named,
        ),
    ]
}

#[test]
fn a_whole_block_is_decoded_and_a_damaged_or_quoted_one_is_named() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let mut wrong = Vec::new();
    for (block, text, expected) in [
        whole_blocks(),
        damaged_blocks(),
        quoted_and_encrypted_text(),
    ]
    .concat()
    {
        for (place, message) in [
            ("a body", format!("{HEAD}\n{text}")),
            (
                "base64",
                in_one_part(
                    "base64",
                    &String::from_utf8(base64(text.as_bytes())).unwrap(),
                ),
            ),
        ] {
            let found = found_in(&image, message.as_bytes());
            if found != expected {
                wrong.push(format!("{block} in {place}: {found:?}, not {expected:?}"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

#[test]
fn a_block_is_found_whoever_takes_its_lines_out_of_the_text_around_it() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let within_uuencoded = (0..200)
        .map(|letters| {
            let content = "z".repeat(letters) + &String::from_utf8_lossy(MAIL_MARKER);
            let encoded = in_lines(base64(content.as_bytes()));
            let block = format!("begin-base64 644 x\n{encoded}\n====\n");
            in_lines(uuencoded(block.as_bytes()))
        })
        .find(|text| !text.contains('='))
        .unwrap();
    let uuencoded_marker = in_lines(uuencoded(MAIL_MARKER));
    let in_quoted_printable = |text: &str| text.replace('=', "=3D");
    let messages = [
        (
            "a block taken out of an attached message",
            format!("{HEAD}Content-Type: message/rfc822\n\n{HEAD}\nwords\n{within_uuencoded}"),
        ),
        (
            "a block taken out of text that starts like mail",
            format!(
                "{HEAD}Content-Type: text/html\nContent-Transfer-Encoding: quoted-printable\n\n{}",
                in_quoted_printable(&format!("Subject: s\nend\n{within_uuencoded}"))
            ),
        ),
        (
            "a block whose end of data is written as an escape",
            in_one_part(
                "quoted-printable",
                &in_quoted_printable(&uuencoded_marker).replace("\n`\n", "\n=20\n"),
            ),
        ),
        (
            "a block of lines ended by a line feed and a return",
            format!("{HEAD}\nwords\n{uuencoded_marker}").replace('\n', "\n\r"),
        ),
        (
            "a soft break before two line ends",
            format!(
                "{HEAD}Content-Type: text/html\nContent-Transfer-Encoding: quoted-printable\n\nwords PLANTED=\nMARKER\n"
            )
            .replace('\n', "\r\r\n"),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, message) in messages {
        let found = found_in(&image, message.as_bytes());
        if found != Found::Detected {
            wrong.push(format!("{name}: {found:?}"));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

#[test]
fn a_block_taken_out_of_an_attached_message_handed_on_whole_is_searched() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let base64_block = format!("begin-base64 644 x\n{MARKER_IN_BASE64}\n====\n");
    let block = String::from_utf8(uuencoded(base64_block.as_bytes())).unwrap();
    let message = format!(
        "{HEAD}Content-Type: message/rfc822\nContent-Type: text/plain\n\n{HEAD}\nwords\n{}",
        block.replace('\r', "")
    );
    assert!(matches!(
        found_in(&image, message.as_bytes()),
        Found::Detected | Found::DetectedAndNamed
    ));
}

#[test]
fn content_in_a_line_the_first_reading_leaves_out_is_found() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let mut wrong = Vec::new();
    for name in ["Date", "Message-Id"] {
        let body = format!("{name}: words {MARKER_IN_QUOTED_PRINTABLE}\nwords\n");
        let headers = "Content-Type: text/html\nContent-Transfer-Encoding: quoted-printable\n\n";
        let message = format!("{HEAD}{headers}{body}");
        for (place, message) in [
            ("a body", message.clone()),
            ("a part", in_one_part("quoted-printable", &body)),
            (
                "an attached message",
                format!("{HEAD}Content-Type: message/rfc822\n\n{message}"),
            ),
            (
                "a mailbox",
                format!("{DATED}{HEAD}\nwords\n\n{DATED}{message}"),
            ),
        ] {
            let found = found_in(&image, message.as_bytes());
            if found != Found::Detected {
                wrong.push(format!("{name} in {place}: {found:?}"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

#[test]
fn content_across_lines_the_first_reading_drops_or_changes_is_found() {
    let mut wrong = Vec::new();
    for (lines, encoding, body, content) in [
        (
            "blank lines in a row",
            "quoted-printable",
            "=50LANTED\n\n\n=4DARKER",
            "PLANTED\n\n\nMARKER",
        ),
        (
            "many blank lines in a row",
            "quoted-printable",
            "=50LANTED\n\n\n\n\n\n=4DARKER",
            "PLANTED\n\n\n\n\n\nMARKER",
        ),
        (
            "lines of semicolons in a row",
            "quoted-printable",
            "=50LANTED;\n;\n;\n;\n=4DARKER",
            "PLANTED;\n;\n;\n;\nMARKER",
        ),
        (
            "lines of blanks and semicolons in a row",
            "quoted-printable",
            "=50LANTED\n ;\n\t;\n=4DARKER",
            "PLANTED\n ;\n\t;\nMARKER",
        ),
        (
            "a line of blanks",
            "quoted-printable",
            "=50LANTED\n \t \n=4DARKER",
            "PLANTED\n\nMARKER",
        ),
        (
            "a line of one blank",
            "quoted-printable",
            "=50LANTED\n \n=4DARKER",
            "PLANTED\n\nMARKER",
        ),
        (
            "blanks at the end of a line",
            "quoted-printable",
            "=50LANTED \t\n=4DARKER",
            "PLANTED\nMARKER",
        ),
        (
            "blank lines in a row",
            "7bit",
            "PLANTED\n\n\nMARKER",
            "PLANTED\n\n\nMARKER",
        ),
        (
            "a line of blanks",
            "7bit",
            "PLANTED\n \t \nMARKER",
            "PLANTED\n \t \nMARKER",
        ),
    ] {
        let image = image_with_a_signature_for(content.as_bytes());
        let image = Image::open(&image).unwrap();
        for content_type in ["text/plain", "text/html", "application/octet-stream"] {
            let headers =
                format!("Content-Type: {content_type}\nContent-Transfer-Encoding: {encoding}\n\n");
            for (place, message) in [
                ("a body", format!("{HEAD}{headers}words\n{body}\n")),
                (
                    "a part",
                    section(&format!("--abcd\n{headers}words\n{body}\n--abcd--\n")),
                ),
                (
                    "a mailbox",
                    format!("{DATED}{HEAD}\nwords\n\n{DATED}{HEAD}{headers}words\n{body}\n"),
                ),
            ] {
                let found = found_in(&image, message.as_bytes());
                if found != Found::Detected {
                    wrong.push(format!(
                        "{lines}, {encoding}, {content_type}, {place}: {found:?}"
                    ));
                }
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

#[derive(Default)]
struct ObjectsScanned(usize);

impl ObjectObserver for ObjectsScanned {
    fn object_finished(&mut self, _: &FinishedObject<'_>) {
        self.0 = self.0.saturating_add(1);
    }
}

#[test]
fn no_object_holds_what_two_parts_between_undeclared_delimiters_decode_to() {
    let marker = std::str::from_utf8(MAIL_MARKER).unwrap();
    let (first, second) = marker.split_at(marker.len().div_euclid(2));
    let first = format!("{first:?>width$}", width = first.len().next_multiple_of(3));
    let second_padded = format!(
        "{second:?<width$}",
        width = second.len().next_multiple_of(3)
    );
    let part = |boundary: &str, content: &str| {
        format!(
            "--{boundary}\nContent-Type: text/plain\nContent-Transfer-Encoding: base64\n\n{}\n",
            String::from_utf8(base64(content.as_bytes()))
                .unwrap()
                .trim_end()
        )
    };
    let mut detected = Vec::new();
    for boundary in ["b", "bb", "bbb", "bbbb"] {
        let joined = letters_decoded(&format!(
            "{}{}",
            part(boundary, &first).split_once("base64\n\n").unwrap().1,
            part(boundary, &second_padded)
        ));
        let image = image_with_a_signature_for(&joined);
        let image = Image::open(&image).unwrap();
        for headers in [
            HEAD,
            "From: a@b.c\nContent-Type : multipart/mixed; boundary=z\n",
        ] {
            let parts = format!(
                "{}{}",
                part(boundary, &first),
                part(boundary, &second_padded)
            );
            let message = format!("{headers}\nwords\n\n{parts}--{boundary}--\n");
            if matches!(
                found_in(&image, message.as_bytes()),
                Found::Detected | Found::DetectedAndNamed
            ) {
                detected.push(boundary);
            }
        }
    }
    assert_eq!(detected, Vec::<&str>::new());
}

#[test]
fn a_part_a_limit_leaves_out_is_not_scanned_as_extra_content_either() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let content = String::from_utf8(base64(&[b'a'; 3000])).unwrap();
    let message = in_one_part("base64", &content);
    let default = Limits::default();
    for (left_out_by, limits) in [
        (
            Limit::LargestScan,
            Limits {
                largest_scan: Some(5000),
                ..default
            },
        ),
        (
            Limit::MostFiles,
            Limits {
                most_files: Some(1),
                ..default
            },
        ),
    ] {
        let mut objects = ObjectsScanned::default();
        let report = scan_with_modules(
            &image,
            &message.as_bytes(),
            &ScanSettings {
                limits,
                ..ScanSettings::default()
            },
            FormatModules::built_in(),
            &mut objects,
        );
        let reached: Vec<_> = report.limits.iter().map(|event| event.limit).collect();
        assert_eq!((reached, objects.0), (vec![left_out_by], 1));
    }
}

fn a_container_signature(
    container: KindCondition,
    entry_name: Option<&str>,
) -> ContainerSignature<'static> {
    ContainerSignature {
        name: "Test.Entry",
        indicator: Indicator::Strong,
        container,
        container_size: SizeCondition::Any,
        entry_name: entry_name.map(|name| parse(name).unwrap()),
        compressed_size: SizeCondition::Exactly(1),
        real_size: SizeCondition::Any,
        encrypted: None,
        position: SizeCondition::Any,
        stated_check: None,
    }
}

#[test]
fn names_of_parts_take_memory_only_when_a_signature_can_be_tested_on_them() {
    const PARTS: usize = 400;
    const READING_MEMORY: u64 = 128 * 1024;
    let name = "n".repeat(900);
    let part = format!(
        "--abcd\nContent-Type: application/x; name={name}\nContent-Transfer-Encoding: base64\n\nd29yZHM=\n"
    );
    let marked = attachment(
        "base64",
        &format!("{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}"),
    );
    let message = section(&format!("{}{marked}", part.repeat(PARTS)));
    for (container, entry_name, names_are_tested) in [
        (None, None, false),
        (Some(KindCondition::Kind(ObjectKind::Zip)), Some("a"), false),
        (Some(KindCondition::Kind(ObjectKind::Mail)), None, false),
        (Some(KindCondition::Kind(ObjectKind::Mail)), Some("a"), true),
        (
            Some(KindCondition::Kind(ObjectKind::Mhtml)),
            Some("a"),
            true,
        ),
        (Some(KindCondition::AnyKind), Some("a"), true),
    ] {
        let mut builder = ImageBuilder::new();
        if let Some(container) = container {
            builder
                .add_container_signature(&a_container_signature(container, entry_name))
                .unwrap();
        }
        let image = image_of(builder, MAIL_MARKER);
        let image = Image::open(&image).unwrap();
        let report = scan_with_modules(
            &image,
            &message.as_bytes(),
            &ScanSettings {
                limits: Limits {
                    most_regenerated_reading_memory: Some(READING_MEMORY),
                    ..Limits::default()
                },
                ..ScanSettings::default()
            },
            FormatModules::built_in(),
            &mut Unobserved,
        );
        let memory_ran_out = report
            .limits
            .iter()
            .any(|event| event.limit == Limit::RegeneratedReadingMemory);
        assert_eq!(
            (report.verdict, memory_ran_out),
            (Verdict::StrongIndicator, names_are_tested),
            "{container:?} {entry_name:?}: {:?}",
            report.limits
        );
    }
}

#[test]
fn the_names_of_parts_are_in_the_matched_content_without_a_signature_for_them() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let message = section(
        "--abcd\nContent-Type: application/x; name=seen.bin\nContent-Transfer-Encoding: base64\n\nd29yZHM=\n",
    );

    let content = matched_content(|observer| {
        scan_with_modules(
            &image,
            &message.as_bytes(),
            &ScanSettings::default(),
            FormatModules::built_in(),
            observer,
        )
    });

    let names: Vec<_> = content
        .seen
        .iter()
        .filter_map(|sighting| match &sighting.sight {
            Sight::Entry(entry) => Some(entry.name.as_deref()),
            _ => None,
        })
        .collect();
    assert_eq!(names, [Some(b"seen.bin".as_slice())]);
}

fn letters_decoded(text: &str) -> Vec<u8> {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sixes: Vec<u32> = text
        .bytes()
        .filter_map(|byte| LETTERS.iter().position(|letter| *letter == byte))
        .map(|six| u32::try_from(six).unwrap())
        .collect();
    sixes
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|group| {
            let [_, first, second, third] = group
                .iter()
                .fold(0, |all, six| all << 6 | six)
                .to_be_bytes();
            [first, second, third]
        })
        .collect()
}

fn objects_scanned_in(message: &str) -> usize {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let mut objects = ObjectsScanned::default();
    scan_with_modules(
        &image,
        &message.as_bytes(),
        &ScanSettings::default(),
        FormatModules::built_in(),
        &mut objects,
    );
    objects.0
}

#[test]
fn a_base64_part_is_scanned_once_whatever_lines_without_data_stand_in_it() {
    let part = |between: &str| {
        in_one_part(
            "base64",
            &format!("{FIRST_LINE_IN_BASE64}\n{between}{FIRST_LINE_IN_BASE64}\n{between}"),
        )
    };
    assert_eq!(
        objects_scanned_in(&part("\n\n\n;\n;\n \t \n")),
        objects_scanned_in(&part(""))
    );
    let goes_on_after_its_padding = in_one_part("base64", "d29yZA==\nd29yZHM=\n");
    let other_readings = 2;
    assert_eq!(
        objects_scanned_in(&goes_on_after_its_padding),
        objects_scanned_in(&part("")) + other_readings
    );
}

#[test]
fn a_block_in_the_encoded_text_around_the_parts_of_a_section_is_found() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let block = String::from_utf8(quoted_printable(uuencoded_marker().as_bytes())).unwrap();
    let part = "--abcd\n\nwords\n";
    let encoded = |parts: &str| {
        section(parts).replace(
            "Content-Type",
            "Content-Transfer-Encoding: quoted-printable\nContent-Type",
        )
    };
    let inner = format!(
        "--abcd\nContent-Type: multipart/mixed; boundary=inner\n\n{block}\n--inner\n\nwords\n--inner--\n"
    );
    for (place, message) in [
        (
            "before the parts",
            encoded(&format!("{block}\n{part}--abcd--\n")),
        ),
        (
            "after the parts",
            encoded(&format!("{part}--abcd--\n{block}\n")),
        ),
        (
            "before the parts of a section inside",
            encoded(&format!("{inner}--abcd--\n")),
        ),
        (
            "after a closing delimiter with junk",
            encoded(&format!("{part}--abcd--junk\n{block}\n")),
        ),
    ] {
        let found = found_in(&image, message.as_bytes());
        assert!(
            matches!(found, Found::Detected | Found::DetectedAndNamed),
            "{place}: {found:?}"
        );
    }
}

#[test]
fn a_block_in_a_decoded_part_is_found_in_a_file_the_databases_do_not_type_as_mail() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let decoded = |encoding: &str, text: &str| {
        let lines = if encoding == "base64" {
            base64(text.as_bytes())
        } else {
            quoted_printable(text.as_bytes())
        };
        String::from_utf8(lines).unwrap()
    };
    let mut wrong = Vec::new();
    for block in [uuencoded_marker(), yenc_marker(), base64_marker()] {
        for before in ["", "X-Id: 1\n\nwords\n", "words\n\n"] {
            for stated in ["message/rfc822", "message/x-odd", "text/plain", "a/b"] {
                for encoding in ["base64", "quoted-printable"] {
                    let content = decoded(encoding, &format!("{before}{block}"));
                    let part = format!(
                        "Content-Type: {stated}\nContent-Transfer-Encoding: {encoding}\n\n{content}\n"
                    );
                    for message in [
                        format!("X-Odd: 1\n{part}"),
                        format!(
                            "X-Odd: 1\nContent-Type: multipart/mixed; boundary=abcd\n\n\
--abcd\n{part}--abcd--\n"
                        ),
                    ] {
                        let found = found_in(&image, message.as_bytes());
                        if found != Found::Detected {
                            wrong.push(format!("{found:?}: {message}"));
                        }
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong, {}", wrong.len(), wrong[0]);
}

#[test]
fn a_decoded_part_is_scanned_again_as_mail_only_when_nothing_else_opens_it() {
    let block = in_lines(uuencoded(b"harmless words in a block"));
    let objects_under = |first_field: &str, encoding: &str, decoded: &str| {
        let content = if encoding == "base64" {
            base64(decoded.as_bytes())
        } else {
            decoded.replace('=', "=3D").into_bytes()
        };
        objects_scanned_in(&format!(
            "{first_field}\nContent-Transfer-Encoding: {encoding}\n\n{}",
            String::from_utf8(content).unwrap()
        ))
    };
    let objects_with = |encoding: &str, decoded: &str| objects_under("X-Odd: 1", encoding, decoded);
    let the_file_and_the_part = objects_with("base64", "words\n");
    let and_the_block = the_file_and_the_part + 1;
    for opened_by in [
        "From: a@b.c\n",
        "X-Id: 1\nContent-Type: multipart/mixed; boundary=b\n",
    ] {
        assert_eq!(
            objects_with("base64", &format!("{opened_by}\n{block}")),
            and_the_block,
            "{opened_by}"
        );
    }
    let read_again_as_mail = 1;
    let block_without_an_escape = in_lines(uuencoded(b"harmless"));
    for block in [&block_without_an_escape, &block] {
        assert_eq!(
            objects_with("quoted-printable", &format!("words=\n\n{block}")),
            and_the_block + read_again_as_mail,
            "{block}"
        );
    }
    for first_field in ["X-Odd: 1", "From: a@b.c"] {
        assert_eq!(
            objects_under(first_field, "base64", &format!("words\n\n{block}")),
            and_the_block + read_again_as_mail,
            "{first_field}"
        );
    }
}

#[test]
fn a_message_known_only_by_its_header_never_stands_for_the_same_one_typed_as_mail() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let content = "Content-Type: multipart/mixed; boundary=never\n\n--b\n\nwords\n--b--\n";
    let part = |first_field: &str| {
        let message = format!("{first_field}\n{content}");
        format!(
            "--abcd\nContent-Transfer-Encoding: base64\n\n{}\n",
            String::from_utf8(base64(message.as_bytes())).unwrap()
        )
    };
    let found_with = |parts: &str| {
        let file =
            format!("X-Odd: 1\nContent-Type: multipart/mixed; boundary=abcd\n\n{parts}--abcd--\n");
        found_in(&image, file.as_bytes())
    };
    let known_by_its_header = part("X-Id: 1");
    let typed_as_mail = part("From: a@b.c");
    assert_eq!(found_with(&known_by_its_header), Found::Clean);
    assert_eq!(found_with(&typed_as_mail), Found::Named);
    assert_eq!(
        found_with(&format!("{known_by_its_header}{typed_as_mail}")),
        Found::Named
    );
}

#[test]
fn a_section_that_states_no_subtype_is_read_as_a_section() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let whole = section(&format!(
        "--abcd\nContent-Transfer-Encoding: base64\n\n{MARKER_IN_BASE64}\n--abcd--\n"
    ));
    let without_a_subtype = whole.replace("multipart/mixed", "multipart");
    assert_ne!(whole, without_a_subtype);
    assert_eq!(
        found_in(&image, without_a_subtype.as_bytes()),
        Found::Detected
    );
}

const LINES_AROUND_BLOCKS: [&[u8]; 20] = [
    b"words here\r\n",
    b"\r\n",
    b"P I 1\r\n",
    b"\xef\xbb\xbf",
    b"Subject: words\r\n",
    b"Attached:\r\n",
    b"stray line\r\nNote: words\r\n",
    b"From here on\r\n",
    b"-- \r\n",
    b"THE END\r\n",
    b"1. begin 2 things\r\n",
    b"BEGIN\r\n",
    b"`\r\n",
    b"end\r\n",
    b"====\r\n",
    b"=yend\r\n",
    b"> quoted\r\n",
    b"begin 644 b\r\n",
    b"begin-base64 644 b\r\n",
    b"=ybegin line=128 size=1 name=b\r\n",
];

struct Draws(std::vec::IntoIter<u8>);

impl Draws {
    fn below(&mut self, count: usize) -> usize {
        let drawn = usize::from(self.0.next().unwrap_or(0));
        drawn.checked_rem(count).unwrap_or(0)
    }

    fn a_block_of(&mut self, content: &[u8]) -> Vec<u8> {
        match self.below(3) {
            0 => uuencoded(content),
            1 => in_yenc(content),
            _ => [
                b"begin-base64 644 a.bin\r\n",
                base64(content).as_slice(),
                b"\r\n====\r\n",
            ]
            .concat(),
        }
    }

    fn something_else(&mut self) -> Vec<u8> {
        let lines = LINES_AROUND_BLOCKS
            .get(self.below(LINES_AROUND_BLOCKS.len().saturating_add(8)))
            .copied();
        lines.map_or_else(
            || {
                self.a_block_of(
                    &b"harmless words of another block, of more than one line. ".repeat(2),
                )
            },
            <[u8]>::to_vec,
        )
    }

    fn a_marker_in_blocks(&mut self) -> Vec<u8> {
        let mut text = [b"words before ", MAIL_MARKER, b" and words after"].concat();
        for _ in 0..=self.below(3) {
            let block = self.a_block_of(&text);
            let other = self.something_else();
            text = match self.below(3) {
                0 => [other, block].concat(),
                1 => [block, other].concat(),
                _ => {
                    let lines: Vec<&[u8]> = other.split_inclusive(|byte| *byte == b'\n').collect();
                    let (before, after) = lines.split_at(self.below(lines.len().saturating_add(1)));
                    [before.concat(), block, after.concat()].concat()
                }
            };
        }
        text
    }

    fn a_message_yielding(&mut self, text: &[u8]) -> Vec<u8> {
        let head = b"From: a@b.c\r\nSubject: s\r\nMIME-Version: 1.0\r\n".as_slice();
        let in_parts = b"Content-Type: multipart/mixed; boundary=abcd\r\n\r\n".as_slice();
        let harmless = b"--abcd\r\n\r\nwords\r\n".as_slice();
        let closed = b"--abcd--\r\n".as_slice();
        let in_base64 = b"Content-Transfer-Encoding: base64\r\n\r\n".as_slice();
        let in_quoted_printable = b"Content-Transfer-Encoding: quoted-printable\r\n\r\n".as_slice();
        let attached = b"Content-Type: message/rfc822\r\n\r\n".as_slice();
        match self.below(8) {
            0 => [head, b"\r\n", text].concat(),
            1 => [head, in_base64, &base64(text)].concat(),
            2 => [head, in_quoted_printable, &quoted_printable(text)].concat(),
            3 => [head, in_parts, text, harmless, closed].concat(),
            4 => [head, in_parts, harmless, closed, text].concat(),
            5 => [head, in_parts, b"--abcd\r\n\r\n", text, b"\r\n", closed].concat(),
            6 => [head, attached, head, b"\r\n", text].concat(),
            _ => [
                head,
                in_parts,
                b"--abcd\r\n",
                in_base64,
                &base64(text),
                b"\r\n",
                closed,
            ]
            .concat(),
        }
    }
}

#[test]
fn a_block_is_found_before_after_inside_and_in_the_middle_of_anything_else() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let mut missed = Vec::new();
    for number in 0..MESSAGES_TRIED {
        let mut draws = Draws(choices_numbered(number).into_iter());
        let text = draws.a_marker_in_blocks();
        let message = draws.a_message_yielding(&text);
        if matches!(found_in(&image, &message), Found::Clean | Found::Named) {
            missed.push(message.escape_ascii().to_string());
        }
    }
    missed.sort_by_key(String::len);
    assert_eq!(missed.first(), None, "of {}", missed.len());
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
        mailboxes_whose_first_message_is_encoded(),
        mailboxes_whose_section_never_closes(),
        attached_messages_sent_as_they_are(),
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
fn a_mailbox_whose_boundary_looks_like_an_escape_is_clean() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let mailbox = |encoding: &str| {
        format!(
            "{DATED}{HEAD}Content-Transfer-Encoding: {encoding}\n\nFrom: words\n\n{DATED}{}",
            section(
                "--abcd\nContent-Type: multipart/x; boundary=\"=41\"\n\n--=41\n\nwords\n--=41--\n--abcd--\n"
            )
        )
    };
    for encoding in ["quoted-printable", "7bit"] {
        assert_eq!(
            found_in(&image, mailbox(encoding).as_bytes()),
            Found::Clean,
            "{encoding}"
        );
    }
}

fn in_quoted_printable(text: &str) -> String {
    text.replace('=', "=3D")
}

#[test]
fn an_attached_message_in_quoted_printable_with_parts_is_clean() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let parts = "------=_Next_1\nContent-Type: text/plain\n\nwords  \n-- \nname\n------=_Next_1\n\
Content-Type: text/html\nContent-Transfer-Encoding: quoted-printable\n\n<b>words=20</b>\n------=_Next_1--\n";
    let message =
        format!("{HEAD}Content-Type: multipart/mixed; boundary=\"----=_Next_1\"\n\n{parts}");
    let attached = |message: &str| {
        format!(
            "Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable\n\n{}",
            in_quoted_printable(message)
        )
    };
    let once = attached(&message);
    let twice = attached(&format!("{HEAD}{once}"));
    for (name, mail) in [
        ("alone", format!("{HEAD}{once}")),
        (
            "in a mailbox",
            format!("{DATED}{HEAD}{once}\n{DATED}{HEAD}\nwords\n"),
        ),
        (
            "in a section",
            section(&format!("--abcd\n\nwords\n--abcd\n{once}--abcd--\n")),
        ),
        ("within another", format!("{HEAD}{twice}")),
    ] {
        assert_eq!(found_in(&image, mail.as_bytes()), Found::Clean, "{name}");
    }
}

#[test]
fn a_long_attached_message_is_scanned_whole() {
    const MOST_BYTES_HELD: usize = 4 << 20;
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let marker = std::str::from_utf8(MAIL_MARKER).unwrap();
    let line = "words of an ordinary line that is plain text\n";
    let words = line.repeat(MOST_BYTES_HELD / line.len() + 5_000);
    let attached = |encoding: &str, message: &str| {
        format!(
            "{HEAD}Content-Type: message/rfc822\nContent-Transfer-Encoding: {encoding}\n\n{message}"
        )
    };
    for head in [
        HEAD.to_owned(),
        format!("{HEAD}Content-Type: text/plain\nContent-Transfer-Encoding: 7bit\n"),
    ] {
        for between in ["", "-- \nname\n", "\n\n"] {
            for (last, expected) in [("words", Found::Clean), (marker, Found::Detected)] {
                let message = format!("{head}\n{words}{between}{last}\n");
                let in_base64 = String::from_utf8(base64(message.as_bytes())).unwrap();
                for (encoding, sent) in [
                    ("quoted-printable", in_quoted_printable(&message)),
                    ("base64", in_base64),
                ] {
                    assert_eq!(
                        found_in(&image, attached(encoding, &sent).as_bytes()),
                        expected,
                        "{encoding}, {between:?}, {head:?}"
                    );
                }
            }
        }
    }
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
fn a_header_behind_a_lone_return_in_a_message_of_other_line_ends_is_found_and_named() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let message = section(&format!(
        "--abcd\nContent-Type: message/rfc822\n\nTo: a@b.c\n\rContent-Transfer-Encoding: base64\n\n\
{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}\n--abcd--\n"
    ))
    .replace("multipart/mixed", "multipart/signed")
    .replace('\n', "\r\n");
    assert_eq!(
        found_in(&image, message.as_bytes()),
        Found::DetectedAndNamed
    );
}

const UNDER_BASE64: &str = "X-Odd: 1\nContent-Transfer-Encoding: base64\n";
const UNDER_QUOTED_PRINTABLE: &str = "X-Odd: 1\nContent-Transfer-Encoding: quoted-printable\n\n";
const UNDER_UUENCODE: &str = "X-Odd: 1\nContent-Transfer-Encoding: x-uuencode\n\n";
const MARKER_ESCAPED: &str = "=50LANTEDMARKER";
const MARKER_IN_ONE_LINE_OF_BASE64: &str = "UExBTlRFRE1BUktFUiB3b3Jkcw==";

fn disguised_as_words(base64: &str) -> String {
    let mut text = String::new();
    for letter in base64.chars() {
        match letter {
            'a'..='z' => text.push('\u{e9}'),
            'A'..='Z' => text.push('.'),
            _ => {}
        }
        text.push(letter);
    }
    text
}

fn forms_mail_readers_decode() -> [(&'static str, String); 14] {
    let (first, second) = MARKER_IN_ONE_LINE_OF_BASE64.split_at(10);
    [
        (
            "a text line that starts as a uuencoded block does",
            format!("{UNDER_QUOTED_PRINTABLE}begin 100 words\n{MARKER_ESCAPED}\n"),
        ),
        (
            "a quoted-printable line of more than 999 bytes",
            format!(
                "{UNDER_QUOTED_PRINTABLE}{}{MARKER_ESCAPED}\n",
                "w".repeat(995)
            ),
        ),
        (
            "a body whose first line looks like a header",
            format!("{UNDER_QUOTED_PRINTABLE}Date: {MARKER_ESCAPED}\n"),
        ),
        (
            "an equals sign that ends no group of base64",
            format!("{UNDER_BASE64}\n{first}={second}\n"),
        ),
        (
            "a mode of four digits",
            format!("{UNDER_UUENCODE}begin 0644 a.bin\n-4$Q!3E1%1$U!4DM%4@  \n`\nend\n"),
        ),
        (
            "uuencoded lines without their last blanks",
            format!("{UNDER_UUENCODE}begin 644 a.bin\n/4$Q!3E1%1$U!4DM%4@\n\nend\n"),
        ),
        (
            "no blank line under the header",
            format!("{UNDER_BASE64}{MARKER_IN_ONE_LINE_OF_BASE64}\n"),
        ),
        (
            "a line of one space under the header",
            format!("{UNDER_BASE64} \n{MARKER_IN_ONE_LINE_OF_BASE64}\n"),
        ),
        (
            "base64 between bytes a decoder passes over",
            format!(
                "{UNDER_BASE64}\n- \n{}\n",
                disguised_as_words(&MARKER_IN_ONE_LINE_OF_BASE64.repeat(4))
            ),
        ),
        (
            "a vertical tab before the name of the encoding",
            format!(
                "X-Odd: 1\nContent-Transfer-Encoding: \u{b}base64\n\n{MARKER_IN_ONE_LINE_OF_BASE64}\n"
            ),
        ),
        (
            "a blank of another alphabet before the name of the encoding",
            format!(
                "X-Odd: 1\nContent-Transfer-Encoding: \u{a0}quoted-printable\n\n{MARKER_ESCAPED}\n"
            ),
        ),
        (
            "a second field without a name",
            format!(
                "X-Odd: 1\n: a\n{}",
                UNDER_QUOTED_PRINTABLE.trim_prefix("X-Odd: 1\n")
            ) + MARKER_ESCAPED
                + "\n",
        ),
        (
            "a second field with a quotation mark in its name",
            format!(
                "X-Odd: 1\nX\"-Two: a\n{}",
                UNDER_QUOTED_PRINTABLE.trim_prefix("X-Odd: 1\n")
            ) + MARKER_ESCAPED
                + "\n",
        ),
        (
            "a type left open above a body with no blank line before it",
            format!(
                "{UNDER_BASE64}Content-Type: application/x-sh;\n{MARKER_IN_ONE_LINE_OF_BASE64}\n"
            ),
        ),
    ]
}

#[test]
fn a_file_known_as_mail_by_its_header_is_decoded_as_mail_readers_decode_it() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let mut wrong = Vec::new();
    for (form, message) in forms_mail_readers_decode() {
        for (place, file) in [
            ("the file", message.clone()),
            (
                "a part",
                format!(
                    "X-Odd: 1\nContent-Type: multipart/mixed; boundary=abcd\n\n--abcd\n{message}\n--abcd--\n"
                ),
            ),
            (
                "an attached message",
                format!("X-Odd: 1\nContent-Type: message/rfc822\n\n{message}"),
            ),
        ] {
            for line_end in ["\n", "\r\n", "\r\r\n", "\r\r\r\r\n"] {
                let file = file.replace('\n', line_end);
                let found = found_in(&image, file.as_bytes());
                if !matches!(found, Found::Detected | Found::DetectedAndNamed) {
                    wrong.push(format!("{form}, in {place}, {line_end:?}: {found:?}"));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn a_text_that_only_resembles_these_forms_stays_clean_with_nothing_named() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    for text in [
        format!("{UNDER_QUOTED_PRINTABLE}begin 100 words\nand more words\n"),
        format!("{UNDER_QUOTED_PRINTABLE}{}\n", "w ".repeat(995)),
        format!("{UNDER_QUOTED_PRINTABLE}Date: today\n"),
        format!("{UNDER_BASE64}\nname = value\nother = words of a text\n"),
        format!("{UNDER_BASE64}words of a text, not letters of base64\n"),
        format!("{UNDER_BASE64} \nwords of a text, not letters of base64\n"),
        format!("{UNDER_UUENCODE}begin 0644 is how the mode is written\nwords\nend\n"),
        format!("{UNDER_UUENCODE}begin 644 words and more words of a text\nwords\n\nend\n"),
    ] {
        assert_eq!(found_in(&image, text.as_bytes()), Found::Clean, "{text:?}");
    }
}

fn sections_known_as_mail_by_their_header() -> Vec<(&'static str, String, Found)> {
    use Found::{Clean, DetectedAndNamed, Named};
    let under_a_section =
        |body: &str| format!("X-Odd: 1\nContent-Type: multipart/mixed; boundary=abcd\n\n{body}");
    let base64_part = "--abcd\nContent-Transfer-Encoding: base64\n\n";
    vec![
        (
            "a section with no delimiter",
            under_a_section("words\n"),
            Clean,
        ),
        (
            "a delimiter in another case, nothing found before it",
            under_a_section("words\n--ABCD\n\nwords\n"),
            Clean,
        ),
        (
            "a delimiter in another case within base64",
            under_a_section(&format!(
                "{base64_part}{FIRST_LINE_IN_BASE64}\n--ABCD\n{MARKER_IN_BASE64}\n--abcd--\n"
            )),
            Named,
        ),
        (
            "a part behind a delimiter no header states, nothing found before it",
            format!("{UNDER_BASE64}\nsome words\n--efgh\nContent-Type: a/b\n\nwords\n"),
            Clean,
        ),
        (
            "a part behind a delimiter no header states, within base64",
            format!(
                "{UNDER_BASE64}\n{FIRST_LINE_IN_BASE64}\n--efgh\n\
Content-Transfer-Encoding: base64\n\n{MARKER_IN_BASE64}\n"
            ),
            DetectedAndNamed,
        ),
    ]
}

fn texts_known_as_mail_by_their_header() -> Vec<(&'static str, String, Found)> {
    use Found::{Clean, Detected, Named};
    let whole = uuencoded_marker();
    let harmless_base64 = "aGFybWxlc3Mgd29yZHM=";
    let under_a_section =
        |body: &str| format!("X-Odd: 1\nContent-Type: multipart/mixed; boundary=abcd\n\n{body}");
    let base64_part = "--abcd\nContent-Transfer-Encoding: base64\n\n";
    let attached = "X-Odd: 1\nContent-Type: message/rfc822\n";
    vec![
        (
            "a block that decodes",
            format!("X-Odd: 1\nFROM: a\nTO: b\n\nwords\n{whole}"),
            Detected,
        ),
        (
            "a block without its end",
            "X-Odd: 1\nFROM: a\nTO: b\n\nbegin 644 a.bin\n%:&%R;6P \nno data of a block\n"
                .to_owned(),
            Named,
        ),
        (
            "a quoted block",
            format!(
                "X-Odd: 1\nFROM: a\nTO: b\n\n> {}",
                whole.replace('\n', "\n> ")
            ),
            Named,
        ),
        (
            "a message encrypted with PGP",
            "X-Odd: 1\nFROM: a\nTO: b\n\n-----BEGIN PGP MESSAGE-----\n\nhQEM\n".to_owned(),
            Named,
        ),
        (
            "a stated S/MIME type over words",
            "X-Odd: 1\nContent-Type: application/pkcs7-mime\n\
Content-Transfer-Encoding: base64\n\nsome words\n"
                .to_owned(),
            Clean,
        ),
        (
            "an S/MIME message",
            format!(
                "X-Odd: 1\nContent-Type: application/pkcs7-mime\n\
Content-Transfer-Encoding: base64\n\n{harmless_base64}\n"
            ),
            Named,
        ),
        (
            "a block in a text that states quoted-printable and holds no escape",
            format!(
                "{UNDER_QUOTED_PRINTABLE}words\n{}",
                in_lines(uuencoded(MAIL_MARKER))
            ),
            Detected,
        ),
        (
            "an attached message in quoted-printable, its header not encoded",
            format!(
                "{attached}Content-Transfer-Encoding: quoted-printable\n\nX-Id: 1\n\n{MARKER_ESCAPED}\n"
            ),
            Detected,
        ),
        (
            "a block encoded with an attached message",
            format!(
                "{attached}Content-Transfer-Encoding: quoted-printable\n\nX-Id: 1\n\n{}",
                whole.replace('=', "=3D").replace("begin", "=62egin")
            ),
            Detected,
        ),
        (
            "a part of an attached message that states an encoding it is not written in",
            format!(
                "{attached}Content-Transfer-Encoding: quoted-printable\n\n{}",
                under_a_section(&format!("{base64_part}{MARKER_IN_BASE64}\n--abcd--\n"))
            ),
            Detected,
        ),
        (
            "a line further down that names an encoding",
            format!(
                "X-Odd: 1\nFROM: a\nTO: b\n\nwords\nContent-Transfer-Encoding: base64\n\n\
{MARKER_IN_BASE64}\n"
            ),
            Detected,
        ),
        (
            "messages attached in one another past the deepest level",
            format!("{attached}\n").repeat(200) + "words\n",
            Clean,
        ),
        (
            "a message attached past the deepest level",
            format!(
                "{}{UNDER_BASE64}\n{MARKER_IN_BASE64}\n",
                format!("{attached}\n").repeat(200)
            ),
            Detected,
        ),
    ]
}

#[test]
fn a_file_known_as_mail_by_its_header_is_named_only_once_something_is_found_in_it() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let mut wrong = Vec::new();
    for (name, message, expected) in sections_known_as_mail_by_their_header()
        .into_iter()
        .chain(texts_known_as_mail_by_their_header())
    {
        for line_end in ["\n", "\r\n"] {
            let found = found_in(&image, message.replace('\n', line_end).as_bytes());
            if found != expected {
                wrong.push(format!("{name}, {line_end:?}: {found:?}, not {expected:?}"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

const BOUNDARIES_READERS_CUT_THEIR_OWN_WAY: [(&str, &str); 21] = [
    ("; boundary=@\"", "@"),
    ("; boundary=@\\", "@"),
    ("; boundary=@,", "@"),
    ("; boundary=@\u{b}", "@"),
    ("; boundary=@\u{1f}", "@"),
    ("; boundary=@\u{a0}", "@"),
    ("; boundary='@'", "@"),
    ("; boundary=''@", "@"),
    ("; boundary=<@>", "@"),
    ("; boundary=\"<@>\"", "@"),
    ("; boundary=\"@\u{b}\"", "@"),
    ("; boundary=\"\u{b}@\u{b}\"", "\u{b}@"),
    ("; boundary=\"@\\cd\"", "@\\cd"),
    ("; boundary=\"@\\cd\"", "@cd"),
    ("; boundary=\"@", "\"@"),
    ("; boundary=ab=@", "ab"),
    ("; boundary=ab[@", "ab"),
    ("; boundary*0=@\"", "@"),
    ("; boundary*0=\"@ \"", "@"),
    ("; boundary*=us-ascii''\"@\"", "@"),
    ("; boundary*0=@=1", "@"),
];

const HEADERS_ABOVE_AN_ENCODING: [&str; 6] = [
    "",
    "X-Id: 1\n",
    "X-Id: 1\n goes on\nContent-Type: a/b\n",
    "X-Id: 1\n \n",
    " goes on\n",
    "X-Id\u{a0}: 1\n",
];

fn places_of_a_section(section: &str, delimiter_stated: &str) -> [String; 5] {
    let opened = section.split_once("\n\n").unwrap();
    [
        section.to_owned(),
        format!(
            "{}\n\n--{delimiter_stated}\nContent-Type: text/plain\n\nwords\n{}",
            opened.0, opened.1
        ),
        format!("Content-Type: message/rfc822\n\nX-Two: 2\n{section}"),
        format!(
            "Content-Type: message/rfc822\n\
Content-Transfer-Encoding: quoted-printable\n\nX-Two: 2\n{section}"
        ),
        format!(
            "Content-Type: multipart/mixed; boundary=out\n\n--out\n\nwords\n--out\n{section}--out--\n"
        ),
    ]
}

#[test]
fn a_part_is_found_behind_a_delimiter_whatever_a_reader_takes_for_the_boundary() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let mut wrong = Vec::new();
    for (stated, delimits) in BOUNDARIES_READERS_CUT_THEIR_OWN_WAY {
        for boundary in ["ab", "----=_Part_1", "=_ab"] {
            let stated = stated.replace('@', boundary);
            let delimits = delimits.replace('@', boundary);
            for fields in HEADERS_ABOVE_AN_ENCODING {
                let section = format!(
                    "Content-Type: multipart/mixed{stated}\n\n--{delimits}\n\
{fields}Content-Transfer-Encoding: base64\n\n{MARKER_IN_BASE64}\n--{delimits}--\n"
                );
                let as_stated = stated.split_once('=').map_or("", |(_, value)| value);
                for (place, section) in places_of_a_section(&section, as_stated)
                    .into_iter()
                    .enumerate()
                {
                    for first in ["X-Odd: 1", "From: a@b.test"] {
                        for line_end in ["\n", "\r\r\n"] {
                            let message = format!("{first}\n{section}").replace('\n', line_end);
                            let found = found_in(&image, message.as_bytes());
                            if !matches!(found, Found::Detected | Found::DetectedAndNamed) {
                                wrong.push(format!("{place} {found:?}: {message:?}"));
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong: {:#?}",
        wrong.len(),
        &wrong[..wrong.len().min(400)]
    );
}

const BOUNDARIES_FAR_FROM_THEIR_DELIMITER: [(&str, &str); 15] = [
    ("boundary=----_=_NextPart_001_01C4", "----_"),
    ("boundary=_=_swift_v4_123_=_", "_"),
    ("boundary=~=_Part", "~"),
    ("boundary=\"_----=_Part_1\"", "_----"),
    ("boundary=\"_/ab\"", "_"),
    ("boundary=\"<_/ab>\"", "_"),
    ("boundary*1=\"cd\"; boundary*0=\"ab\"", "abcd"),
    ("boundary*2=e; boundary*0=\"ab\\\"\"; boundary*1=cd", "ab"),
    ("boundary=_\"", "_"),
    ("boundary=\"<+>\"", "+"),
    ("boundary=_/", "_"),
    ("boundary=ab--\"", "ab--"),
    ("boundary=ab--,", "ab--"),
    ("boundary=\"=?utf-8?q?ab?=\"", "ab"),
    ("boundary=\"=?utf-8?b?YWI=?=\"", "ab"),
];

#[test]
fn a_part_is_found_behind_a_delimiter_far_from_the_boundary_stated() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let mut wrong = Vec::new();
    let around = [
        "",
        "Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable\n\n",
    ];
    for (stated, delimits) in BOUNDARIES_FAR_FROM_THEIR_DELIMITER {
        for fields in HEADERS_ABOVE_AN_ENCODING {
            let behind_another = format!(
                "X-Odd: 1\nContent-Type: multipart/mixed; {stated}\n\n--{delimits}\n\
Content-Type: text/plain\n\nwords\n--{delimits}\n\
{fields}Content-Transfer-Encoding: base64\n\n{MARKER_IN_BASE64}\n--{delimits}--\n"
            );
            let found = found_in(&image, behind_another.as_bytes());
            if !matches!(found, Found::Detected | Found::DetectedAndNamed) {
                wrong.push(format!("{found:?}: {behind_another:?}"));
            }
            for (first, around) in [
                ("X-Odd: 1", around[0]),
                ("X-Odd: 1", around[1]),
                ("From: a@b.test", around[0]),
            ] {
                let message = format!(
                    "{first}\n{around}Content-Type: multipart/mixed; {stated}\n\n--{delimits}\n\
{fields}Content-Transfer-Encoding: base64\n\n{MARKER_IN_BASE64}\n--{delimits}--\n"
                );
                let found = found_in(&image, message.as_bytes());
                if !matches!(found, Found::Detected | Found::DetectedAndNamed) {
                    wrong.push(format!("{found:?}: {message:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}

#[test]
fn a_line_that_names_the_start_of_a_boundary_within_a_part_hides_nothing_of_it() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let quoted_printable = format!(
        "--Name=1\nContent-Transfer-Encoding: quoted-printable\n\n--Name\n{MARKER_IN_QUOTED_PRINTABLE}\n--Name=1--\n"
    );
    let base64 = format!(
        "--Name=1\nContent-Transfer-Encoding: base64\n\n--Name\n{MARKER_IN_BASE64}\n--Name=1--\n"
    );
    for part in [quoted_printable, base64] {
        for stated in ["Name=1\"", "\"<Name=1>\"", "\"Name=1\""] {
            let section = format!("Content-Type: multipart/mixed; boundary={stated}\n\n{part}");
            let alone = format!("X-Odd: 1\n{section}");
            assert!(
                matches!(
                    found_in(&image, alone.as_bytes()),
                    Found::Detected | Found::DetectedAndNamed
                ),
                "{alone:?}"
            );
            let attached = format!(
                "X-Odd: 1\nContent-Type: message/rfc822\n\
Content-Transfer-Encoding: quoted-printable\n\nX-Two: =32\n{section}"
            );
            assert_ne!(
                found_in(&image, attached.as_bytes()),
                Found::Clean,
                "{attached:?}"
            );
        }
    }
}

#[test]
fn a_part_is_found_behind_the_dashes_an_unquoted_boundary_begins_with() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let mut wrong = Vec::new();
    let a_line_read_in_pieces = format!("X-Id: {}\n", "a".repeat(2_100));
    for before in [
        "",
        "words\n\n",
        "------=_Part_1\nContent-Type: text/plain\n\nwords\n",
        "------=_Part_1\nContent-Transfer-Encoding: base64\n\nd29yZHM=\n",
        "------\nContent-Type: text/plain\n\nwords\n",
    ] {
        for fields in HEADERS_ABOVE_AN_ENCODING.into_iter().chain([
            a_line_read_in_pieces.as_str(),
            "--x: 1\n",
            "X-Id: 1\r\r\n",
        ]) {
            for first in [
                "X-Odd: 1\n",
                "From: a@b.test\n",
                "X-Odd: 1\nContent-Type: message/rfc822\n\
Content-Transfer-Encoding: quoted-printable\n\nX-Two: 2\n",
            ] {
                let message = format!(
                    "{first}Content-Type: multipart/mixed; boundary=----=_Part_1\n\n{before}------\n\
{fields}Content-Transfer-Encoding: base64\n\n{MARKER_IN_BASE64}\n--------\n"
                );
                let found = found_in(&image, message.as_bytes());
                if !matches!(found, Found::Detected | Found::DetectedAndNamed) {
                    wrong.push(format!("{found:?}: {message:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}

#[test]
fn a_line_of_dashes_within_a_text_part_ends_it_only_when_a_reader_may_cut_the_boundary_so() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    for (stated, dashes) in [
        ("\"----=_Part_1\"", "------"),
        ("----=_Part_1", "-------"),
        ("----_Part_1", "------"),
    ] {
        let boundary = stated.trim_matches('"');
        let message = format!(
            "From: a@b.test\nContent-Type: multipart/mixed; boundary={stated}\n\n--{boundary}\n\n\
words\n{dashes}\nContent-Type: a field that is quoted\n\nwords\n--{boundary}--\n"
        );
        assert_eq!(
            found_in(&image, message.as_bytes()),
            Found::Clean,
            "{message:?}"
        );
    }
}

#[test]
fn text_forwarded_around_the_parts_of_a_message_leaves_no_doubt() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    for forwarded in [
        "---------- Forwarded message ----------",
        "-----Original Message-----",
    ] {
        for first in ["X-Odd: 1", "From: a@b.test"] {
            let quoted = format!("{forwarded}\nFrom: a\nContent-Type: text/plain\n\nwords\n");
            let message = format!(
                "{first}\nContent-Type: multipart/mixed; boundary=\"----=_Part_1\"\n\n{quoted}\
------=_Part_1\n\nwords\n{quoted}------=_Part_1--\n{quoted}"
            );
            assert_eq!(
                found_in(&image, message.as_bytes()),
                Found::Clean,
                "{message:?}"
            );
        }
    }
}

#[test]
fn a_text_that_quotes_mail_between_dashes_is_clean() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    for text in [
        "--ab\nContent-Type: text/plain\n\nsome words\n--ab--\n",
        "--ab\nContent-Transfer-Encoding: base64\n\nsome words of a text\n--ab--\n",
        "--ab\nNote: the field below names an encoding\n\
Content-Transfer-Encoding: base64 is one\n\nsome words\n",
        "-- \nContent-Type: multipart/mixed; boundary=cd\n\nsome words\n",
        &format!(
            "--- Below this line is a copy\nNote: words\n\n\
Content-Transfer-Encoding: base64\n\n{MARKER_IN_BASE64}\n"
        ),
    ] {
        for above in [
            "X-Odd: 1\nContent-Type: multipart/mixed; boundary=other\n\nsome words\n\n",
            "X-Odd: 1\nContent-Type: multipart/mixed; boundary=\"other\n\nsome words\n\n",
            "some words\n\n",
        ] {
            let text = format!("{above}{text}");
            assert_eq!(found_in(&image, text.as_bytes()), Found::Clean, "{text:?}");
        }
    }
}

#[test]
fn a_body_that_begins_like_a_parameter_below_an_encoding_is_read_as_a_body() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let in_quoted_printable = "Content-Transfer-Encoding: quoted-printable\n";
    let body = format!("Content-Type: a/b;\nname=3D1 {MARKER_ESCAPED}\n");
    let mut wrong = Vec::new();
    for first in ["X-Odd: 1", "From: a@b.test"] {
        for message in [
            format!("{first}\n{in_quoted_printable}{body}"),
            format!("{first}\nContent-Type: message/rfc822\n\n{in_quoted_printable}{body}"),
            format!(
                "{first}\nContent-Type: multipart/mixed; boundary=abcd\n\n--abcd\n\
{in_quoted_printable}{body}--abcd--\n"
            ),
            format!(
                "{first}\n{in_quoted_printable}Content-Type: multipart/mixed; boundary=abcd\n\n\
--abcd\n{body}--abcd--\n"
            ),
        ] {
            let found = found_in(&image, message.as_bytes());
            if !matches!(found, Found::Detected | Found::DetectedAndNamed) {
                wrong.push(format!("{found:?}: {message:?}"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

#[test]
fn a_parameter_on_a_line_of_its_own_belongs_to_the_field_left_open_above_it() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let mut missed = Vec::new();
    for value in ["ab", "a:b", "\"a:b\""] {
        let unquoted = value.trim_matches('"');
        let entity = format!(
            "Content-Type: a/b;\nname={value}\nContent-Transfer-Encoding: base64\n\n\
{MARKER_IN_BASE64}\n"
        );
        for message in [
            format!("X-Odd: 1\n{entity}"),
            format!(
                "X-Odd: 1\nContent-Type: multipart/x; boundary=abcd\n\n--abcd\n{entity}--abcd--\n"
            ),
            format!(
                "X-Odd: 1\nContent-Type: multipart/x;\nboundary={value}\n\n--{unquoted}\n\
Content-Type: text/plain\n\nwords\n--{unquoted}\n{entity}--{unquoted}--\n"
            ),
        ] {
            for line_end in ["\n", "\r\n"] {
                let message = message.replace('\n', line_end);
                let found = found_in(&image, message.as_bytes());
                if found != Found::Detected {
                    missed.push(format!("{found:?}: {message:?}"));
                }
            }
        }
    }
    assert_eq!(missed, Vec::<String>::new());
}

#[test]
fn what_is_encoded_further_down_in_a_part_is_found_and_the_part_stays_whole() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let whole_part = "words\nContent-Transfer-Encoding: base64\n\n";
    let mut wrong = Vec::new();
    for (name, before, after) in [
        ("in its only part", "", ""),
        ("behind another part", "--abcd\n\nwords\n", ""),
        ("before another part", "", "--abcd\n\nwords\n"),
    ] {
        for line_end in ["\n", "\r\n"] {
            let message = format!(
                "X-Odd: 1\nContent-Type: multipart/mixed; boundary=abcd\n\n\
{before}--abcd\n\n{whole_part}{MARKER_IN_BASE64}\n{after}--abcd--\n"
            )
            .replace('\n', line_end);
            let found = found_in(&image, message.as_bytes());
            if found != Found::Detected {
                wrong.push(format!("{name}: {found:?}: {message:?}"));
            }
        }
    }
    let encoded = format!("{whole_part}{MARKER_IN_BASE64}");
    let holding_a_section = format!(
        "words\nContent-Type: multipart/x; boundary=q\n\n--q\n\
Content-Transfer-Encoding: base64\n\n{MARKER_IN_BASE64}\n--q\n\nmore words\n--q--\nlast words"
    );
    let next_message = "From a@b.test Mon Jan  5 10:00:00 2026\nX-Odd: 2\n\nother words\n";
    for (name, part, after) in [
        ("encoded further down", &encoded, "--abcd--\n"),
        ("holding a section", &holding_a_section, "--abcd--\n"),
        ("before the next message", &encoded, next_message),
    ] {
        let message = format!(
            "From a@b.test Mon Jan  5 10:00:00 2026\nX-Odd: 1\n\
Content-Type: multipart/mixed; boundary=abcd\n\n--abcd\n\n{part}\n{after}"
        );
        let lengths = lengths_scanned_in(&image, &message);
        if !lengths.contains(&u64::try_from(part.len()).unwrap()) {
            wrong.push(format!("{name}: no object is the whole part: {lengths:?}"));
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

#[test]
fn a_part_of_a_file_known_by_its_header_is_read_as_in_any_mail() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let in_a_part = |part: &str| {
        format!(
            "X-Odd: 1\nContent-Type: multipart/mixed; boundary=abcd\n\n--abcd\n{part}\n--abcd--\n"
        )
    };
    let mut wrong = Vec::new();
    for name in ["base64.", "'base64'", "x-base64"] {
        let field = format!("Content-Transfer-Encoding: {name}\n\n{MARKER_IN_BASE64}");
        for part in [
            field.clone(),
            format!("Content-Type: message/rfc822\n\nX-Odd: 1\n{field}"),
            format!("\nwords\n{field}"),
        ] {
            let found = found_in(&image, in_a_part(&part).as_bytes());
            if found != Found::Detected {
                wrong.push(format!("{found:?}: {part:?}"));
            }
        }
    }
    let attached = "a file that is attached as it is";
    for before in [
        "Content-Type: message/rfc822\n\nX-Odd: 1\nContent-Type: application/x-a\n\n",
        "words\n\n",
        "words\nmore words\n\n",
        "Content-Type: application/x-a\nwords\n\n",
        "Content-Type: application/x-a\nwords\nmore words\n\n",
    ] {
        for line_end in ["\n", "\r\n"] {
            let message = in_a_part(&format!("{before}{attached}")).replace('\n', line_end);
            let lengths = lengths_scanned_in(&image, &message);
            if !lengths.contains(&u64::try_from(attached.len()).unwrap()) {
                wrong.push(format!("{lengths:?}: {message:?}"));
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

fn lengths_scanned_in(image: &Image<'_>, message: &str) -> Vec<u64> {
    let mut lengths = LengthsScanned::default();
    scan_with_modules(
        image,
        &message.as_bytes(),
        &ScanSettings {
            matching: Matching::EveryMatch,
            ..ScanSettings::default()
        },
        FormatModules::built_in(),
        &mut lengths,
    );
    lengths.0
}

#[derive(Default)]
struct LengthsScanned(Vec<u64>);

impl ObjectObserver for LengthsScanned {
    fn object_finished(&mut self, object: &FinishedObject<'_>) {
        self.0.push(object.bytes.length());
    }
}

const DASHES: &str = "------\n";

fn parts_that_may_stand_above() -> Vec<String> {
    let alternative = "Content-Type: multipart/alternative; boundary=\"zz\"\n\n--zz\n";
    let attached = "Content-Type: message/rfc822\n";
    let in_quoted_printable = "Content-Transfer-Encoding: quoted-printable\n";
    [
        "Content-Type: text/plain\n\nwords\n".to_owned(),
        format!("{alternative}Content-Type: text/plain\n\nwords\n"),
        format!("{alternative}\nwords\n"),
        "Content-Type: multipart/mixed; boundary=\"--\"\n\n".to_owned(),
        format!("{alternative}\nwords\n--zz--\nwords\n"),
        "Content-Type: multipart/mixed; boundary=\"yy\"\n\nwords\n".to_owned(),
        format!("{attached}\nX-In: 1\n\nwords\n"),
        format!("{attached}{in_quoted_printable}\nX-In: 1\n\nwo=72ds\n"),
        format!("{in_quoted_printable}\nwo=72ds\n"),
        "Content-Transfer-Encoding: base64\n\nd29yZHMgYW5kIG1vcmUgd29yZHM=\n".to_owned(),
        format!("{in_quoted_printable}\nwords without an escape\n"),
        format!(
            "{in_quoted_printable}\nwords\n\nSubject: old\n\
Content-Type: multipart/mixed; boundary=\"qq\"\n\nold words\n"
        ),
        format!(
            "{in_quoted_printable}\nwo=72ds\n\nSubject: old\n\
Content-Type: multipart/mixed; boundary=\"qq\"\n\n--qq--\n"
        ),
        "Content-Type: multipart/alternative; boundary=\"zz\"\n\n--zz--\n".to_owned(),
    ]
    .map(|part| format!("{DASHES}{part}"))
    .to_vec()
}

fn every_order_of_up_to(most: usize, parts: &[String]) -> Vec<String> {
    let mut longest = vec![String::new()];
    let mut every = longest.clone();
    for _ in 0..most {
        longest = longest
            .iter()
            .flat_map(|above| parts.iter().map(move |part| format!("{above}{part}")))
            .collect();
        every.extend_from_slice(&longest);
    }
    every
}

fn clean_among(image: &Image<'_>, messages: impl Iterator<Item = String>) -> Vec<String> {
    messages
        .filter(|message| found_in(image, message.as_bytes()) == Found::Clean)
        .collect()
}

#[test]
fn an_encoded_part_is_never_passed_over_in_silence_whatever_stands_open_above_it() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let encoded =
        format!("Content-Transfer-Encoding: base64\n\n{MARKER_IN_BASE64_WITHOUT_PADDING}\n");
    let clean = clean_among(
        &image,
        every_order_of_up_to(3, &parts_that_may_stand_above())
            .iter()
            .flat_map(|above| {
                [
                    format!("{DASHES}X-Id: 1\n"),
                    "--qq\nX-Id: 1\n".to_owned(),
                    DASHES.to_owned(),
                ]
                .map(|before| {
                    format!(
                        "X-Odd: 1\nContent-Type: multipart/mixed; boundary=\"----\"\n\n\
{above}{before}{encoded}"
                    )
                })
            }),
    );
    assert!(
        clean.is_empty(),
        "{} clean: {:#?}",
        clean.len(),
        &clean[..clean.len().min(9)]
    );
}

#[test]
fn an_encoded_part_is_found_in_a_section_that_states_an_encoding_nothing_in_it_is_written_in() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let encoded =
        format!("Content-Transfer-Encoding: base64\n\n{MARKER_IN_BASE64_WITHOUT_PADDING}\n");
    let clean = clean_among(
        &image,
        every_order_of_up_to(2, &parts_that_may_stand_above())
            .iter()
            .flat_map(|above| {
                ["quoted-printable", "base64"].map(|stated| {
                    format!(
                        "X-Odd: 1\nContent-Type: multipart/mixed; boundary=\"----\"\n\
Content-Transfer-Encoding: {stated}\n\n{above}{DASHES}{encoded}"
                    )
                })
            }),
    );
    assert!(
        clean.is_empty(),
        "{} clean: {:#?}",
        clean.len(),
        &clean[..clean.len().min(9)]
    );
}

#[test]
fn an_encoded_part_a_content_field_interrupts_is_never_cut_in_silence() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let interrupted = format!(
        "Content-Transfer-Encoding: base64\n\nd29y\nContent-Type: ab/cd\n\n{MARKER_IN_BASE64}\n"
    );
    let clean = clean_among(
        &image,
        every_order_of_up_to(3, &parts_that_may_stand_above())
            .iter()
            .map(|above| {
                format!(
                    "X-Odd: 1\nContent-Type: multipart/mixed; boundary=\"----\"\n\n\
{above}{DASHES}{interrupted}"
                )
            }),
    );
    assert!(
        clean.is_empty(),
        "{} clean: {:#?}",
        clean.len(),
        &clean[..clean.len().min(9)]
    );
}

#[test]
fn an_encoded_part_cut_past_the_deepest_level_is_named() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let words_in_base64 = "Content-Transfer-Encoding: base64\n\nd29yZHMgYW5kIG1vcmUgd29yZHM=\n";
    for (parts, expected) in [(10, Found::Clean), (80, Found::Named)] {
        let message = format!("X-Odd: 1\n{}", words_in_base64.repeat(parts));
        assert_eq!(found_in(&image, message.as_bytes()), expected, "{parts}");
    }
}

const A_CATALOGUE: &str = "From: a@b.c\nMIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\
Content-Transfer-Encoding: 8bit\nPlural-Forms: nplurals=2; plural=(n != 1);\n";

fn a_catalogue_in(encoding: &str, translations: &str) -> String {
    A_CATALOGUE.replace("8bit", encoding) + translations
}

#[test]
fn a_catalogue_whose_translations_follow_its_header_at_once_is_clean() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let words = "The picture could not be read\nNo memory for a picture of %d pixels\n";
    let texts = [
        words.to_owned(),
        format!("{words}\n{words}"),
        format!("No account\n<b>Account:</b> %s\n<b>Status:</b> %s\n{words}\n{words}"),
        format!("No account\n<b>Account:</b> %s\n{words}<b>Status:</b> %s\nwords\n<b>Alias:</b>\n"),
    ];
    let mut wrong = Vec::new();
    for encoding in [
        "8bit",
        "7bit",
        "8-bit",
        "7-Bit",
        "16bit",
        "8 bit",
        "8_bits",
        "\"8-bit\"",
    ] {
        for translations in &texts {
            for line_end in ["\n", "\r\n"] {
                let catalogue = a_catalogue_in(encoding, translations);
                for above in ["", "From: a@b.c\nNo picture\nNo memory\n"] {
                    let catalogue = format!("{above}{catalogue}").replace('\n', line_end);
                    let found = found_in(&image, catalogue.as_bytes());
                    if found != Found::Clean {
                        wrong.push(format!("{found:?}: {catalogue:?}"));
                    }
                }
            }
        }
    }
    assert_eq!(wrong, Vec::<String>::new());
}

#[test]
fn a_file_below_a_header_that_breaks_off_and_goes_on_is_an_object_from_where_it_starts() {
    const STARTS_A_FILE: &[u8] = b"%FILE";
    let mut builder = ImageBuilder::new();
    builder.add_type_magic(MagicTable::Files, 0, STARTS_A_FILE, ObjectKind::BinaryData);
    let image = image_of(builder, MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let header_that_breaks_off = "words that end the header\nX-Id: 1\n";
    for encoding in ["8bit", "8-bit"] {
        for (between, file) in [
            ("", "%FILE of a text\n"),
            ("", "%FILE\0of\0a text\n"),
            ("X-Id: 2\n\n", "%FILE of a text\n"),
            ("X-Id: 2\n\n", "%FILE\0of\0a text\n"),
            ("words\nX-Id: 2\n \nX-Id: 3\n", "%FILE\0\nof words\n"),
            ("X-Id: 2\n\n", "a text no type knows\n"),
        ] {
            let below = [header_that_breaks_off, between, file].concat();
            let message = a_catalogue_in(encoding, &below);
            let scanned = lengths_scanned_in(&image, &message);
            for length in [below.len(), file.len()] {
                assert!(
                    scanned.contains(&u64::try_from(length).unwrap()),
                    "{encoding}, {length}: {scanned:?}: {message:?}"
                );
            }
        }
    }
}

#[test]
fn a_header_that_breaks_off_is_named_where_what_follows_may_be_read_in_another_way() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    let in_base64 = format!("{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}\n");
    let words = "words of a text\n".repeat(30);
    let mut unnamed = Vec::new();
    for (encoding, below) in [
        ("8-bit", format!("words\n{in_base64}")),
        ("8-bit", format!("words\n\n{in_base64}")),
        ("8-bit", format!("words\nX-Id: 1\n\n{in_base64}")),
        (
            "16bit",
            format!("words\nX-Id: 1\n{words}\n{in_base64}{words}"),
        ),
        ("x-words", format!("words\n{words}")),
        ("8-bit-base64", format!("words\n{words}")),
        ("7bit", format!("words\nX-Id: 1\n{in_base64}")),
        ("7bit", format!(" \n{MARKER_IN_BASE64}\nX-Id: 1\n")),
        ("x-uuencode", format!("words\nX-Id: 1\n{in_base64}")),
        ("base64", format!("words\n{words}")),
        ("quoted-printable", format!("words\nX-Id: 1\n{words}")),
        (
            "8bit",
            format!("words\nX-Id: 1\nContent-Transfer-Encoding: base64\n\n{in_base64}"),
        ),
        (
            "8bit",
            format!("words\nX-Id: 1\nContent-Transfer-Encoding: quoted-printable\n\n{words}"),
        ),
        (
            "8bit",
            format!("words\nX-Id: 1\nContent-Type: application/pkcs7-mime\n\n{words}"),
        ),
        (
            "8bit",
            format!("words\nContent-Disposition: attachment; filename=a\n\n{words}"),
        ),
        ("8bit", format!("words\nFrom the start: words\n\n{words}")),
        (
            "8bit",
            format!("words\n{}\n{words}", "X-Id: 1\n \n".repeat(200)),
        ),
    ] {
        for line_end in ["\n", "\r\n"] {
            for above in ["", "From: a@b.c\nNo picture\nNo memory\n"] {
                if !above.is_empty() && !matches!(encoding, "8-bit" | "16bit") {
                    continue;
                }
                let message =
                    format!("{above}{}", a_catalogue_in(encoding, &below)).replace('\n', line_end);
                let found = found_in(&image, message.as_bytes());
                if !matches!(found, Found::Named | Found::DetectedAndNamed) {
                    unnamed.push(format!(
                        "{found:?}: {:?}",
                        message.chars().take(300).collect::<String>()
                    ));
                }
            }
        }
    }
    assert_eq!(unnamed, Vec::<String>::new());
}

#[test]
fn a_text_below_a_header_that_breaks_off_is_decoded_where_only_some_readers_decode_it() {
    let image = image_with_a_signature_for(MAIL_MARKER);
    let image = Image::open(&image).unwrap();
    for encoding in ["8-bit", "16bit"] {
        for between in ["X-Id: 1\n", "X-Id: 1\n\n"] {
            for text in [
                format!("{FIRST_LINE_IN_BASE64}\n{MARKER_IN_BASE64}\n"),
                format!("words {MARKER_IN_QUOTED_PRINTABLE} words\n"),
            ] {
                let message = a_catalogue_in(encoding, &format!("words\n{between}{text}"));
                let found = found_in(&image, message.as_bytes());
                assert!(
                    matches!(found, Found::Detected | Found::DetectedAndNamed),
                    "{found:?}: {message:?}"
                );
            }
        }
    }
}

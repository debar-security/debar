#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/walked_between_parts.rs"]
#[allow(dead_code)]
mod walked_between_parts;

use debar_formats::{Limit, MAIL_MESSAGES};
use debar_image::ObjectKind;
use walked_between_parts::{
    Module, PartSeen, Walked, measured_alone, walked_as_its_beginning_shows_within, walked_within,
};

const MAIL: Module = (&MAIL_MESSAGES, ObjectKind::Mail, None);
const LEVELS: usize = 60;
const MORE_THAN_ENOUGH: u64 = 1024 * 1024;

const HELD_OUTSIDE_EVERY_BOUND: usize = 8 * 1024;
const PARTS_THAT_FILL_THE_LARGEST_READ: usize = 1500;

fn message_of(part: &str, parts: usize) -> Vec<u8> {
    let mut message = b"From: a\nContent-Type: multipart/mixed; boundary=b\n\n--b\n".to_vec();
    for number in 0..parts {
        message.extend_from_slice(
            format!("Content-Type: application/octet-stream; name=n{number}\n{part}\n--b\n")
                .as_bytes(),
        );
    }
    message
}

#[test]
fn the_text_a_mail_message_reads_ahead_is_charged_while_a_part_is_scanned() {
    let _alone = measured_alone();
    let one_block = "begin 644 x\n#0V%T\n`\nend\n";
    let blocks_of_the_message = [
        "From: a\n\n",
        &one_block.repeat(PARTS_THAT_FILL_THE_LARGEST_READ),
    ]
    .concat()
    .into_bytes();
    let messages_of_parts = [
        (
            "blocks of both encodings",
            "\n\nbegin-base64 644 x\nQUJDREVGR0hJSktM\n====\nbegin 644 x\n#0V%T\n`\nend\n",
        ),
        ("uuencoded blocks", "\n\nbegin 644 x\n#0V%T\n`\nend\n"),
        (
            "padding before more data",
            "Content-Transfer-Encoding: base64\n\nQUJDREVGR0hJSktM\nQUJD=REVG\n",
        ),
    ]
    .map(|(name, part)| (name, message_of(part, PARTS_THAT_FILL_THE_LARGEST_READ)));
    for (name, message) in messages_of_parts
        .into_iter()
        .chain([("blocks of the message itself", blocks_of_the_message)])
    {
        let walked = walked_within(MAIL, message, None);
        assert!(
            walked.parts.len() >= PARTS_THAT_FILL_THE_LARGEST_READ,
            "{name}: {}",
            walked.parts.len()
        );
        assert!(
            walked.most_uncharged <= HELD_OUTSIDE_EVERY_BOUND,
            "{name}: {} bytes held between two parts are in no bound",
            walked.most_uncharged
        );
    }
}

fn text(name: usize, lines: usize) -> String {
    (0..lines)
        .map(|line| format!("{name} line {line} of a text\n"))
        .collect::<Vec<_>>()
        .concat()
}

fn a_message_attached(parts: usize, lines: usize) -> String {
    let parts: Vec<String> = (0..parts)
        .map(|number| {
            format!(
                "--i\nContent-Type: text/plain; name=t{number}\n\n{}\n",
                text(number, lines)
            )
        })
        .collect();
    format!(
        "From: b\nSubject: s\nContent-Type: multipart/mixed; boundary=i\n\n{}--i--\n",
        parts.concat()
    )
}

fn messages_nested(levels: usize, lines: usize) -> String {
    (0..levels).fold(text(1, lines), |within, level| {
        format!(
            "From: a\nContent-Type: multipart/mixed; boundary=l{level}\n\n--l{level}\n\
             Content-Type: text/plain\n\n{}\n--l{level}\n\
             Content-Type: message/rfc822\n\n{within}\n--l{level}--\n",
            text(level, lines)
        )
    })
}

fn messages_of(parts: usize, lines: usize) -> Vec<(String, Vec<u8>)> {
    let attached = a_message_attached(2, lines);
    let as_base64: String = base64(attached.as_bytes());
    let every_byte_escaped: String = attached
        .bytes()
        .map(|byte| match byte {
            b'\n' => "\n".to_owned(),
            byte => format!("={byte:02X}"),
        })
        .collect();
    let each = |header: &str, body: &str| {
        let one = format!("--b\n{header}\n\n{body}\n");
        format!(
            "From: a\nContent-Type: multipart/mixed; boundary=b\n\n{}--b--\n",
            one.repeat(parts)
        )
    };
    let mailbox = format!("From a@b Mon Jan  1 00:00:00 2024\n{attached}\n").repeat(parts);
    [
        ("attached as it is", each("Content-Type: message/rfc822", &attached)),
        (
            "attached in base64",
            each("Content-Type: message/rfc822\nContent-Transfer-Encoding: base64", &as_base64),
        ),
        (
            "stated to be a file in base64",
            each(
                "Content-Type: application/octet-stream; name=a.eml\nContent-Transfer-Encoding: base64",
                &as_base64,
            ),
        ),
        (
            "attached in quoted-printable",
            each(
                "Content-Type: message/rfc822\nContent-Transfer-Encoding: quoted-printable",
                &every_byte_escaped,
            ),
        ),
        (
            "encoded two ways",
            each(
                "Content-Type: text/plain\nContent-Transfer-Encoding: base64\nContent-Transfer-Encoding: quoted-printable",
                &as_base64,
            ),
        ),
        ("a mailbox", mailbox),
        ("nested messages", messages_nested(parts.min(LEVELS), lines)),
        (
            "a type stated again and again",
            format!(
                "From: a\n{}Content-Type: multipart/mixed; boundary=b\n\n--b\n{}Content-Type: message/rfc822\n\n{attached}--b--\n",
                "Content-Type: message/partial\n".repeat(parts * 20),
                "Content-Type: message/partial\n".repeat(parts * 20),
            ),
        ),
        (
            "long headers",
            each(&format!("X-Long: {}", "folded text\n ".repeat(lines * 20)), &attached),
        ),
    ]
    .map(|(name, message): (&str, String)| (format!("{name}, {parts} parts of {lines} lines"), message.into_bytes()))
    .into()
}

fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let letters: Vec<u8> = bytes
        .chunks(3)
        .flat_map(|chunk| {
            let word = (0..3).fold(0usize, |word, at| {
                word << 8 | usize::from(chunk.get(at).copied().unwrap_or(0))
            });
            (0..4).map(move |at| {
                if at <= chunk.len() {
                    LETTERS[word >> (18 - 6 * at) & 63]
                } else {
                    b'='
                }
            })
        })
        .collect();
    letters
        .chunks(76)
        .map(|line| format!("{}\n", String::from_utf8_lossy(line)))
        .collect::<Vec<_>>()
        .concat()
}

type WalkedWithin = fn(Module, Vec<u8>, Option<u64>) -> Walked;

const WAYS_TO_OPEN_IT: [(&str, WalkedWithin); 2] = [
    ("as mail", walked_within),
    (
        "as its beginning shows",
        walked_as_its_beginning_shows_within,
    ),
];

fn names_what_it_left_out(walked: &Walked) -> bool {
    [Limit::RegeneratedReadingMemory, Limit::ExtraSize]
        .iter()
        .any(|limit| walked.limits.contains(limit))
}

#[test]
fn a_message_holds_nothing_between_its_parts_that_no_bound_counts_however_it_is_opened() {
    let _alone = measured_alone();
    for (parts, lines) in [(1000, 3), (30, 2000), (2, 3)] {
        for (name, message) in messages_of(parts, lines) {
            for (opened, walked_within) in WAYS_TO_OPEN_IT {
                let walked = walked_within(MAIL, message.clone(), None);

                assert!(
                    walked.most_uncharged <= HELD_OUTSIDE_EVERY_BOUND,
                    "{name} opened {opened}: {} bytes held between two parts are in no bound",
                    walked.most_uncharged
                );
                assert!(!walked.parts.is_empty(), "{name} opened {opened}");
            }
        }
    }
}

#[test]
fn a_part_a_message_leaves_out_for_want_of_memory_is_named_however_it_is_opened() {
    let _alone = measured_alone();
    for (name, message) in messages_of(4, 40) {
        for (opened, walked_within) in WAYS_TO_OPEN_IT {
            let whole = walked_within(MAIL, message.clone(), Some(MORE_THAN_ENOUGH));
            assert!(!names_what_it_left_out(&whole), "{name} opened {opened}");
            for most in (0..8 * 1024).step_by(32) {
                let walked = walked_within(MAIL, message.clone(), Some(most));

                let every_part_is_there = whole
                    .parts
                    .iter()
                    .all(|part: &PartSeen| walked.parts.contains(part));
                assert!(
                    names_what_it_left_out(&walked) || every_part_is_there,
                    "{name} opened {opened} within {most}: {:?}",
                    walked.limits
                );
            }
        }
    }
}

#[test]
fn sections_open_in_each_other_are_charged_however_deep_they_are() {
    let _alone = measured_alone();
    for depth in [8usize, 17, 40, 400] {
        let opened = (0..depth)
            .map(|level| {
                format!("Content-Type: multipart/mixed; boundary=l{level}\n\n--l{level}\n")
            })
            .collect::<Vec<_>>()
            .concat();
        let closed = (0..depth)
            .rev()
            .map(|level| {
                format!("--l{level}\nContent-Type: text/plain\n\nw {level}\n--l{level}--\n")
            })
            .collect::<Vec<_>>()
            .concat();
        let message = format!("From: a\n{opened}Content-Type: text/plain\n\nwords\n{closed}");
        for (opened, walked_within) in WAYS_TO_OPEN_IT {
            let walked = walked_within(MAIL, message.clone().into_bytes(), None);

            walked.holds_only_what_it_charges(&format!("{depth} sections opened {opened}"));
        }
    }
}

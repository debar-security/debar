#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/walked_between_parts.rs"]
#[allow(dead_code)]
mod walked_between_parts;

use debar_formats::MAIL_MESSAGES;
use debar_image::ObjectKind;
use walked_between_parts::walked_counting_the_times_it_goes_back;

const PARTS: usize = 3000;
const BYTES_READ_BEFORE_GOING_BACK: u64 = 2048;

fn message_of_parts(part: &str) -> Vec<u8> {
    let start = "From: a\nContent-Type: multipart/mixed; boundary=b\n\n--b\n";
    [start.to_owned(), format!("{part}--b\n").repeat(PARTS)]
        .concat()
        .into_bytes()
}

#[test]
fn a_mail_message_reads_nothing_again_for_each_part_it_hands_on() {
    let block = "begin 644 x\n#0V%T\n`\nend\n";
    for (name, message, goes_back_for_a_part) in [
        (
            "blocks in parts",
            message_of_parts(&format!("\n\n{block}")),
            2,
        ),
        (
            "blocks of the message itself",
            format!("From: a\n\n{}", block.repeat(PARTS)).into_bytes(),
            1,
        ),
        (
            "messages in parts",
            message_of_parts("Content-Type: message/rfc822\n\nFrom: x\n\nw\n"),
            0,
        ),
    ] {
        let length = u64::try_from(message.len()).unwrap();
        let walked = walked_counting_the_times_it_goes_back(
            (&MAIL_MESSAGES, ObjectKind::Mail, None),
            message,
        );
        assert!(
            walked.parts.len() >= PARTS,
            "{name}: {}",
            walked.parts.len()
        );
        let parts = u64::try_from(PARTS).unwrap();
        let most = goes_back_for_a_part * parts + length / BYTES_READ_BEFORE_GOING_BACK;
        assert!(
            walked.times_the_module_went_back <= most,
            "{name}: went back {} times, more than {most}",
            walked.times_the_module_went_back
        );
    }
}

#[test]
fn an_attached_message_is_read_alike_wherever_its_header_lies_in_what_was_read_ahead() {
    const PLACES_APART: usize = 13;
    const FARTHEST: usize = 3300;
    for (attached, parts) in [
        ("From: x\nTo: y\n\nwords\n", 1),
        ("Fr\0om: x\nTo: y\n\nwords\n", 1),
        ("MZ: x\nwords\n\nmore\n", 2),
    ] {
        let read_after = |bytes: usize| {
            let message = format!(
                "From: a\nX: {}\nContent-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: message/rfc822\n\n{attached}--b--\n",
                "x".repeat(bytes)
            );
            walked_counting_the_times_it_goes_back(
                (&MAIL_MESSAGES, ObjectKind::Mail, None),
                message.into_bytes(),
            )
            .parts
        };
        let read_at_first = read_after(0);
        assert_eq!(read_at_first.len(), parts, "{attached:?}");
        for bytes in (PLACES_APART..FARTHEST).step_by(PLACES_APART) {
            assert_eq!(
                read_after(bytes),
                read_at_first,
                "{attached:?} after {bytes}"
            );
        }
    }
}

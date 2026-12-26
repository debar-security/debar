#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "modules/walked_between_parts.rs"]
#[allow(dead_code)]
mod walked_between_parts;

use debar_formats::MAIL_MESSAGES;
use debar_image::ObjectKind;
use walked_between_parts::{measured_alone, walked_within};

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
        let walked = walked_within((&MAIL_MESSAGES, ObjectKind::Mail, None), message, None);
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

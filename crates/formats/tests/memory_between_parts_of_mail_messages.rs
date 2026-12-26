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

use debar_formats::{BoundedMemory, MAIL_MESSAGES, Object, PlacesOnceDecoded};
use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use walked_between_parts::{ALLOCATOR, measured_alone, walked_within};

const HELD_OUTSIDE_EVERY_BOUND: usize = 8 * 1024;
const HELD_BESIDE_THE_PLACES: usize = 1024;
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
fn a_mail_message_holds_none_of_the_text_read_ahead_while_a_part_is_scanned() {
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

#[test]
fn the_places_counted_in_a_text_are_charged_and_are_told_alike_in_any_room() {
    let _alone = measured_alone();
    let text = b"a b=43=\r\n c=4".repeat(200_000);
    let length = u64::try_from(text.len()).unwrap();
    let object = Object::held(text, WorkMeter::unlimited());
    let asked = [length, 5, length / 2, length / 3, 0, length - 7, length / 5];
    let answers = |most: Option<u64>| {
        let memory = BoundedMemory::bounded_by(most);
        let before = ALLOCATOR.allocated();
        let mut places = PlacesOnceDecoded::within(&memory);
        let told = asked.map(|place| places.bytes_before(place, &object).unwrap());
        let held = ALLOCATOR.allocated() - before;
        let charged = usize::try_from(memory.held()).unwrap();
        assert!(held <= charged + HELD_BESIDE_THE_PLACES, "{held}: {most:?}");
        (told, memory.held())
    };

    let (told, held) = answers(None);
    assert!(held > 8 * 1024, "{held}");
    for most in [0, 64, 1024, 8 * 1024, held - 1] {
        assert_eq!(answers(Some(most)).0, told, "{most}");
    }
}

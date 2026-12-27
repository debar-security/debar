#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use work_cost::{Shape, each_costs_what_it_is_charged};

#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;

const FILE_TYPES: &str = "0:0:7b5c727466:RTF:CL_TYPE_ANY:CL_TYPE_RTF\n";
const BYTES: usize = 256 * 1024;
const DEEPEST_OF_THE_SHAPE: usize = 2_000;

fn filled_with(named: &'static str, one: &[u8]) -> Shape {
    let one = one.to_vec();
    Shape::new(named, BYTES, move |bytes| {
        [b"{\\rtf1 ", one.repeat(bytes / one.len()).as_slice(), b"}"].concat()
    })
}

fn filling_object_data(named: &'static str, one: &[u8]) -> Shape {
    let one = one.to_vec();
    Shape::new(named, BYTES, move |bytes| {
        [
            b"{\\rtf1 {\\object\\objdata 01",
            one.repeat(bytes / one.len()).as_slice(),
            b"}}",
        ]
        .concat()
    })
}

#[test]
fn reading_an_rtf_document_never_costs_more_than_twice_what_it_is_charged() {
    let nested = [
        b"{\\object\\objdata 01".as_slice(),
        &b"{".repeat(DEEPEST_OF_THE_SHAPE),
        &b"}".repeat(DEEPEST_OF_THE_SHAPE + 1),
    ]
    .concat();
    let object_of_nothing = [
        b"\\object\\objdata ".as_slice(),
        &b"0".repeat(24),
        b"010000001",
    ]
    .concat();
    let shapes = [
        filled_with("text and few words", b"\\par some words of a text "),
        filled_with("empty groups", b"{}"),
        filled_with("groups of one short word", b"{\\b}"),
        filled_with("words of one letter", b"\\b"),
        filled_with(
            "words of the most letters",
            &[b"\\", b"a".repeat(31).as_slice(), b" "].concat(),
        ),
        filled_with("words with a number", b"\\b-123456789 "),
        filled_with("control symbols", b"\\'"),
        filled_with("objects of two bytes", b"{\\object\\objdata 0105}"),
        filled_with("objects that hold nothing", &object_of_nothing),
        filled_with("groups nested in object data", &nested),
        filling_object_data("empty groups in object data", b"{}"),
        filling_object_data("groups of one digit in object data", b"{1}"),
        filling_object_data("digits between words in object data", b"1\\b "),
        filling_object_data("digits of object data", b"0"),
    ];
    each_costs_what_it_is_charged("rtf-reading-cost", FILE_TYPES, &shapes);
}

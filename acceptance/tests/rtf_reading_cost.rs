#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use acceptance::rtf_document::{hex, ole1_header, ole1_object};
use work_cost::{Shape, each_costs_what_it_is_charged_at_doubling_sizes};

#[path = "builders/work_cost.rs"]
#[allow(dead_code)]
mod work_cost;

const FILE_TYPES: &str = "0:0:7b5c727466:RTF:CL_TYPE_ANY:CL_TYPE_RTF\n";
const BYTES: usize = 128 * 1024;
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

fn filled_between(
    named: &'static str,
    start: impl Into<Vec<u8>>,
    one: impl Into<Vec<u8>>,
    end: &'static [u8],
) -> Shape {
    let (start, one) = (start.into(), one.into());
    Shape::new(named, BYTES, move |bytes| {
        [start.as_slice(), &one.repeat(bytes / one.len()), end].concat()
    })
}

fn documents_without_objects() -> Vec<Shape> {
    let hexadecimal_line = format!("{}\r\n", "0f1e2d3c4b5a6978".repeat(4));
    let every_byte: Vec<u8> = (0..=u8::MAX).collect();
    vec![
        filled_with("prose", b"Prose of a page without any word of control. "),
        filled_with("formatted text", b"{\\b0\\f1\\fs24 Word}\\par\r\n"),
        filled_with("escaped bytes", b"\\'e9"),
        filled_with("escaped backslashes", b"\\\\"),
        filled_with("letters outside the code page", b"\\u8217?"),
        filled_with("destinations a reader may ignore", b"{\\*\\b}"),
        filled_with(
            "words with too many letters",
            &[b"\\", b"a".repeat(33).as_slice(), b" "].concat(),
        ),
        filled_with("words with too large a number", b"\\b99999999999999999999 "),
        filled_with("words that name a picture", b"\\pict"),
        filled_with("words that name an object", b"\\object"),
        filled_with("words that name object data", b"\\objdata "),
        filled_between(
            "a picture in hexadecimal",
            *b"{\\rtf1 {\\pict\\wmetafile8 ",
            hexadecimal_line,
            b"}}",
        ),
        filled_between(
            "a picture in binary",
            *b"{\\rtf1 {\\pict\\bin999999 ",
            every_byte,
            b"}}",
        ),
        filled_between("groups left open", *b"{\\rtf1 ", *b"{", b""),
    ]
}

fn documents_of_embedded_objects() -> Vec<Shape> {
    let object_of_one_byte = hex(&ole1_object(b"A", b"B"));
    let native_to_come = format!(
        "{{\\rtf1 {{\\object\\objdata {}",
        hex(&ole1_header(b"A", u32::MAX))
    );
    vec![
        filled_between(
            "objects of one byte",
            *b"{\\rtf1 {\\object\\objdata ",
            object_of_one_byte,
            b"}}",
        ),
        filled_between(
            "an object's bytes in lines",
            native_to_come.clone(),
            format!("{}\r\n", "d0cf11e0".repeat(8)),
            b"}}",
        ),
        filled_between(
            "an object's bytes between groups",
            native_to_come.clone(),
            *b"{11}",
            b"}}",
        ),
        filled_between(
            "an object's digits between symbols",
            native_to_come,
            *b"1\\~",
            b"}}",
        ),
        filling_object_data("digits between spaces in object data", b" 1"),
        filling_object_data("letters in object data", b"zz"),
        filling_object_data("groups left open in object data", b"1{"),
    ]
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
    let mut shapes = vec![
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
    shapes.extend(documents_without_objects());
    shapes.extend(documents_of_embedded_objects());
    each_costs_what_it_is_charged_at_doubling_sizes("rtf-reading-cost", FILE_TYPES, &shapes);
}

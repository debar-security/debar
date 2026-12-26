#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use crate::binhex::{
    BinHexFile, LineEnd, NOTICE, RUN_MARKER, Runs, notice_line, six_bit_characters, stream_of,
};

const BYTES_FOR_ONE: usize = 256;
const LONGEST_LINE_END_RUN: usize = 64;

pub struct HostileFile {
    pub shape: &'static str,
    pub bytes: Vec<u8>,
}

fn unlike_anything(length: usize) -> Vec<u8> {
    let mut state = 7u32;
    (0..length)
        .map(|_| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            state.to_le_bytes()[2] | 1
        })
        .collect()
}

fn after_the_notice(contents: &[u8]) -> Vec<u8> {
    [notice_line(LineEnd::LineFeed).as_slice(), contents].concat()
}

fn repeated(pattern: &[u8], length: usize) -> Vec<u8> {
    pattern.iter().copied().cycle().take(length).collect()
}

fn small_stream() -> Vec<u8> {
    [
        BinHexFile::holding(b"a small fork", b"resources").stream(),
        b"\n".to_vec(),
    ]
    .concat()
}

fn stream_with_a_broken_header() -> Vec<u8> {
    let file = BinHexFile::holding(b"a small fork", b"resources");
    let mut decoded = file.stream_bytes();
    decoded[file.header().len() - 1] ^= 1;
    [
        stream_of(&decoded, Runs::Compressed, LineEnd::LineFeed),
        b"\n".to_vec(),
    ]
    .concat()
}

fn with_nothing_to_decode(length: usize) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "line ends alone",
            after_the_notice(&repeated(b"\n", length)),
        ),
        (
            "line ends inside a stream",
            after_the_notice(&[b":".as_slice(), &repeated(b"\r\n", length)].concat()),
        ),
        (
            "a very long first line",
            [NOTICE, &repeated(b"x", length), b"\n:!!!!:\n"].concat(),
        ),
        ("blanks alone", after_the_notice(&repeated(b" \t", length))),
        (
            "blanks inside a stream",
            after_the_notice(
                &[
                    b":".as_slice(),
                    &repeated(
                        &[b" ".repeat(LONGEST_LINE_END_RUN), b"!".to_vec()].concat(),
                        length,
                    ),
                ]
                .concat(),
            ),
        ),
        (
            "legal and illegal characters in turn",
            after_the_notice(&[b":".as_slice(), &repeated(b"!~", length)].concat()),
        ),
        (
            "blank led colons",
            after_the_notice(&repeated(b": ", length)),
        ),
    ]
}

#[must_use]
pub fn hostile_files(count: usize) -> Vec<HostileFile> {
    let length = count * BYTES_FOR_ONE;
    let small = count * BYTES_FOR_ONE / 128;
    let noise = unlike_anything(length);
    let runs_of_255 = six_bit_characters(
        &[b'a', RUN_MARKER, 255]
            .iter()
            .copied()
            .chain(repeated(&[RUN_MARKER, 255], length / 8))
            .collect::<Vec<_>>(),
    );
    let declaring_more = {
        let mut file = BinHexFile::holding(b"", b"");
        file.declared_data_fork = u32::try_from(length * 16).unwrap_or(u32::MAX);
        six_bit_characters(&[file.header(), vec![b'a', RUN_MARKER, 255]].concat())
    };
    [
        (
            "a long whole data fork",
            BinHexFile::holding(&noise, b"").bytes(),
        ),
        (
            "runs of 255 alone",
            after_the_notice(&[b":".as_slice(), &runs_of_255, b":\n"].concat()),
        ),
        (
            "a data fork of runs of 255",
            after_the_notice(
                &[
                    b":".as_slice(),
                    &declaring_more,
                    &six_bit_characters(&repeated(&[RUN_MARKER, 255], length / 8 / 3 * 3)),
                    b":\n",
                ]
                .concat(),
            ),
        ),
        ("literal run markers alone", {
            let mut file = BinHexFile::holding(&vec![RUN_MARKER; length], b"");
            file.runs = Runs::WrittenOut;
            file.bytes()
        }),
        (
            "many colons",
            after_the_notice(&[b":".as_slice(), &repeated(b":", length)].concat()),
        ),
        (
            "a colon on every line",
            after_the_notice(&[b":".as_slice(), &repeated(b"!!!!:\n", length)].concat()),
        ),
        (
            "many small whole streams",
            after_the_notice(&repeated(&small_stream(), small * small_stream().len())),
        ),
        (
            "many streams with a broken header",
            after_the_notice(&repeated(
                &stream_with_a_broken_header(),
                small * stream_with_a_broken_header().len(),
            )),
        ),
        (
            "many notices",
            repeated(&notice_line(LineEnd::LineFeed), length),
        ),
    ]
    .into_iter()
    .chain(with_nothing_to_decode(length))
    .map(|(shape, bytes)| HostileFile { shape, bytes })
    .collect()
}

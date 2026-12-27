use std::fmt::Write as _;
use std::io::Write as _;

use acceptance::lowercase_hex;
use acceptance::zip_archive::{Member, zip_archive};
use flate2::Compression;
use flate2::write::ZlibEncoder;

use super::pictures::chunk;

pub const PARTS_ARMED: u32 = 100_000;
const FOLLOWING_PART: &[u8] = &[0x01; 10];
const PICTURE_SIDE: usize = 8_000;
const STATEMENTS_OF_THE_SCRIPT: usize = 2 * 1024 * 1024;
const FIRST_COLUMN_FIRST_ROW_AND_STEPS_OF_EACH_PASS: [(usize, usize, usize, usize); 7] = [
    (0, 0, 8, 8),
    (4, 0, 8, 8),
    (0, 4, 4, 8),
    (2, 0, 4, 4),
    (0, 2, 2, 4),
    (1, 0, 2, 2),
    (0, 1, 1, 2),
];

fn first_part(index: u32) -> Vec<u8> {
    let letter = |place: u32| b'a' + u8::try_from(index / 26_u32.pow(place) % 26).unwrap();
    vec![b'q', letter(3), letter(2), letter(1), letter(0)]
}

pub fn signatures_each_arming_a_part() -> String {
    let mut signatures = String::new();
    for index in 0..PARTS_ARMED {
        writeln!(
            signatures,
            "Held.Armed.{index}:0:*:{}*{}",
            lowercase_hex(&first_part(index)),
            lowercase_hex(FOLLOWING_PART)
        )
        .unwrap();
    }
    signatures
}

pub fn bytes_arming_every_part() -> Vec<u8> {
    (0..PARTS_ARMED).flat_map(first_part).collect()
}

fn interlaced_grey_rows() -> Vec<u8> {
    let mut rows = ZlibEncoder::new(Vec::new(), Compression::fast());
    for (first_column, first_row, columns, every_row) in
        FIRST_COLUMN_FIRST_ROW_AND_STEPS_OF_EACH_PASS
    {
        let filter_and_samples = 1 + (PICTURE_SIDE - first_column).div_ceil(columns);
        for _ in (first_row..PICTURE_SIDE).step_by(every_row) {
            rows.write_all(&vec![0; filter_and_samples]).unwrap();
        }
    }
    rows.finish().unwrap()
}

pub fn picture_decoded_whole(text_before_its_rows: &[u8]) -> Vec<u8> {
    let side = u32::try_from(PICTURE_SIDE).unwrap().to_be_bytes();
    let header = [&side[..], &side[..], &[8, 0, 0, 0, 1]].concat();
    [
        b"\x89PNG\r\n\x1a\n".as_slice(),
        &chunk(b"IHDR", &header),
        &chunk(b"tEXt", text_before_its_rows),
        &chunk(b"IDAT", &interlaced_grey_rows()),
        &chunk(b"IEND", b""),
    ]
    .concat()
}

pub fn page_of_a_large_script(text: &[u8]) -> Vec<u8> {
    [
        b"plain text ".as_slice(),
        text,
        b"<html><p>",
        text,
        b"</p><script>",
        &b"a1=1+b2;".repeat(STATEMENTS_OF_THE_SCRIPT),
        b"</script></html>",
    ]
    .concat()
}

pub fn archive_arming_every_part_around(inner: &[u8]) -> Vec<u8> {
    zip_archive(&[
        Member::stored("armed", &bytes_arming_every_part()),
        Member::stored("inner", inner),
    ])
}

pub fn file_arming_every_part_before_an_archive_of(inner: &[u8]) -> Vec<u8> {
    [
        b"\x00\x01".as_slice(),
        &bytes_arming_every_part(),
        &zip_archive(&[Member::stored("inner", inner)]),
    ]
    .concat()
}

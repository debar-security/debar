#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

const BYTES_OF_A_FULL_LINE: usize = 45;
const FIRST_CHARACTER: u8 = b' ';
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BYTES_OF_A_BASE64_LINE: usize = 57;

#[must_use]
pub fn uuencoded(name: &str, contents: &[u8]) -> Vec<u8> {
    [lines_without_an_end(name, contents), b"`\nend\n".to_vec()].concat()
}

#[must_use]
pub fn lines_without_an_end(name: &str, contents: &[u8]) -> Vec<u8> {
    let mut text = format!("begin 644 {name}\n").into_bytes();
    for line in contents.chunks(BYTES_OF_A_FULL_LINE) {
        text.push(FIRST_CHARACTER + u8::try_from(line.len()).unwrap_or(0));
        for value in line.chunks(3).flat_map(four_values_of) {
            text.push(if value == 0 {
                b'`'
            } else {
                FIRST_CHARACTER + value
            });
        }
        text.push(b'\n');
    }
    text
}

#[must_use]
pub fn in_base64(name: &str, contents: &[u8]) -> Vec<u8> {
    let mut text = format!("begin-base64 644 {name}\n").into_bytes();
    for line in contents.chunks(BYTES_OF_A_BASE64_LINE) {
        for three in line.chunks(3) {
            for (at, value) in four_values_of(three).into_iter().enumerate() {
                text.push(if at > three.len() {
                    b'='
                } else {
                    BASE64_ALPHABET[usize::from(value)]
                });
            }
        }
        text.push(b'\n');
    }
    text.extend_from_slice(b"====\n");
    text
}

#[must_use]
pub fn each_line_after(prefix: &str, text: &[u8]) -> Vec<u8> {
    text.split_inclusive(|byte| *byte == b'\n')
        .flat_map(|line| [prefix.as_bytes(), line].concat())
        .collect()
}

fn four_values_of(three: &[u8]) -> [u8; 4] {
    let mut bytes = [0; 3];
    bytes[..three.len()].copy_from_slice(three);
    let [a, b, c] = bytes;
    [
        a >> 2,
        (a & 3) << 4 | b >> 4,
        (b & 15) << 2 | c >> 6,
        c & 63,
    ]
}

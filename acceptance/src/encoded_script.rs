const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub const MARK: &[u8] = b"#@~^";
pub const END: &[u8] = b"^#~@";
const HIGH_BYTES: &[u8] = b"\x81\x81";
const FALSE_END: &[u8] = b"AAAAAA==^#~@!";
const CHARACTERS_OF_A_FALSE_END: usize = FALSE_END.len();
const FALSE_END_DECODES_TO: &[u8; 12] = b"xxxxxxxxxxxx";
const A_TAB_THEN_THE_PRINTED_CHARACTERS_AS_WRITTEN: [[u8; 97]; 3] = [
    *b"dP\"Ja^][B`#e_~ORz!F &c*vG%,)i@'@g@bAZf2sMCq9|SH1rnpI?Kj.\x7f(5}$-T7{=l4mN+0otkL3V:xWw;D/YE\\h6Xy\tu8UQ",
    *b"7~ZE:yY'vcbMQSR &Tq+f*X\x7f{01lI@x@_@)$/93o!u(BFJ\\H6K}]jPi#\tpet,wD?m|C8^[nWL4r%VshUG25.dO;-Aaz\"`kN=g",
    *b"i,er[fuLEv*C3B cJZ8y2Wl+FRO=p@{@Q@z~;GAwV_&xndtg}h5\"U:`jqoI\\]'Y%|#m(19\x7f6T4bN0^s\tKa$MkD!7SXH.P-)?/",
];
const WAY_AT_EACH_PLACE: [usize; 64] = [
    1, 2, 0, 1, 2, 0, 2, 0, 0, 2, 0, 2, 1, 0, 2, 0, 1, 0, 2, 0, 1, 1, 2, 0, 0, 2, 1, 0, 2, 0, 0, 2,
    1, 1, 0, 2, 0, 2, 0, 1, 0, 1, 1, 2, 0, 1, 0, 2, 1, 0, 2, 0, 1, 1, 2, 0, 0, 1, 1, 2, 0, 1, 0, 2,
];

#[must_use]
pub fn encoded_script(script: &[u8]) -> Vec<u8> {
    encoded_script_stating(script, characters_of(script))
}

#[must_use]
pub fn encoded_script_stating(script: &[u8], length: u32) -> Vec<u8> {
    [
        MARK,
        &number(length),
        &encoded_characters(script),
        &number(checksum_of(script)),
        END,
    ]
    .concat()
}

#[derive(Clone, Copy)]
pub enum Piece<'a> {
    Encoded(&'a [u8]),
    Kept { bytes: &'a [u8], counted: u32 },
}

#[must_use]
pub fn encoded_script_of(pieces: &[Piece<'_>]) -> Vec<u8> {
    let (characters, counted) = encoded_pieces(pieces);
    [MARK, &number(counted), &characters, &number(0), END].concat()
}

pub struct Filler<'a> {
    pub bytes: &'a [u8],
    pub counted_up_to_the_end_inside: u32,
    pub counted_up_to_the_last_end: u32,
}

#[must_use]
pub fn encoded_script_with_an_end_inside(
    before: &[Piece<'_>],
    filler: &Filler<'_>,
    after: &[u8],
) -> Vec<u8> {
    let (start, counted_at_the_start) = encoded_pieces(before);
    let up_to_the_end_inside = [before, &[Piece::Encoded(FALSE_END_DECODES_TO)]].concat();
    let gained_by_each = filler
        .counted_up_to_the_end_inside
        .abs_diff(filler.counted_up_to_the_last_end)
        .max(1);
    let mut after = after.to_vec();
    let (rest, fillers) = loop {
        let whole = [&up_to_the_end_inside[..], &[Piece::Encoded(&after)]].concat();
        let (rest, counted) = encoded_behind(&up_to_the_end_inside, &whole);
        let owed = u32::try_from(CHARACTERS_OF_A_FALSE_END)
            .unwrap_or(u32::MAX)
            .saturating_add(counted);
        if owed.is_multiple_of(gained_by_each) {
            break (rest, owed.checked_div(gained_by_each).unwrap_or_default());
        }
        after.push(b' ');
    };
    let length = fillers
        .saturating_mul(filler.counted_up_to_the_end_inside)
        .saturating_add(counted_at_the_start);
    [
        MARK,
        &number(length),
        &start,
        &filler
            .bytes
            .repeat(usize::try_from(fillers).unwrap_or(usize::MAX)),
        FALSE_END,
        &rest,
        &number(0),
        END,
    ]
    .concat()
}

fn encoded_behind(before: &[Piece<'_>], whole: &[Piece<'_>]) -> (Vec<u8>, u32) {
    let (start, counted_before) = encoded_pieces(before);
    let (all, counted) = encoded_pieces(whole);
    (
        all.get(start.len()..).unwrap_or_default().to_vec(),
        counted.saturating_sub(counted_before),
    )
}

#[must_use]
pub fn encoded_script_read_two_ways(before: &[u8], after: &[u8]) -> Vec<u8> {
    let filler = vec![b' '; pairs_of_high_bytes_in(before)];
    let after = [after, &filler].concat();
    let start = encoded_characters(before);
    let whole = encoded_characters(&[before, FALSE_END_DECODES_TO, &after].concat());
    let rest = whole
        .get(start.len().saturating_add(FALSE_END_DECODES_TO.len())..)
        .unwrap_or_default();
    let pairs = rest
        .len()
        .saturating_add(CHARACTERS_OF_A_FALSE_END)
        .saturating_sub(filler.len());
    let high_bytes = HIGH_BYTES.repeat(pairs);
    let length = u32::try_from(start.len().saturating_add(high_bytes.len())).unwrap_or(u32::MAX);
    [
        MARK,
        &number(length),
        &start,
        &high_bytes,
        FALSE_END,
        rest,
        &number(0),
        END,
    ]
    .concat()
}

fn pairs_of_high_bytes_in(text: &[u8]) -> usize {
    text.iter().filter(|byte| !byte.is_ascii()).count() / 2
}

#[must_use]
pub fn characters_of(script: &[u8]) -> u32 {
    u32::try_from(encoded_characters(script).len()).unwrap_or(u32::MAX)
}

#[must_use]
pub fn in_utf_16(text: &[u8], unit: fn(u16) -> [u8; 2]) -> Vec<u8> {
    text.iter()
        .flat_map(|byte| unit(u16::from(*byte)))
        .collect()
}

fn encoded_characters(script: &[u8]) -> Vec<u8> {
    encoded_pieces(&[Piece::Encoded(script)]).0
}

fn encoded_pieces(pieces: &[Piece<'_>]) -> (Vec<u8>, u32) {
    let mut encoded = Vec::new();
    let mut counted = 0u32;
    let mut ways = WAY_AT_EACH_PLACE.iter().cycle();
    for piece in pieces {
        let script = match piece {
            Piece::Encoded(script) => script,
            Piece::Kept {
                bytes,
                counted: as_many,
            } => {
                encoded.extend_from_slice(bytes);
                counted = counted.saturating_add(*as_many);
                continue;
            }
        };
        let from = encoded.len();
        for byte in *script {
            let way = byte.is_ascii().then(|| ways.next()).flatten();
            match byte {
                b'<' => encoded.extend_from_slice(b"@!"),
                b'>' => encoded.extend_from_slice(b"@*"),
                b'@' => encoded.extend_from_slice(b"@$"),
                b'\r' => encoded.extend_from_slice(b"@#"),
                b'\n' => encoded.extend_from_slice(b"@&"),
                _ => encoded.push(written(*byte, way).unwrap_or(*byte)),
            }
        }
        let written = encoded.len().saturating_sub(from);
        counted = counted.saturating_add(u32::try_from(written).unwrap_or(u32::MAX));
    }
    (encoded, counted)
}

fn written(byte: u8, way: Option<&usize>) -> Option<u8> {
    let column = match byte {
        b'\t' => 0,
        b' '..=0x7f => usize::from(byte.checked_sub(b' ')?).checked_add(1)?,
        _ => return None,
    };
    A_TAB_THEN_THE_PRINTED_CHARACTERS_AS_WRITTEN
        .get(*way?)?
        .get(column)
        .copied()
}

fn checksum_of(script: &[u8]) -> u32 {
    script
        .iter()
        .filter(|byte| byte.is_ascii())
        .map(|byte| u32::from(*byte))
        .sum()
}

fn number(value: u32) -> [u8; 8] {
    let [first, second, third, fourth] = value.to_le_bytes();
    let sextets = [
        first >> 2,
        (first & 3) << 4 | second >> 4,
        (second & 15) << 2 | third >> 6,
        third & 63,
        fourth >> 2,
        (fourth & 3) << 4,
    ];
    let mut text = [b'='; 8];
    for (character, sextet) in text.iter_mut().zip(sextets) {
        *character = BASE64.get(usize::from(sextet)).copied().unwrap_or(b'=');
    }
    text
}

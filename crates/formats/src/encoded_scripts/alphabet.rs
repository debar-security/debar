const FIRST_PRINTED_CHARACTER: u8 = b' ';
const CHARACTERS_WRITTEN: usize = 97;
const ONE_BYTE_CHARACTERS: usize = 128;
const WAYS_OF_WRITING: usize = 3;
const PLACES_BEFORE_THE_WAYS_REPEAT: usize = 64;
pub const ESCAPE: u8 = b'@';
const ESCAPED: [(u8, u8); 5] = [
    (b'!', b'<'),
    (b'*', b'>'),
    (b'$', b'@'),
    (b'#', b'\r'),
    (b'&', b'\n'),
];
const A_TAB_THEN_THE_PRINTED_CHARACTERS_AS_WRITTEN: [[u8; CHARACTERS_WRITTEN]; WAYS_OF_WRITING] = [
    *b"dP\"Ja^][B`#e_~ORz!F &c*vG%,)i@'@g@bAZf2sMCq9|SH1rnpI?Kj.\x7f(5}$-T7{=l4mN+0otkL3V:xWw;D/YE\\h6Xy\tu8UQ",
    *b"7~ZE:yY'vcbMQSR &Tq+f*X\x7f{01lI@x@_@)$/93o!u(BFJ\\H6K}]jPi#\tpet,wD?m|C8^[nWL4r%VshUG25.dO;-Aaz\"`kN=g",
    *b"i,er[fuLEv*C3B cJZ8y2Wl+FRO=p@{@Q@z~;GAwV_&xndtg}h5\"U:`jqoI\\]'Y%|#m(19\x7f6T4bN0^s\tKa$MkD!7SXH.P-)?/",
];
const WAY_AT_EACH_PLACE: [u8; PLACES_BEFORE_THE_WAYS_REPEAT] = [
    1, 2, 0, 1, 2, 0, 2, 0, 0, 2, 0, 2, 1, 0, 2, 0, 1, 0, 2, 0, 1, 1, 2, 0, 0, 2, 1, 0, 2, 0, 0, 2,
    1, 1, 0, 2, 0, 2, 0, 1, 0, 1, 1, 2, 0, 1, 0, 2, 1, 0, 2, 0, 1, 1, 2, 0, 0, 1, 1, 2, 0, 1, 0, 2,
];
static CHARACTERS_READ: [[u8; ONE_BYTE_CHARACTERS]; WAYS_OF_WRITING] = characters_read();

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlaceInTheAlphabet(u8);

impl PlaceInTheAlphabet {
    #[inline]
    pub fn read(&mut self, written: u8) -> u8 {
        let place = usize::from(self.0) % PLACES_BEFORE_THE_WAYS_REPEAT;
        self.pass();
        WAY_AT_EACH_PLACE
            .get(place)
            .and_then(|way| CHARACTERS_READ.get(usize::from(*way)))
            .and_then(|read| read.get(usize::from(written)))
            .copied()
            .unwrap_or(written)
    }

    #[inline]
    pub const fn pass(&mut self) {
        self.0 = self.0.wrapping_add(1);
    }
}

pub fn escaped(after_the_escape: u8) -> Option<u8> {
    ESCAPED
        .iter()
        .find(|(written, _)| *written == after_the_escape)
        .map(|(_, character)| *character)
}

#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "a wrong index or sum fails the build, which is when this runs"
)]
const fn characters_read() -> [[u8; ONE_BYTE_CHARACTERS]; WAYS_OF_WRITING] {
    let mut read = [[0; ONE_BYTE_CHARACTERS]; WAYS_OF_WRITING];
    let mut way = 0;
    while way < WAYS_OF_WRITING {
        let mut byte = 0;
        while byte < ONE_BYTE_CHARACTERS {
            read[way][byte] = byte as u8;
            byte += 1;
        }
        let written = A_TAB_THEN_THE_PRINTED_CHARACTERS_AS_WRITTEN[way];
        let mut character = 0;
        while character < CHARACTERS_WRITTEN {
            if written[character] != ESCAPE {
                read[way][written[character] as usize] = match character {
                    0 => b'\t',
                    printed => FIRST_PRINTED_CHARACTER + printed as u8 - 1,
                };
            }
            character += 1;
        }
        way += 1;
    }
    read
}

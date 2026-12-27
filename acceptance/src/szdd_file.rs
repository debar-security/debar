use std::collections::BTreeMap;

pub const NO_LETTER: u8 = 0;
pub const HEADER_BYTES: usize = 14;
const MARK: &[u8] = b"SZDD\x88\xf0\x27\x33";
const METHOD: u8 = b'A';
const EARLY_METHOD: u8 = b'B';
const HISTORY_BYTES: usize = 4096;
const FIRST_PLACE: usize = 4080;
const FIRST_PLACE_IN_THE_EARLY_METHOD: usize = 4078;
const SHORTEST_COPY: usize = 3;
const LONGEST_COPY: usize = 18;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    Literal(u8),
    Copy { back: usize, length: usize },
}

#[must_use]
pub fn szdd_file(letter: u8, declared_length: u32, data: &[u8]) -> Vec<u8> {
    file_of(METHOD, letter, declared_length, data)
}

fn file_of(method: u8, letter: u8, declared_length: u32, data: &[u8]) -> Vec<u8> {
    [
        MARK,
        &[method, letter],
        &declared_length.to_le_bytes(),
        data,
    ]
    .concat()
}

#[must_use]
pub fn compressed(letter: u8, contents: &[u8]) -> Vec<u8> {
    let length = u32::try_from(contents.len()).unwrap_or(u32::MAX);
    szdd_file(letter, length, &data_of(&tokens_with_copies(contents)))
}

#[must_use]
pub fn literals(contents: &[u8]) -> Vec<Token> {
    contents.iter().copied().map(Token::Literal).collect()
}

#[must_use]
pub fn compressed_with_the_early_method(letter: u8, contents: &[u8]) -> Vec<u8> {
    let tokens = tokens_with_copies(contents);
    file_of(
        EARLY_METHOD,
        letter,
        u32::try_from(contents.len()).unwrap_or(u32::MAX),
        &data_starting_at(FIRST_PLACE_IN_THE_EARLY_METHOD, &tokens),
    )
}

#[must_use]
pub fn data_of(tokens: &[Token]) -> Vec<u8> {
    data_starting_at(FIRST_PLACE, tokens)
}

fn data_starting_at(first_place: usize, tokens: &[Token]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut place = first_place;
    for group in tokens.chunks(8) {
        let mut flags = 0u8;
        let mut packed = Vec::new();
        for (bit, token) in (0u32..).zip(group) {
            match *token {
                Token::Literal(byte) => {
                    flags |= 1u8.wrapping_shl(bit);
                    packed.push(byte);
                    place = place.wrapping_add(1);
                }
                Token::Copy { back, length } => {
                    let from = place.wrapping_sub(back) % HISTORY_BYTES;
                    let [low, high, ..] = from.to_le_bytes();
                    let extra = length.wrapping_sub(SHORTEST_COPY).to_le_bytes()[0];
                    packed.extend([low, high.wrapping_shl(4) | extra]);
                    place = place.wrapping_add(length);
                }
            }
        }
        data.push(flags);
        data.append(&mut packed);
    }
    data
}

#[must_use]
pub fn tokens_with_copies(contents: &[u8]) -> Vec<Token> {
    let mut seen: BTreeMap<&[u8], usize> = BTreeMap::new();
    let mut tokens = Vec::new();
    let mut at = 0;
    while let Some(byte) = contents.get(at) {
        let copy = contents
            .get(at..at.wrapping_add(SHORTEST_COPY))
            .and_then(|start| seen.get(start))
            .map(|earlier| (at.wrapping_sub(*earlier), *earlier))
            .filter(|(back, _)| *back <= HISTORY_BYTES)
            .map(|(back, earlier)| {
                let length = contents
                    .iter()
                    .skip(at)
                    .zip(contents.iter().skip(earlier))
                    .take(LONGEST_COPY)
                    .take_while(|(here, there)| here == there)
                    .count();
                (back, length)
            });
        let taken = if let Some((back, length)) = copy {
            tokens.push(Token::Copy { back, length });
            length
        } else {
            tokens.push(Token::Literal(*byte));
            1
        };
        for start in at..at.wrapping_add(taken) {
            if let Some(three) = contents.get(start..start.wrapping_add(SHORTEST_COPY)) {
                seen.insert(three, start);
            }
        }
        at = at.wrapping_add(taken);
    }
    tokens
}

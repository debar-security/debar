use std::io;

use crate::nullsoft_installers::{
    CHECKSUM, Method, block, installer, installer_around, packed_block, solid_installer,
};

const HEADER: &[u8] = b"a header block, a header block, a header block";
const TINY: &[u8] = b"tiny tiny";
const LARGEST_LZMA_PROPERTIES: u8 = 134;
const EACH_PACKED: [(Method, [&str; 6]); 6] = [
    (
        Method::Deflate,
        [
            "tiny deflated blocks",
            "tiny files in one deflated stream",
            "empty files in one deflated stream",
            "letters deflated",
            "words deflated",
            "words in one deflated stream",
        ],
    ),
    (
        Method::DeflateStoredByLengthsAlone,
        [
            "tiny blocks stored by lengths alone",
            "tiny files in one stream stored by lengths alone",
            "empty files in one stream stored by lengths alone",
            "letters stored by lengths alone",
            "words stored by lengths alone",
            "words in one stream stored by lengths alone",
        ],
    ),
    (
        Method::DeflateStoredWithComplements,
        [
            "tiny blocks stored with complements",
            "tiny files in one stream stored with complements",
            "empty files in one stream stored with complements",
            "letters stored with complements",
            "words stored with complements",
            "words in one stream stored with complements",
        ],
    ),
    (
        Method::Bzip2,
        [
            "tiny bzip2 blocks",
            "tiny files in one bzip2 stream",
            "empty files in one bzip2 stream",
            "letters in bzip2",
            "words in bzip2",
            "words in one bzip2 stream",
        ],
    ),
    (
        Method::USUAL_LZMA,
        [
            "tiny LZMA blocks",
            "tiny files in one LZMA stream",
            "empty files in one LZMA stream",
            "letters in LZMA",
            "words in LZMA",
            "words in one LZMA stream",
        ],
    ),
    (
        Method::LzmaBehindAFilterByte { is_filtered: true },
        [
            "tiny filtered blocks",
            "tiny files in one filtered stream",
            "empty files in one filtered stream",
            "letters filtered",
            "words filtered",
            "words in one filtered stream",
        ],
    ),
];

pub struct HostileInstaller {
    pub named: &'static str,
    pub bytes: Vec<u8>,
}

fn letters(count: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_u32;
    std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        let [_, letter, ..] = state.to_le_bytes();
        b'a'.wrapping_add(letter % 26)
    })
    .take(count)
    .collect()
}

fn many(one: &[u8], bytes: usize) -> Vec<u8> {
    one.repeat(bytes.div_ceil(one.len().max(1)))
}

fn behind_a_header(method: Method, blocks: &[u8]) -> io::Result<Vec<u8>> {
    let blocks = [&block(HEADER, method)?, blocks].concat();
    Ok(installer_around(&blocks, HEADER.len(), 0, CHECKSUM))
}

pub fn hostile_installers(bytes: usize) -> io::Result<Vec<HostileInstaller>> {
    let mut all = Vec::new();
    let letters = letters(bytes);
    let words = many(b"words and words, ", bytes);
    for (
        method,
        [
            tiny,
            tiny_in_one,
            empty_in_one,
            of_letters,
            of_words,
            words_in_one,
        ],
    ) in EACH_PACKED
    {
        let one = packed_block(&method.packed(TINY)?);
        let empty = vec![&b""[..]; bytes];
        let short = vec![TINY; bytes.div_euclid(16)];
        for (named, installer) in [
            (tiny, behind_a_header(method, &many(&one, bytes))?),
            (
                tiny_in_one,
                solid_installer(&[&[HEADER], short.as_slice()].concat(), method)?,
            ),
            (
                empty_in_one,
                solid_installer(&[&[HEADER], empty.as_slice()].concat(), method)?,
            ),
            (of_letters, installer(&[HEADER, &letters], method)?),
            (of_words, installer(&[HEADER, &words], method)?),
            (words_in_one, solid_installer(&[HEADER, &words], method)?),
        ] {
            all.push(HostileInstaller {
                named,
                bytes: installer,
            });
        }
    }
    let mut largest_tables = Method::USUAL_LZMA.packed(TINY)?;
    if let Some(properties) = largest_tables.first_mut() {
        *properties = LARGEST_LZMA_PROPERTIES;
    }
    for (named, method, one) in [
        ("empty blocks", Method::Deflate, vec![0; 4]),
        (
            "blocks of one byte",
            Method::Deflate,
            block(b"1", Method::Stored)?,
        ),
        (
            "tiny blocks as they lie",
            Method::Deflate,
            block(TINY, Method::Stored)?,
        ),
        (
            "damaged deflated blocks",
            Method::Deflate,
            packed_block(&[0xff; 9]),
        ),
        (
            "damaged bzip2 blocks",
            Method::Bzip2,
            packed_block(&[b'1'; 9]),
        ),
        (
            "damaged LZMA blocks",
            Method::USUAL_LZMA,
            packed_block(&[0xff; 9]),
        ),
        (
            "LZMA blocks of the largest tables",
            Method::USUAL_LZMA,
            packed_block(&largest_tables),
        ),
        (
            "blocks without a byte of their stream",
            Method::USUAL_LZMA,
            packed_block(&[0x5d]),
        ),
    ] {
        all.push(HostileInstaller {
            named,
            bytes: behind_a_header(method, &many(&one, bytes))?,
        });
    }
    Ok(all)
}

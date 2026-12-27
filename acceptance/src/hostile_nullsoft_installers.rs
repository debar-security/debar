use std::io;

use crate::nullsoft_installers::{
    CHECKSUM, Entry, Method, Pointers, block, installer, installer_around, packed_block, patches,
    script, solid_installer,
};

const LISTED_AT_IN_32_BITS: usize = 20;
const LISTED_AT_IN_64_BITS: usize = 28;
const EXTRACTS_A_FILE: u32 = 20;
const WRITES_AN_UNINSTALLER: u32 = 62;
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

#[derive(Clone)]
pub struct HostileInstaller {
    pub named: &'static str,
    pub bytes_ahead: usize,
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
                bytes_ahead: 0,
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
            bytes_ahead: 0,
            bytes: behind_a_header(method, &many(&one, bytes))?,
        });
    }
    all.extend(installers_whose_script_is_hostile(bytes)?);
    all.extend(installers_whose_uninstallers_are_hostile(bytes)?);
    Ok(all)
}

fn as_place(at: usize) -> u32 {
    u32::try_from(at).unwrap_or(u32::MAX)
}

fn script_out_of_step(words: impl Iterator<Item = u32>) -> Vec<u8> {
    let mut script = script(&[], Pointers::Of32Bits);
    for (listed_at, first) in [LISTED_AT_IN_32_BITS, LISTED_AT_IN_64_BITS]
        .into_iter()
        .zip(1..)
    {
        if let Some(pointer) = script.get_mut(listed_at) {
            *pointer = first;
        }
    }
    script.push(0);
    script.extend(words.flat_map(u32::to_le_bytes));
    script
}

fn installers_whose_script_is_hostile(bytes: usize) -> io::Result<Vec<HostileInstaller>> {
    let entries = bytes.div_euclid(16);
    let far = as_place(bytes);
    let extracts = |place: &dyn Fn(usize) -> u32| {
        let entries: Vec<Entry> = (0..entries)
            .map(|at| Entry::Extracts { file_at: place(at) })
            .collect();
        script(&entries, Pointers::Of32Bits)
    };
    let apart = extracts(&|at| as_place(at.saturating_mul(4)));
    let backwards = extracts(&|at| far.saturating_sub(as_place(at)));
    let alike = extracts(&|_| 12);
    let long_words = many(&[0, 1, 0, 0], bytes);
    let of_other_words = script_out_of_step((0..as_place(bytes)).map(|_| 19));
    let command_by_command = script_out_of_step(
        (0..as_place(entries)).flat_map(|at| [EXTRACTS_A_FILE, WRITES_AN_UNINSTALLER, at, at]),
    );
    let packed = packed_block(&Method::Deflate.packed(TINY)?);
    let packed_all_over = many(&packed, bytes);
    let mut all = Vec::new();
    for (named, script, method, files, in_one) in [
        (
            "a script of places that overlap",
            &apart,
            Method::Deflate,
            &long_words,
            false,
        ),
        (
            "a script that names no place",
            &of_other_words,
            Method::Deflate,
            &packed_all_over,
            false,
        ),
        (
            "a script of commands out of step",
            &command_by_command,
            Method::Deflate,
            &packed_all_over,
            false,
        ),
        (
            "a script of places in one deflated stream that overlap",
            &apart,
            Method::Deflate,
            &long_words,
            true,
        ),
        (
            "a script of places in one LZMA stream that overlap",
            &apart,
            Method::USUAL_LZMA,
            &long_words,
            true,
        ),
        (
            "a script that names places backwards",
            &backwards,
            Method::Deflate,
            &packed_all_over,
            false,
        ),
        (
            "a script that names one place over and over",
            &alike,
            Method::Deflate,
            &packed_all_over,
            false,
        ),
    ] {
        let blocks = if in_one {
            let run = [
                block(script, Method::Stored)?,
                block(files, Method::Stored)?,
            ]
            .concat();
            method.packed(&run)?
        } else {
            [block(script, method)?, block(files, Method::Stored)?].concat()
        };
        all.push(HostileInstaller {
            named,
            bytes_ahead: 0,
            bytes: installer_around(&blocks, script.len(), 0, CHECKSUM),
        });
    }
    Ok(all)
}

fn installers_whose_uninstallers_are_hostile(bytes: usize) -> io::Result<Vec<HostileInstaller>> {
    let program = letters(bytes);
    let own_data = installer(&[HEADER], Method::Deflate)?;
    let places = || (0..bytes.div_euclid(16)).map(|at| as_place(at.saturating_mul(16)));
    let patched = |length: usize| {
        let one = vec![b'x'; length];
        patches(&places().map(|at| (at, one.as_slice())).collect::<Vec<_>>())
    };
    let beside = as_place(bytes).saturating_add(1);
    let outside = patches(&places().map(|_| (beside, &b"x"[..])).collect::<Vec<_>>());
    let one_entry = |list: &[u8]| {
        vec![Entry::WritesAnUninstaller {
            patches_at: 0,
            patch_bytes: as_place(list.len()),
        }]
    };
    let few = patches(&[(0, b"patched")]);
    let of_every_length: Vec<Entry> = (1..=places().count())
        .map(|patch_bytes| Entry::WritesAnUninstaller {
            patches_at: 0,
            patch_bytes: as_place(patch_bytes),
        })
        .collect();
    let apart = patched(1);
    let overlapping = patched(40);
    let mut all = Vec::new();
    for (named, list, entries) in [
        ("an uninstaller of tiny patches", &apart, one_entry(&apart)),
        (
            "an uninstaller of patches that overlap",
            &overlapping,
            one_entry(&overlapping),
        ),
        (
            "an uninstaller of patches outside its program",
            &outside,
            one_entry(&outside),
        ),
        ("many uninstallers over one program", &few, of_every_length),
    ] {
        let script = script(&entries, Pointers::Of32Bits);
        let mut blocks = Vec::new();
        for file in [&script, list, &own_data] {
            blocks.extend(block(file, Method::Deflate)?);
        }
        let installer = installer_around(&blocks, script.len(), 0, CHECKSUM);
        all.push(HostileInstaller {
            named,
            bytes_ahead: program.len(),
            bytes: [program.as_slice(), &installer].concat(),
        });
    }
    all.push(behind_the_last_file(&program, &own_data)?);
    Ok(all)
}

fn behind_the_last_file(program: &[u8], own_data: &[u8]) -> io::Result<HostileInstaller> {
    let each = program.len().div_euclid(64);
    let lengths = (1..=as_place(each))
        .flat_map(|patch_bytes| [WRITES_AN_UNINSTALLER, 0, u32::MAX, patch_bytes]);
    let script = script_out_of_step(lengths);
    let mut blocks = block(&script, Method::Deflate)?;
    for length in 1..each.min(300) {
        blocks.extend(block(
            &patches(&[(0, &vec![b'x'; length])]),
            Method::Stored,
        )?);
        blocks.extend(block(own_data, Method::Stored)?);
    }
    let installer = installer_around(&blocks, script.len(), 0, CHECKSUM);
    Ok(HostileInstaller {
        named: "many uninstallers behind the last file",
        bytes_ahead: program.len(),
        bytes: [program, &installer].concat(),
    })
}

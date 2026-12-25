#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

#[path = "../../../acceptance/src/bzip2_files.rs"]
#[allow(dead_code)]
mod bzip2_files;
#[path = "modules/module_opened_alone.rs"]
#[allow(dead_code)]
mod module_opened_alone;
#[path = "../../../acceptance/src/nullsoft_installers.rs"]
#[allow(dead_code)]
mod nullsoft_installers;
#[path = "../../../acceptance/src/prefix_code_lengths.rs"]
#[allow(dead_code)]
mod prefix_code_lengths;

use debar_formats::{
    Limit, ModuleOutput, NULLSOFT_INSTALLERS, Part, PartBytes, PartRole, Reached, Settlement,
};
use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::ObjectBytes;
use module_opened_alone::{Meters, each_output_of};
use nullsoft_installers::{
    CHECKSUM, FIRST_HEADER_BYTES, MARK, Method, block, installer, installer_around, packed_block,
    solid_installer,
};

const HEADER: &[u8] = b"the header block, the header block, the header block, the header block";
const PROGRAM: &[u8] =
    b"MZ \xe8\x10\x00\x00\x00 calls \xe8\x20\x00\x00\x00 calls \xe8\x20\x00\x00\x00 calls \xe8\x20";
const TEXT: &[u8] = b"a text that is installed, a text that is installed, a text that is installed";
const FILES: [&[u8]; 3] = [HEADER, PROGRAM, TEXT];
const EVERY_METHOD_THE_REFERENCE_READS: [Method; 4] = [
    Method::Deflate,
    Method::DeflateStoredByLengthsAlone,
    Method::Bzip2,
    Method::USUAL_LZMA,
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    bytes: Vec<u8>,
    kind: Option<ObjectKind>,
    by_the_reference: bool,
}

struct Read {
    found: Vec<Found>,
    named: Vec<Limit>,
}

impl Read {
    fn by_the_reference(&self) -> Vec<&[u8]> {
        self.found_where(|found| found.by_the_reference)
    }

    fn by_debar_alone(&self) -> Vec<&[u8]> {
        self.found_where(|found| !found.by_the_reference)
    }

    fn found_where(&self, wanted: impl Fn(&Found) -> bool) -> Vec<&[u8]> {
        self.found
            .iter()
            .filter(|found| wanted(found))
            .map(|found| found.bytes.as_slice())
            .collect()
    }
}

fn bytes_of(kept: &dyn ObjectBytes) -> Vec<u8> {
    let mut bytes = vec![0; usize::try_from(kept.length()).unwrap()];
    kept.read_at(0, &mut bytes).unwrap();
    bytes
}

fn found(part: &Part<'_>, file: &[u8]) -> Found {
    let PartRole::Child { kind, found_by } = part.role else {
        panic!("every part is a child");
    };
    let bytes = match &part.bytes {
        PartBytes::Window { offset, length } => {
            let from = usize::try_from(*offset).unwrap();
            file[from..from + usize::try_from(*length).unwrap()].to_vec()
        }
        PartBytes::Decoded { kept, .. } => bytes_of(kept.as_ref()),
        _ => panic!("the store of this test refuses nothing"),
    };
    Found {
        bytes,
        kind,
        by_the_reference: found_by == FoundBy::TheReference,
    }
}

fn read(file: &[u8]) -> Read {
    let mut all = Vec::new();
    let opened = each_output_of(
        &NULLSOFT_INSTALLERS,
        ObjectKind::NullsoftInstaller,
        file.to_vec(),
        &Meters::allowing(None, None),
        &mut |output| {
            match output {
                ModuleOutput::Part(part)
                | ModuleOutput::Settling {
                    settlement: Settlement::Part(part),
                    ..
                } => all.push(found(&part, file)),
                _ => panic!("an installer hands on parts alone"),
            }
            Ok(())
        },
    )
    .unwrap();
    let named = opened
        .refusals
        .into_iter()
        .filter_map(|reached| match reached {
            Reached::Alerting(limit)
            | Reached::Silently(limit)
            | Reached::CuttingShort(limit)
            | Reached::BeyondTheReference(limit) => Some(limit),
            Reached::ByTheReferenceAlone(_) | Reached::DecliningTrust(_) => None,
        })
        .collect();
    Read { found: all, named }
}

fn noise(count: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_u32;
    std::iter::repeat_with(|| {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        b'a' + state.to_le_bytes()[1] % 16
    })
    .take(count)
    .collect()
}

#[test]
fn each_block_is_a_file_and_the_first_is_raw_data_and_an_object_of_its_own() {
    for method in EVERY_METHOD_THE_REFERENCE_READS
        .into_iter()
        .chain([Method::Stored])
    {
        let read = read(&installer(&FILES, method).unwrap());
        assert_eq!(read.by_the_reference(), FILES, "{method:?}");
        assert_eq!(read.by_debar_alone(), [HEADER], "{method:?}");
        assert_eq!(read.found[0].kind, Some(ObjectKind::Untyped));
        assert!(read.found[1..].iter().all(|found| found.kind.is_none()));
        assert_eq!(read.named, [], "{method:?}");
    }
}

#[test]
fn one_stream_of_every_file_is_cut_into_its_files() {
    for method in EVERY_METHOD_THE_REFERENCE_READS {
        let read = read(&solid_installer(&FILES, method).unwrap());
        let mut all = read.by_the_reference();
        assert!(!all.is_empty(), "{method:?}");
        all.extend(read.by_debar_alone().into_iter().skip(1));
        assert_eq!(all, FILES, "{method:?}");
        assert_eq!(read.named, [], "{method:?}");
    }
}

#[test]
fn files_across_many_units_of_one_stream_are_whole() {
    let large = noise(300_000);
    let zeros = vec![0; 2_000_000];
    let files = [HEADER, &large, TEXT, &zeros, PROGRAM];
    for method in EVERY_METHOD_THE_REFERENCE_READS {
        let read = read(&solid_installer(&files, method).unwrap());
        for file in files {
            let times = read.found.iter().filter(|found| found.bytes == file);
            let expected = if file == HEADER { 2 } else { 1 };
            assert_eq!(times.count(), expected, "{method:?}, {} bytes", file.len());
        }
        assert_eq!(read.named, [], "{method:?}");
    }
}

#[test]
fn stored_blocks_with_the_complements_of_their_lengths_are_read_both_ways() {
    let with = Method::DeflateStoredWithComplements;
    let blocks = read(&installer(&FILES, with).unwrap());
    let beyond = blocks.by_debar_alone();
    for file in FILES {
        assert!(beyond.contains(&file));
    }
    assert!(blocks.by_the_reference().iter().all(|part| {
        FILES
            .iter()
            .any(|file| file.starts_with(&part[2..]) || part[2..].starts_with(&file[..2]))
    }));
    assert_eq!(blocks.named, []);
    let solid = read(&solid_installer(&FILES, with).unwrap());
    let beyond = solid.by_debar_alone();
    for file in FILES {
        assert!(beyond.contains(&file));
    }
    assert_eq!(solid.named, []);
}

#[test]
fn one_stream_that_starts_with_a_stored_block_and_its_complement_is_known_for_one() {
    for length in [32, 127, 128, 250, 300, 40_000] {
        let header = noise(length);
        let files: [&[u8]; 3] = [&header, PROGRAM, TEXT];
        let method = Method::DeflateStoredWithComplements;
        let read = read(&solid_installer(&files, method).unwrap());
        for file in files {
            assert!(read.by_debar_alone().contains(&file), "{length} bytes");
        }
        assert_eq!(read.named, [], "{length} bytes");
    }
}

#[test]
fn a_planted_complement_hides_nothing() {
    let looks_like_a_complement = [&(!600u16).to_le_bytes()[..], &noise(598)].concat();
    let files: [&[u8]; 3] = [HEADER, &looks_like_a_complement, TEXT];
    let read = read(&installer(&files, Method::DeflateStoredByLengthsAlone).unwrap());
    assert_eq!(read.by_the_reference(), files);
    assert_eq!(read.named, []);
}

#[test]
fn lzma_the_reference_does_not_know_is_found_by_debar_alone() {
    for method in [
        Method::Lzma {
            dictionary: 1 << 22,
        },
        Method::LzmaBehindAFilterByte { is_filtered: false },
        Method::LzmaBehindAFilterByte { is_filtered: true },
    ] {
        for file in [
            installer(&FILES, method).unwrap(),
            solid_installer(&FILES, method).unwrap(),
        ] {
            let read = read(&file);
            assert_eq!(read.by_debar_alone(), FILES, "{method:?}");
            assert_eq!(read.named, [], "{method:?}");
        }
    }
}

#[test]
fn an_x86_filter_is_undone_across_the_units_of_a_stream() {
    let calls: Vec<u8> = (0..200_000u32)
        .flat_map(|at| [&[0xe8], &(at % 977).to_le_bytes()[..], &[0x90; 3]].concat())
        .collect();
    let files: [&[u8]; 2] = [HEADER, &calls];
    let method = Method::LzmaBehindAFilterByte { is_filtered: true };
    let read = read(&solid_installer(&files, method).unwrap());
    assert_eq!(read.by_debar_alone(), files);
    assert_eq!(read.named, []);
}

#[test]
fn files_of_no_bytes_and_of_a_few_leave_the_files_behind_them_found() {
    let files: [&[u8]; 6] = [HEADER, b"", b"12345", b"", PROGRAM, TEXT];
    let long_enough: [&[u8]; 3] = [HEADER, PROGRAM, TEXT];
    for method in EVERY_METHOD_THE_REFERENCE_READS {
        let blocks = read(&installer(&files, method).unwrap());
        assert_eq!(blocks.by_the_reference(), long_enough, "{method:?}");
        assert_eq!(blocks.named, [], "{method:?}");
        let solid = read(&solid_installer(&files, method).unwrap());
        for file in long_enough {
            assert!(solid.found.iter().any(|found| found.bytes == file));
        }
        assert_eq!(solid.named, [], "{method:?}");
    }
}

#[test]
fn an_installer_cut_short_gives_what_is_there_and_names_it() {
    let large = noise(100_000);
    let files: [&[u8]; 4] = [HEADER, PROGRAM, TEXT, &large];
    for method in EVERY_METHOD_THE_REFERENCE_READS {
        for whole in [
            installer(&files, method).unwrap(),
            solid_installer(&files, method).unwrap(),
        ] {
            let read = read(&whole[..whole.len() - 20_000]);
            assert_eq!(read.named, [Limit::DamagedStructure], "{method:?}");
            if method != Method::Bzip2 {
                let last = read.found.last().unwrap();
                assert!(large.starts_with(&last.bytes), "{method:?}");
                assert!(last.bytes.len() > 50_000, "{method:?}");
            }
        }
    }
}

#[test]
fn damage_in_a_block_leaves_the_blocks_behind_it_whole() {
    let damaged = packed_block(&[0xff; 40]);
    let mut blocks = block(HEADER, Method::Deflate).unwrap();
    blocks.extend(damaged);
    blocks.extend(block(TEXT, Method::Deflate).unwrap());
    let read = read(&installer_around(&blocks, HEADER.len(), 0, CHECKSUM));
    assert_eq!(read.by_the_reference(), [HEADER, TEXT]);
    assert_eq!(read.named, [Limit::DamagedStructure]);
}

#[test]
fn a_mark_among_other_signatures_is_no_installer_and_names_nothing() {
    let table = [
        b"@@@@",
        MARK,
        &[0; 4],
        b"lzma",
        &[0; 4],
        b"lzma86\0\0\xfd7zXZ\0xz\0\0",
        &[0; 400],
    ]
    .concat();
    let read = read(&table);
    assert_eq!(read.by_debar_alone(), [&[0; 0]; 0]);
    assert_eq!(read.named, []);
}

#[test]
fn a_first_header_that_states_no_length_does_not_hide_the_files_behind_it() {
    let mut file = installer(&FILES, Method::Deflate).unwrap();
    file[FIRST_HEADER_BYTES - 4..FIRST_HEADER_BYTES].copy_from_slice(&[0; 4]);
    let read = read(&file);
    for wanted in FILES {
        assert!(read.found.iter().any(|found| found.bytes == wanted));
    }
    assert_eq!(read.named, [Limit::DamagedStructure]);
}

#[test]
fn a_checksum_left_out_or_not_told_of_changes_nothing() {
    for method in EVERY_METHOD_THE_REFERENCE_READS {
        let blocks: Vec<u8> = FILES
            .iter()
            .flat_map(|file| block(file, method).unwrap())
            .collect();
        for (flags, checksum) in [(4, &b""[..]), (4, CHECKSUM), (0, b"")] {
            let read = read(&installer_around(&blocks, HEADER.len(), flags, checksum));
            assert_eq!(read.by_the_reference(), FILES, "{method:?}, flags {flags}");
            assert_eq!(read.named, [], "{method:?}, flags {flags}");
        }
    }
}

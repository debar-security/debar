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
    BoundedMemory, Limit, ModuleOutput, NULLSOFT_INSTALLERS, Object, Part, PartBytes, PartRole,
    Reached, Settlement, ends_told_by_the_format_of,
};
use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::ObjectBytes;
use module_opened_alone::{Meters, each_output_found_behind};
use nullsoft_installers::{
    CHECKSUM, Entry, FIRST_HEADER_BYTES, MARK, Method, Pointers, block, installer,
    installer_around, packed_block, patches, script, solid_installer,
};

const HEADER: &[u8] = b"the header block, the header block, the header block, the header block";
const PROGRAM: &[u8] =
    b"MZ \xe8\x10\x00\x00\x00 calls \xe8\x20\x00\x00\x00 calls \xe8\x20\x00\x00\x00 calls \xe8\x20";
const TEXT: &[u8] = b"a text that is installed, a text that is installed, a text that is installed";
const EVERY_FLAG_WRITTEN: u8 = 0x1f;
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
    is_raw_data: bool,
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
    let by_the_reference = match part.role {
        PartRole::RawDataOfTheObject => true,
        PartRole::Child {
            kind: None,
            found_by,
        } => found_by == FoundBy::TheReference,
        _ => panic!("every part is raw data or a child of a kind yet to be worked out"),
    };
    let bytes = match &part.bytes {
        PartBytes::Window { offset, length } => {
            let from = usize::try_from(*offset).unwrap();
            file[from..from + usize::try_from(*length).unwrap()].to_vec()
        }
        PartBytes::Decoded { kept, .. } => bytes_of(kept.as_ref()),
        PartBytes::Regenerable(whole) => bytes_of(whole.as_ref()),
        _ => panic!("the store of this test refuses nothing"),
    };
    Found {
        bytes,
        is_raw_data: part.role == PartRole::RawDataOfTheObject,
        by_the_reference,
    }
}

fn read(file: &[u8]) -> Read {
    read_behind(&[], file)
}

fn read_behind(program: &[u8], file: &[u8]) -> Read {
    let mut all = Vec::new();
    let opened = each_output_found_behind(
        program.len(),
        &NULLSOFT_INSTALLERS,
        ObjectKind::NullsoftInstaller,
        [program, file].concat(),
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
            | Reached::InTheLinesAt { limit, .. }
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
        assert!(read.found[0].is_raw_data, "{method:?}");
        assert!(!read.found[1..].iter().any(|found| found.is_raw_data));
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
fn a_header_of_a_few_bytes_is_raw_data_all_the_same() {
    for method in EVERY_METHOD_THE_REFERENCE_READS {
        for build in [installer, solid_installer] {
            let read = read(&build(&[b"few", PROGRAM, TEXT], method).unwrap());
            assert_eq!(read.found[0].bytes, b"few", "{method:?}");
            assert!(read.found[0].is_raw_data, "{method:?}");
            assert_eq!(read.named, [], "{method:?}");
        }
    }
}

#[test]
fn blocks_in_as_many_of_deflate_as_of_bzip2_are_all_read_as_bzip2_by_the_reference() {
    let mut blocks = block(HEADER, Method::Deflate).unwrap();
    blocks.extend(block(PROGRAM, Method::Bzip2).unwrap());
    let read = read(&installer_around(&blocks, HEADER.len(), 0, CHECKSUM));
    assert_eq!(read.by_the_reference(), [PROGRAM]);
    assert_eq!(read.by_debar_alone(), [HEADER]);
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

fn damaged_in_its_large_file(file: &[u8]) -> (Read, Vec<u8>, Vec<u8>) {
    let mut damaged = file.to_vec();
    for at in (file.len() / 2..file.len() - 2_000).step_by(7) {
        damaged[at] ^= 0x55;
        let read = read(&damaged);
        let longest = |parts: Vec<&[u8]>| {
            let longest = parts.into_iter().max_by_key(|part| part.len());
            longest.unwrap_or_default().to_vec()
        };
        let (short, long) = (
            longest(read.by_the_reference()),
            longest(read.by_debar_alone()),
        );
        if read.named.contains(&Limit::DamagedStructure) && short.len() < long.len() {
            return (read, short, long);
        }
        damaged[at] ^= 0x55;
    }
    panic!("no change damages the file");
}

#[test]
fn the_last_pass_of_a_damaged_lzma_stream_is_found_by_debar_alone() {
    const PIECE: usize = 8 * 1024;
    const LONGEST_COPY: usize = 273;
    let large = noise(90_000);
    let files: [&[u8]; 3] = [HEADER, &large, TEXT];
    let builds: [Build; 2] = [installer, solid_installer];
    for (is_solid, build) in [false, true].into_iter().zip(builds) {
        let file = build(&files, Method::USUAL_LZMA).unwrap();
        let (read, short, long) = damaged_in_its_large_file(&file);
        assert!(long.starts_with(&short), "solid: {is_solid}");
        assert!(!short.is_empty(), "solid: {is_solid}");
        assert!(
            short.len() % PIECE < LONGEST_COPY,
            "solid: {is_solid}, {}",
            short.len()
        );
        assert!(long.len() - short.len() < PIECE, "solid: {is_solid}");
        assert_eq!(read.by_the_reference()[0], HEADER, "solid: {is_solid}");
        let is_last_found = read.by_the_reference().contains(&TEXT);
        assert_eq!(is_last_found, !is_solid, "solid: {is_solid}");
    }
}

#[test]
fn what_a_window_holds_where_a_deflate_stream_is_damaged_is_found_by_debar_alone() {
    const DAMAGE: [u8; 4] = [0b110; 4];
    let large = noise(50_000);
    let stored = |bytes: &[u8]| {
        let length = u16::try_from(bytes.len()).unwrap().to_le_bytes();
        [&[0], &length[..], bytes, &DAMAGE].concat()
    };
    let mut blocks = block(HEADER, Method::Deflate).unwrap();
    blocks.extend(packed_block(&stored(&large)));
    let in_blocks = installer_around(&blocks, HEADER.len(), 0, CHECKSUM);
    let mut run = block(HEADER, Method::Stored).unwrap();
    run.extend(60_000_u32.to_le_bytes());
    run.extend_from_slice(&large);
    let as_one = installer_around(&stored(&run), HEADER.len(), 0, CHECKSUM);
    for file in [in_blocks, as_one] {
        let read = read(&file);
        assert_eq!(read.by_the_reference(), [HEADER, &large[..24_576]]);
        assert_eq!(read.by_debar_alone(), [HEADER, &large]);
        assert_eq!(read.named, [Limit::DamagedStructure]);
    }
}

#[test]
fn the_piece_a_last_run_without_its_count_ends_in_is_found_by_debar_alone() {
    for length in [100, 8_188, 8_189, 20_000] {
        let mut coded: Vec<u8> = (b'a'..=b'w').cycle().take(length).collect();
        coded.extend_from_slice(b"zzzz");
        let packed = bzip2_files::bzip2_block_of_coded_runs_without_checksums(&coded);
        let mut blocks = block(HEADER, Method::Bzip2).unwrap();
        blocks.extend(packed_block(&packed));
        blocks.extend(block(TEXT, Method::Bzip2).unwrap());
        let read = read(&installer_around(&blocks, HEADER.len(), 0, CHECKSUM));
        let long = read.by_debar_alone()[1];
        assert!(long.starts_with(&coded), "{length}");
        let kept = (long.len() - 1) / 8_192 * 8_192;
        let mut wanted = vec![HEADER];
        wanted.extend((kept > 0).then(|| &long[..kept]));
        wanted.push(TEXT);
        assert_eq!(read.by_the_reference(), wanted, "{length}");
        assert_eq!(read.named, [Limit::DamagedStructure], "{length}");
    }
}

#[test]
fn a_bzip2_block_that_lists_more_selectors_than_the_reference_keeps_is_found_by_debar_alone() {
    let all: Vec<&[u8]> = FILES.to_vec();
    for (selectors, wanted) in [(18_002, all), (18_003, vec![HEADER, TEXT])] {
        let packed =
            bzip2_files::bzip2_block_without_checksums_listing_selectors(PROGRAM, selectors);
        let mut blocks = block(HEADER, Method::Bzip2).unwrap();
        blocks.extend(packed_block(&packed));
        blocks.extend(block(TEXT, Method::Bzip2).unwrap());
        let read = read(&installer_around(&blocks, HEADER.len(), 0, CHECKSUM));
        assert_eq!(read.by_the_reference(), wanted, "{selectors}");
        assert!(read.found.iter().any(|found| found.bytes == PROGRAM));
    }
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
    let inside_a_program = read_behind(b"a program", &table);
    assert_eq!(inside_a_program.by_debar_alone(), [&[0; 0]; 0]);
    assert_eq!(inside_a_program.named, []);
    assert_eq!(read(&table).named, [Limit::DamagedStructure]);
}

#[test]
fn a_first_header_that_states_no_length_does_not_hide_the_files_behind_it() {
    let with_room_for_a_checksum_alone = FIRST_HEADER_BYTES + CHECKSUM.len();
    for stated in [0, with_room_for_a_checksum_alone] {
        let mut file = installer(&FILES, Method::Deflate).unwrap();
        file[FIRST_HEADER_BYTES - 4..FIRST_HEADER_BYTES]
            .copy_from_slice(&u32::try_from(stated).unwrap().to_le_bytes());
        let read = read(&file);
        for wanted in FILES {
            assert!(read.found.iter().any(|found| found.bytes == wanted));
        }
        assert_eq!(read.named, [Limit::DamagedStructure], "{stated}");
    }
}

#[test]
fn a_first_header_that_states_no_length_is_named_inside_a_program_too() {
    let with_room_for_a_checksum_alone = FIRST_HEADER_BYTES + CHECKSUM.len();
    for method in EVERY_METHOD_THE_REFERENCE_READS {
        for build in [installer, solid_installer] {
            for stated in [0, 1, FIRST_HEADER_BYTES, with_room_for_a_checksum_alone] {
                let mut file = build(&FILES, method).unwrap();
                file[FIRST_HEADER_BYTES - 4..FIRST_HEADER_BYTES]
                    .copy_from_slice(&u32::try_from(stated).unwrap().to_le_bytes());
                assert_eq!(
                    read_behind(b"a program", &file).named,
                    [Limit::DamagedStructure],
                    "{method:?}, {stated}"
                );
            }
        }
    }
}

#[test]
fn an_end_is_told_of_an_installer_alone() {
    let ends_of = ends_told_by_the_format_of(ObjectKind::NullsoftInstaller).unwrap();
    let told = |file: &[u8]| {
        let object = Object::held(file.to_vec(), Meters::allowing(None, None).work);
        ends_of(&object, &BoundedMemory::default()).unwrap()
    };
    let mut file = installer(&FILES, Method::Deflate).unwrap();
    let end = u64::try_from(file.len()).unwrap();
    file.extend_from_slice(b"words behind it");
    assert_eq!(told(&file), [end]);
    file[4] ^= 1;
    assert_eq!(told(&file), []);
}

#[test]
fn a_checksum_left_out_cut_short_or_not_told_of_changes_nothing() {
    for method in EVERY_METHOD_THE_REFERENCE_READS {
        let blocks: Vec<u8> = FILES
            .iter()
            .flat_map(|file| block(file, method).unwrap())
            .collect();
        for (flags, checksum) in [(4, &b""[..]), (4, CHECKSUM), (0, b""), (0, &CHECKSUM[..2])] {
            let read = read(&installer_around(&blocks, HEADER.len(), flags, checksum));
            assert_eq!(read.by_the_reference(), FILES, "{method:?}, flags {flags}");
            assert_eq!(read.named, [], "{method:?}, flags {flags}");
        }
    }
}

#[test]
fn the_reference_finds_no_file_where_fewer_than_five_bytes_are_left_of_a_bzip2_stream() {
    let run: Vec<u8> = FILES
        .iter()
        .flat_map(|file| block(file, Method::Stored).unwrap())
        .collect();
    let packed = Method::Bzip2.packed(&run).unwrap();
    for (checksum, wanted) in [
        (&b""[..], &FILES[..1]),
        (&CHECKSUM[..3], &FILES[..1]),
        (CHECKSUM, &FILES[..]),
    ] {
        let read = read(&installer_around(&packed, HEADER.len(), 4, checksum));
        assert_eq!(read.by_the_reference(), wanted, "{}", checksum.len());
        for file in FILES {
            assert!(read.found.iter().any(|found| found.bytes == file));
        }
    }
}

#[test]
fn a_first_block_longer_than_all_there_is_makes_no_installer_of_a_mark_without_a_length() {
    let bytes = noise(300);
    for (stated, named) in [
        (length_of(&bytes), &[Limit::DamagedStructure][..]),
        (length_of(&bytes) + 4, &[]),
    ] {
        let blocks = [&(stated | 1 << 31).to_le_bytes(), bytes.as_slice()].concat();
        let mut file = installer_around(&blocks, 100, 0, b"");
        file[FIRST_HEADER_BYTES - 4..FIRST_HEADER_BYTES].copy_from_slice(&[0; 4]);
        assert_eq!(read_behind(b"a program", &file).named, named, "{stated}");
    }
}

type Build = fn(&[&[u8]], Method) -> std::io::Result<Vec<u8>>;

struct Installer {
    blocks: Vec<u8>,
    header_length: usize,
    method: Method,
    is_solid: bool,
}

impl Installer {
    fn of(script: &[u8], method: Method, is_solid: bool) -> Self {
        let mut installer = Self {
            blocks: Vec::new(),
            header_length: script.len(),
            method,
            is_solid,
        };
        installer.push(script);
        installer
    }

    fn push(&mut self, file: &[u8]) {
        let method = if self.is_solid {
            Method::Stored
        } else {
            self.method
        };
        self.blocks.extend(block(file, method).unwrap());
    }

    fn whole(self) -> Vec<u8> {
        let blocks = if self.is_solid {
            self.method.packed(&self.blocks).unwrap()
        } else {
            self.blocks
        };
        installer_around(&blocks, self.header_length, 0, CHECKSUM)
    }
}

fn length_of(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap()
}

fn each_way_to_write() -> impl Iterator<Item = (Method, bool)> {
    EVERY_METHOD_THE_REFERENCE_READS
        .into_iter()
        .chain([
            Method::Stored,
            Method::DeflateStoredWithComplements,
            Method::LzmaBehindAFilterByte { is_filtered: true },
        ])
        .flat_map(|method| [(method, false), (method, true)])
        .filter(|way| *way != (Method::Stored, true))
}

fn block_bytes(file: &[u8], method: Method, is_solid: bool) -> u32 {
    let method = if is_solid { Method::Stored } else { method };
    length_of(&block(file, method).unwrap())
}

#[test]
fn a_file_the_script_names_inside_another_or_behind_one_that_leads_astray_is_found() {
    let hidden = b"a file the script names where no other starts, where no other starts";
    for (method, is_solid) in each_way_to_write() {
        for pointers in [Pointers::Of32Bits, Pointers::Of64Bits] {
            let covering_method = if is_solid { method } else { Method::Stored };
            let inside = if is_solid {
                block(hidden, Method::Stored).unwrap()
            } else {
                block(hidden, method).unwrap()
            };
            let covering = [b"what covers it", inside.as_slice(), b"and goes on"].concat();
            let first = block_bytes(PROGRAM, method, is_solid);
            let script = script(
                &[
                    Entry::Extracts { file_at: 0 },
                    Entry::Extracts {
                        file_at: first + 4 + 14,
                    },
                    Entry::Extracts { file_at: first },
                    Entry::Extracts {
                        file_at: first + 4 + 14,
                    },
                ],
                pointers,
            );
            let mut installer = Installer::of(&script, method, is_solid);
            installer.push(PROGRAM);
            if is_solid {
                installer.push(&covering);
            } else {
                installer
                    .blocks
                    .extend(block(&covering, covering_method).unwrap());
            }
            installer.push(TEXT);
            let read = read(&installer.whole());
            let times = |file: &[u8]| {
                let found = read.found.iter().filter(|found| found.bytes == file);
                found.count()
            };
            let case = format!("{method:?}, solid: {is_solid}, {pointers:?}");
            assert_eq!(times(hidden), 1, "{case}");
            for file in [PROGRAM, covering.as_slice(), TEXT] {
                assert_eq!(times(file), 1, "{case}");
            }
            assert!(read.by_debar_alone().contains(&&hidden[..]), "{case}");
            assert_eq!(read.named, [], "{case}");
        }
    }
}

#[test]
fn files_the_script_names_behind_a_length_that_leads_astray_are_found() {
    let hidden = b"a file behind a length that leads astray, a length that leads astray";
    for (method, is_solid) in each_way_to_write() {
        let script = script(&[Entry::Extracts { file_at: 4 }], Pointers::Of32Bits);
        let mut installer = Installer::of(&script, method, is_solid);
        installer.blocks.extend(0x7fff_0000u32.to_le_bytes());
        installer.push(hidden);
        installer.push(TEXT);
        let read = read(&installer.whole());
        let case = format!("{method:?}, solid: {is_solid}");
        assert!(read.by_debar_alone().contains(&&hidden[..]), "{case}");
        assert!(read.named.contains(&Limit::DamagedStructure), "{case}");
    }
}

#[test]
fn a_file_behind_the_stated_end_that_the_script_names_is_found() {
    let hidden = b"a file behind the stated end of its installer, behind the stated end";
    for method in EVERY_METHOD_THE_REFERENCE_READS {
        let behind = block_bytes(PROGRAM, method, false) + length_of(CHECKSUM);
        let script = script(&[Entry::Extracts { file_at: behind }], Pointers::Of32Bits);
        let mut installer = Installer::of(&script, method, false);
        installer.push(PROGRAM);
        let whole = [installer.whole(), block(hidden, method).unwrap()].concat();
        let read = read(&whole);
        assert_eq!(
            read.by_debar_alone().last(),
            Some(&&hidden[..]),
            "{method:?}"
        );
        assert_eq!(read.named, [], "{method:?}");
    }
}

#[test]
fn a_file_the_script_reads_on_to_from_the_one_before_is_named() {
    let script = script(&[Entry::Extracts { file_at: u32::MAX }], Pointers::Of32Bits);
    let builds: [Build; 2] = [installer, solid_installer];
    for build in builds {
        let read = read(&build(&[&script, PROGRAM], Method::Deflate).unwrap());
        assert_eq!(read.named, [Limit::DamagedStructure]);
    }
}

#[test]
fn a_command_that_writes_an_uninstaller_only_in_other_versions_names_nothing() {
    let seeks = Entry::WritesAnUninstaller {
        patches_at: u32::MAX,
        patch_bytes: 137,
    };
    let script = script(&[seeks], Pointers::Of32Bits);
    let builds: [Build; 2] = [installer, solid_installer];
    for build in builds {
        let file = build(&[&script, PROGRAM, TEXT], Method::Deflate).unwrap();
        assert_eq!(read(&file).named, []);
    }
}

#[test]
fn a_whole_uninstaller_is_the_program_as_patched_and_the_data_behind_the_patches() {
    let program = noise(3_000);
    let own_data = installer(&[HEADER], Method::Deflate).unwrap();
    let list = patches(&[(2_990, b"the icon"), (7, b"a sum"), (2_985, b"laid over")]);
    let mut patched = program.clone();
    patched[2_990..2_998].copy_from_slice(b"the icon");
    patched[7..12].copy_from_slice(b"a sum");
    patched[2_985..2_994].copy_from_slice(b"laid over");
    let expected = [patched, own_data.clone()].concat();
    for (method, is_solid) in each_way_to_write() {
        let patches_at = block_bytes(PROGRAM, method, is_solid);
        let names = Entry::WritesAnUninstaller {
            patches_at,
            patch_bytes: length_of(&list),
        };
        let script = script(&[names, names], Pointers::Of32Bits);
        let mut installer = Installer::of(&script, method, is_solid);
        for file in [PROGRAM, &list, &own_data, TEXT] {
            installer.push(file);
        }
        let whole = installer.whole();
        let case = format!("{method:?}, solid: {is_solid}");
        let found = read_behind(&program, &whole);
        let beyond = found.by_debar_alone();
        let times = beyond.iter().filter(|found| **found == expected);
        assert_eq!(times.count(), 1, "{case}");
        assert!(found.found.iter().any(|found| found.bytes == own_data));
        assert_eq!(found.named, [], "{case}");
        let alone = read(&whole);
        assert_eq!(alone.found.len() + 1, found.found.len(), "{case}");
        assert_eq!(alone.named, [], "{case}");
    }
}

#[test]
fn an_uninstaller_no_block_of_the_walk_holds_is_found_whole() {
    let program = noise(500);
    let own_data = installer(&[HEADER], Method::Bzip2).unwrap();
    let list = patches(&[(20, b"patched")]);
    let mut expected = program.clone();
    expected[20..27].copy_from_slice(b"patched");
    expected.extend_from_slice(&own_data);
    for (method, is_solid) in each_way_to_write() {
        let names = Entry::WritesAnUninstaller {
            patches_at: 4,
            patch_bytes: length_of(&list),
        };
        let script = script(&[names], Pointers::Of64Bits);
        let mut installer = Installer::of(&script, method, is_solid);
        installer.blocks.extend(0x7fff_0000u32.to_le_bytes());
        installer.push(&list);
        installer.push(&own_data);
        let found = read_behind(&program, &installer.whole());
        assert!(
            found.by_debar_alone().contains(&expected.as_slice()),
            "{method:?}, solid: {is_solid}"
        );
    }
}

#[test]
fn an_installer_that_reads_both_as_blocks_and_as_one_stream_is_read_both_ways() {
    const HEADER_LENGTH: usize = 128;
    const FIRST_BLOCK: usize = 1024;
    let mut script = script(&[Entry::Extracts { file_at: 0 }], Pointers::Of32Bits);
    script.resize(HEADER_LENGTH, 0);
    let run = [script.as_slice(), &block(TEXT, Method::Stored).unwrap()].concat();
    let mut blocks = vec![0, 4, 0, 0x80, 0, 0, 0];
    blocks.extend(Method::Deflate.packed(&run).unwrap());
    blocks.resize(4 + FIRST_BLOCK, 0);
    blocks.extend(block(PROGRAM, Method::Deflate).unwrap());
    blocks.extend(0x7fff_ffff_u32.to_le_bytes());
    let read = read(&installer_around(&blocks, HEADER_LENGTH, 0, CHECKSUM));
    for file in [TEXT, PROGRAM] {
        assert!(read.found.iter().any(|found| found.bytes == file));
    }
}

#[test]
fn a_header_stored_as_it_is_that_also_starts_one_stream_is_read_both_ways() {
    const HEADER_LENGTH: usize = 1024;
    let file = block(TEXT, Method::Stored).unwrap();
    let in_one_stored_block = u16::try_from(HEADER_LENGTH + file.len()).unwrap();
    let mut blocks = vec![0; HEADER_LENGTH + 10];
    blocks[..4].copy_from_slice(&u32::try_from(HEADER_LENGTH).unwrap().to_le_bytes());
    blocks[4] = 4;
    blocks[8..10].copy_from_slice(&in_one_stored_block.to_le_bytes());
    blocks.extend(&file);
    let length = length_of(&blocks[HEADER_LENGTH + 8..]);
    blocks[HEADER_LENGTH + 4..HEADER_LENGTH + 8].copy_from_slice(&length.to_le_bytes());
    blocks.extend(block(PROGRAM, Method::Stored).unwrap());
    let read = read(&installer_around(&blocks, HEADER_LENGTH, 0, CHECKSUM));
    for file in [TEXT, PROGRAM] {
        assert!(read.found.iter().any(|found| found.bytes == file));
    }
}

const LISTED_AT_IN_32_BITS: usize = 4 + 2 * 8;
const LISTED_AT_IN_64_BITS: usize = 4 + 2 * 12;
const HIDDEN: &[u8] = b"a file only entries outside the list of a script lead to, and nothing else";

fn entry_at(script: &mut Vec<u8>, at: usize, entry: Entry) {
    let one = crate::script(&[entry], Pointers::Of32Bits);
    script.resize(script.len().max(at), 0);
    script.splice(at..(at + 28).min(script.len()), one[68..96].to_vec());
}

fn scripts_whose_entries_lie_elsewhere(entry: Entry) -> Vec<(String, Vec<u8>)> {
    let mut scripts = Vec::new();
    for (pointers, listed_at, pointer_bytes) in [
        (Pointers::Of32Bits, LISTED_AT_IN_32_BITS, 4),
        (Pointers::Of64Bits, LISTED_AT_IN_64_BITS, 8),
    ] {
        for (base, at) in [
            (40, 40 + 28 * 9),
            (0, 28 * 9),
            (-28 * 5, 28 * 9),
            (0x10_0000, 300),
            (1, 301),
            (-27, 329),
            (120, 120 + 4),
            (120, 120 + 28 * 3 + 16),
            (i64::from(i32::MIN), 28 * 11),
        ] {
            let mut script = crate::script(&[], pointers);
            script.resize(200, 0);
            entry_at(&mut script, at, entry);
            let pointer = base.to_le_bytes();
            script[listed_at..listed_at + pointer_bytes].copy_from_slice(&pointer[..pointer_bytes]);
            scripts.push((
                format!("{pointers:?}, listed at {base}, entry at {at}"),
                script,
            ));
        }
    }
    scripts
}

#[test]
fn a_file_an_entry_outside_the_list_of_the_script_extracts_is_found() {
    for (method, is_solid) in each_way_to_write() {
        for (case, script) in scripts_whose_entries_lie_elsewhere(Entry::Extracts { file_at: 4 }) {
            let mut installer = Installer::of(&script, method, is_solid);
            let covering = block(HIDDEN, if is_solid { Method::Stored } else { method }).unwrap();
            installer
                .blocks
                .extend(block(&covering, Method::Stored).unwrap());
            let read = read(&installer.whole());
            let times = read.found.iter().filter(|found| found.bytes == HIDDEN);
            assert_eq!(times.count(), 1, "{case}, {method:?}, solid: {is_solid}");
            let may_read_the_other_way_too = method == Method::Stored
                || (is_solid && method == Method::DeflateStoredByLengthsAlone);
            if !may_read_the_other_way_too {
                assert_eq!(read.named, [], "{case}, {method:?}, solid: {is_solid}");
            }
        }
    }
}

#[test]
fn an_entry_cut_off_by_the_end_of_the_script_is_read_as_far_as_it_goes() {
    for bytes in [16, 20, 27] {
        let mut script = crate::script(&[], Pointers::Of32Bits);
        script.resize(200, 0);
        entry_at(&mut script, 200, Entry::Extracts { file_at: 4 });
        script.truncate(200 + bytes);
        let mut installer = Installer::of(&script, Method::Deflate, false);
        let covering = block(HIDDEN, Method::Deflate).unwrap();
        installer
            .blocks
            .extend(block(&covering, Method::Stored).unwrap());
        let read = read(&installer.whole());
        assert!(read.by_debar_alone().contains(&HIDDEN), "{bytes}");
    }
}

#[test]
fn a_file_behind_one_that_an_entry_outside_the_list_extracts_is_named() {
    for is_solid in [false, true] {
        for at in [0, 4] {
            let extracts = Entry::Extracts { file_at: at };
            let mut script = crate::script(&[extracts], Pointers::Of32Bits);
            let behind = Entry::Extracts { file_at: u32::MAX };
            entry_at(&mut script, 200, behind);
            let mut installer = Installer::of(&script, Method::Deflate, is_solid);
            let inside = [PROGRAM, HIDDEN].map(|file| block(file, Method::Stored).unwrap());
            installer
                .blocks
                .extend(block(&inside.concat(), Method::Stored).unwrap());
            let named: &[Limit] = if at == 0 {
                &[]
            } else {
                &[Limit::DamagedStructure]
            };
            assert_eq!(
                read(&installer.whole()).named,
                named,
                "{at}, solid: {is_solid}"
            );
        }
    }
}

#[test]
fn a_block_whose_length_leads_past_the_end_is_found_where_its_stream_ends_in_it() {
    for method in [Method::Deflate, Method::Bzip2, Method::USUAL_LZMA] {
        let mut script = crate::script(&[], Pointers::Of32Bits);
        entry_at(&mut script, 200, Entry::Extracts { file_at: 4 });
        let mut hidden = block(HIDDEN, method).unwrap();
        hidden[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        hidden.resize(20_000, 0);
        let mut installer = Installer::of(&script, method, false);
        installer
            .blocks
            .extend(block(&hidden, Method::Stored).unwrap());
        let read = read(&installer.whole());
        assert!(read.by_debar_alone().contains(&HIDDEN), "{method:?}");
    }
}

#[test]
fn an_uninstaller_written_from_the_file_behind_the_last_one_is_found_whole() {
    let program = noise(500);
    let own_data = installer(&[HEADER], Method::Bzip2).unwrap();
    let list = patches(&[(20, b"patched")]);
    let mut expected = program.clone();
    expected[20..27].copy_from_slice(b"patched");
    expected.extend_from_slice(&own_data);
    let ways = each_way_to_write();
    let ways = ways.flat_map(|way| [(way, 0), (way, 9)]);
    for ((method, is_solid), more_stated) in ways {
        let names = Entry::WritesAnUninstaller {
            patches_at: u32::MAX,
            patch_bytes: length_of(&list) + more_stated,
        };
        let mut script = crate::script(&[], Pointers::Of32Bits);
        entry_at(&mut script, 200, names);
        let mut installer = Installer::of(&script, method, is_solid);
        for file in [PROGRAM, &list, &own_data, TEXT] {
            installer.push(file);
        }
        let found = read_behind(&program, &installer.whole());
        let beyond = found.by_debar_alone();
        let times = beyond.iter().filter(|found| **found == expected);
        assert_eq!(times.count(), 1, "{method:?}, solid: {is_solid}");
        assert_eq!(found.named, [], "{method:?}, solid: {is_solid}");
    }
}

#[test]
fn one_stream_whose_first_bytes_look_like_an_entry_is_no_run_of_blocks() {
    let looks_like_an_entry = [&60u32.to_le_bytes()[..], &[0; 8], &[0x40; 5]].concat();
    let header = [&[0; 100][..], &looks_like_an_entry.repeat(4), &noise(900)].concat();
    let files: [&[u8]; 3] = [&header, PROGRAM, TEXT];
    let file = solid_installer(&files, Method::DeflateStoredByLengthsAlone).unwrap();
    let read = read(&file);
    let mut every = read.by_the_reference();
    every.extend(read.by_debar_alone().into_iter().skip(1));
    assert_eq!(every, files);
    assert_eq!(read.named, []);
}

#[test]
fn a_header_whose_entries_lie_elsewhere_is_still_read_the_other_way() {
    const FIRST_BLOCK: usize = 1024;
    let mut script = script(&[Entry::Extracts { file_at: 0 }], Pointers::Of32Bits);
    script[LISTED_AT_IN_32_BITS..LISTED_AT_IN_32_BITS + 4].copy_from_slice(&40_u32.to_le_bytes());
    script.resize(128, 0);
    for longer_by_256 in [0, 1] {
        let text = block(TEXT, Method::Stored).unwrap();
        let run = [script.as_slice(), &text, &noise(300)].concat();
        let mut blocks = vec![0, 4, 0, 0x80, longer_by_256, 0, 0];
        blocks.extend(Method::Deflate.packed(&run).unwrap());
        blocks.resize(4 + FIRST_BLOCK, 0);
        blocks.extend(block(PROGRAM, Method::Deflate).unwrap());
        blocks.extend(0x7fff_ffff_u32.to_le_bytes());
        let read = read(&installer_around(&blocks, 128, 0, CHECKSUM));
        let wanted: &[&[u8]] = if longer_by_256 == 0 {
            &[TEXT, PROGRAM]
        } else {
            &[TEXT]
        };
        for file in wanted {
            let is_found = read.found.iter().any(|found| found.bytes == *file);
            assert!(is_found, "{longer_by_256}, {}", file.len());
        }
    }
}

#[test]
fn a_first_header_that_states_no_length_is_an_installers_where_its_script_extracts_a_file() {
    let program = noise(600);
    let script = script(&[Entry::Extracts { file_at: 0 }], Pointers::Of32Bits);
    let mut blocks = script.clone();
    blocks.extend(block(PROGRAM, Method::Deflate).unwrap());
    let blocks = [0x7fff_ffff_u32.to_le_bytes().as_slice(), &blocks].concat();
    let mut file = installer_around(&blocks, script.len(), 0, CHECKSUM);
    file[FIRST_HEADER_BYTES - 4..FIRST_HEADER_BYTES].copy_from_slice(&[0; 4]);
    let read = read_behind(&program, &file);
    assert!(read.by_debar_alone().contains(&PROGRAM));
    assert_eq!(read.named, [Limit::DamagedStructure]);
}

#[test]
fn a_solid_installer_whose_stream_does_not_end_is_named() {
    let run: Vec<u8> = FILES
        .iter()
        .flat_map(|file| block(file, Method::Stored).unwrap())
        .collect();
    let mut encoder = flate2::Compress::new(flate2::Compression::best(), false);
    let mut packed = Vec::with_capacity(4096);
    encoder
        .compress_vec(&run, &mut packed, flate2::FlushCompress::Sync)
        .unwrap();
    let read = read(&installer_around(&packed, HEADER.len(), 0, CHECKSUM));
    assert_eq!(read.by_the_reference(), FILES);
    assert_eq!(read.named, [Limit::DamagedStructure]);
}

#[test]
fn flags_no_installer_knows_are_named_and_so_is_a_mark_out_of_its_place() {
    let sound: [Build; 2] = [installer, solid_installer];
    for build in sound {
        let mut file = build(&FILES, Method::Deflate).unwrap();
        file[0] = EVERY_FLAG_WRITTEN;
        assert_eq!(read(&file).named, []);
        file[0] = EVERY_FLAG_WRITTEN + 1;
        assert_eq!(read(&file).named, [Limit::DamagedStructure]);
        file[..2].copy_from_slice(&[0, 1]);
        assert_eq!(read(&file).named, [Limit::DamagedStructure]);
        let moved = [&[0; 8], file.as_slice()].concat();
        assert_eq!(read(&moved).named, [Limit::DamagedStructure]);
    }
}

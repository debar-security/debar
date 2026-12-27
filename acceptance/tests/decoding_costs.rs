#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

#[path = "builders/randomised_bzip2.rs"]
#[allow(dead_code, clippy::indexing_slicing)]
mod randomised_bzip2;

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use acceptance::apple_disk_image::{
    DiskImage, Holding, Partition, SECTOR, adc_run, apple_disk_image,
};
use acceptance::bzip2_files::bzip2_file;
use acceptance::xz_files::{Check, lzma2_block, xz_stream};
use acceptance::zip_archive::{Member, zip_archive};
use acceptance::{
    compile, instructions_to_measure_scan, release_binaries, run, scratch_directory, write_file,
};
use lzma_rust2::{Lzma2Options, Lzma2Writer};
use randomised_bzip2::RANDOMISED_AND_ORDINARY_BLOCKS;
use serde_json::Value;

const MOST_INSTRUCTIONS_A_UNIT_STANDS_FOR: u64 = 70;
const PAST_THE_LARGEST_FILE: usize = 101 << 20;
const KEPT: usize = 512 * SECTOR;
const LONGEST_COPY: usize = 258;
const SHORTEST_COPY: usize = 3;
const NO_MATCH: &str = "Test.Absent:0:*:6465626172206d6561737572656d656e74\n";
const SMALL_CLEAN_FILE: &[u8] = b"a small clean file of text\n";
const LITERAL: usize = 65;
const END_OF_BLOCK: usize = 256;
const COPY_OF_SHORTEST_LENGTH: usize = 257;
const COPY_OF_LONGEST_LENGTH: usize = 285;
const LAST_BLOCK_OF_LENGTHS_0_TO_2: &str =
    "10110111000001111000000000010000000000000000000000000000010000010000010000";
const LENGTH_0: &str = "00";
const LENGTH_1: &str = "01";
const LENGTH_2: &str = "10";
const CODE_OF_THE_LITERAL: &str = "10";
const CODE_OF_THE_END: &str = "11";
const COPY_FROM_ONE_BYTE_BACK: &str = "00";
const XZ_PRESET: u32 = 6;
const XZ_DICTIONARY: u32 = 1 << 20;
const XZ_DICTIONARY_PROPERTY: u8 = 16;
const X86_FILTER: u8 = 0x04;
const IA64_FILTER: u8 = 0x06;
const NO_SUCH_LZMA2_CHUNK: u8 = 0x03;
const DECODED_BEFORE_THE_CUT: usize = 60 << 10;
const FILES_CUT_SHORT: usize = 128;

struct DeflatedBits {
    bytes: Vec<u8>,
    held: u32,
    count: u32,
}

impl DeflatedBits {
    const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            held: 0,
            count: 0,
        }
    }

    fn put(&mut self, bits: &str) {
        for bit in bits.bytes() {
            self.held |= u32::from(bit - b'0') << self.count;
            self.count += 1;
            if self.count == 8 {
                self.bytes.push(u8::try_from(self.held).unwrap());
                self.held = 0;
                self.count = 0;
            }
        }
    }

    fn finished(mut self) -> Vec<u8> {
        self.put("0000000");
        self.bytes
    }
}

fn deflated_copies(symbol: usize, copies: usize) -> Vec<u8> {
    let mut bits = DeflatedBits::new();
    bits.put(LAST_BLOCK_OF_LENGTHS_0_TO_2);
    for length in 0..=COPY_OF_LONGEST_LENGTH {
        bits.put(match length {
            LITERAL | END_OF_BLOCK => LENGTH_2,
            length if length == symbol => LENGTH_1,
            _ => LENGTH_0,
        });
    }
    bits.put(LENGTH_1);
    bits.put(CODE_OF_THE_LITERAL);
    for _ in 0..copies {
        bits.put(COPY_FROM_ONE_BYTE_BACK);
    }
    bits.put(CODE_OF_THE_END);
    bits.finished()
}

fn gzip_of(deflated: &[u8], bytes: usize) -> Vec<u8> {
    let mut check = flate2::Crc::new();
    check.update(&vec![b'A'; bytes]);
    [
        [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3].as_slice(),
        deflated,
        &check.sum().to_le_bytes(),
        &check.amount().to_le_bytes(),
    ]
    .concat()
}

fn gzip_of_copies(symbol: usize, of_length: usize, about: usize) -> Vec<u8> {
    let copies = about / of_length;
    gzip_of(&deflated_copies(symbol, copies), 1 + copies * of_length)
}

fn random(bytes: usize) -> Vec<u8> {
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    (0..bytes)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            u8::try_from(state >> 56).unwrap()
        })
        .collect()
}

fn of_hex(text: &str) -> Vec<u8> {
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn image_of(how: Holding, sectors: usize, packed: Vec<u8>) -> Vec<u8> {
    let partition = Partition::named("decoded").followed_by(how, sectors, packed);
    apple_disk_image(&DiskImage::of(vec![partition.terminated()])).bytes
}

fn zlib(bytes: usize) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(&vec![0; bytes]).unwrap();
    encoder.finish().unwrap()
}

fn xz_cut_short_after_decoding(filter: u8, check: Check) -> Vec<u8> {
    let decoded = vec![0; DECODED_BEFORE_THE_CUT];
    let mut options = Lzma2Options::with_preset(XZ_PRESET);
    options.lzma_options.dict_size = XZ_DICTIONARY;
    let mut writer = Lzma2Writer::new(Vec::new(), options);
    writer.write_all(&decoded).unwrap();
    let mut data = writer.finish().unwrap();
    *data.last_mut().unwrap() = NO_SUCH_LZMA2_CHUNK;
    let block = lzma2_block(data, &decoded, check, XZ_DICTIONARY_PROPERTY, &[filter]);
    xz_stream(&[block], check)
}

fn zip_of_xz_files_cut_short(filter: u8, check: Check) -> Vec<u8> {
    let file = xz_cut_short_after_decoding(filter, check);
    let names: Vec<String> = (0..FILES_CUT_SHORT).map(|at| format!("{at}.xz")).collect();
    let members: Vec<Member> = names
        .iter()
        .map(|name| Member::stored(name, &file))
        .collect();
    zip_archive(&members)
}

fn shapes() -> Vec<(&'static str, Vec<u8>)> {
    let adc_of_shortest_copies = [vec![0x80, b'A'], [0, 0].repeat(KEPT / 3)].concat();
    let adc_of_longest_copies = [
        vec![0x80, b'A'],
        [0x7f, 0, 0].repeat(PAST_THE_LARGEST_FILE / 67),
    ]
    .concat();
    vec![
        (
            "gzip of longest copies, thrown away",
            gzip_of_copies(COPY_OF_LONGEST_LENGTH, LONGEST_COPY, PAST_THE_LARGEST_FILE),
        ),
        (
            "gzip of shortest copies",
            gzip_of_copies(COPY_OF_SHORTEST_LENGTH, SHORTEST_COPY, KEPT),
        ),
        ("bzip2 of random bytes", bzip2_file(&random(KEPT))),
        (
            "bzip2 of equal bytes in a randomised block",
            of_hex(RANDOMISED_AND_ORDINARY_BLOCKS),
        ),
        (
            "disk image of longest zlib copies, thrown away",
            image_of(Holding::Zlib, 1, zlib(PAST_THE_LARGEST_FILE)),
        ),
        (
            "disk image of longest ADC copies, thrown away",
            image_of(Holding::Adc, 1, adc_of_longest_copies),
        ),
        (
            "disk image of shortest ADC copies",
            image_of(Holding::Adc, KEPT / SECTOR, adc_of_shortest_copies),
        ),
        (
            "disk image of ADC copies and literals",
            image_of(Holding::Adc, KEPT / SECTOR, adc_run(&random(KEPT))),
        ),
        (
            "disk image of random bytes in bzip2",
            image_of(Holding::Bzip2, KEPT / SECTOR, bzip2_file(&random(KEPT))),
        ),
        (
            "xz blocks cut short behind the ia64 filter",
            zip_of_xz_files_cut_short(IA64_FILTER, Check::None),
        ),
        (
            "xz blocks cut short behind the x86 filter",
            zip_of_xz_files_cut_short(X86_FILTER, Check::None),
        ),
        (
            "xz blocks cut short behind the x86 filter with a SHA-256 check",
            zip_of_xz_files_cut_short(X86_FILTER, Check::Sha256),
        ),
    ]
}

fn work_units_to_scan(image: &Path, input: &Path) -> u64 {
    let measured = run(Command::new(&release_binaries().unwrap().debar)
        .arg("measure-scan")
        .arg("--image")
        .arg(image)
        .arg(input))
    .unwrap();
    let measured: Value = serde_json::from_slice(&measured).unwrap();
    measured.get("work_units").and_then(Value::as_u64).unwrap()
}

#[test]
fn decoding_is_charged_for_what_it_costs_whatever_the_stream_holds() {
    let directory = scratch_directory("decoding-costs").unwrap();
    let databases = directory.join("databases");
    std::fs::create_dir(&databases).unwrap();
    write_file(&databases.join("local.ndb"), NO_MATCH.as_bytes()).unwrap();
    let compiled = compile(&databases, &directory, "loose").unwrap();
    let measured = |file: &[u8]| {
        let input = directory.join("input");
        write_file(&input, file).unwrap();
        let instructions =
            instructions_to_measure_scan(&compiled.image, std::slice::from_ref(&input), &directory)
                .unwrap();
        (instructions, work_units_to_scan(&compiled.image, &input))
    };
    let (small_instructions, small_units) = measured(SMALL_CLEAN_FILE);
    let undercharged: Vec<String> = shapes()
        .into_iter()
        .filter_map(|(shape, file)| {
            let (instructions, units) = measured(&file);
            let instructions = instructions.saturating_sub(small_instructions);
            let units = units.saturating_sub(small_units);
            (instructions > units * MOST_INSTRUCTIONS_A_UNIT_STANDS_FOR)
                .then(|| format!("{shape}: {instructions} instructions for {units} units"))
        })
        .collect();
    assert_eq!(undercharged, Vec::<String>::new());
}

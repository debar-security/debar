#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../../../acceptance/tests/builders/cpio_archive.rs"]
#[allow(dead_code)]
mod cpio_archive;
#[path = "modules/scans_by_one_module.rs"]
#[allow(dead_code)]
mod scans_by_one_module;
#[path = "../../../acceptance/src/tar_archive.rs"]
#[allow(dead_code)]
mod tar_archive;

use cpio_archive::{Variant, cpio_archive};
use debar_formats::{CPIO_ARCHIVES, FormatModule, TAR_ARCHIVES};
use debar_platform::input::ObjectBytes as _;
use debar_scan::{LARGEST_OBJECT_LEFT_UNSCANNED, NotScannedRecords, Verdict};
use scans_by_one_module::{EveryObject, scanned_before};
use tar_archive::{Entry, tar_archive};

const BLOCK: usize = 512;

struct Scanned {
    objects: Vec<Vec<u8>>,
    is_named: bool,
}

fn scanned(module: &dyn FormatModule, archive: &[u8]) -> Scanned {
    let mut objects = EveryObject::default();
    let report = scanned_before(&mut objects, NotScannedRecords::Kept, module, archive, None);
    Scanned {
        objects: objects.0,
        is_named: report.verdict != Verdict::NothingFound
            || !report.limits.is_empty()
            || !report.not_scanned.is_empty(),
    }
}

fn text(name: &str, length: usize) -> Vec<u8> {
    (0u32..)
        .flat_map(|line| format!("{name}, line {line}\n").into_bytes())
        .take(length)
        .collect()
}

fn extended(type_flag: u8, name: &str, value: &str) -> Vec<u8> {
    let rest = format!(" {name}={value}\n");
    let length = (rest.len()..rest.len() + 10)
        .find(|length| length.to_string().len() + rest.len() == *length)
        .unwrap();
    Entry::of_type("PaxHeader", type_flag, format!("{length}{rest}").as_bytes()).record()
}

fn number_at(bytes: &[u8], radix: u32) -> usize {
    let text = std::str::from_utf8(bytes).unwrap();
    usize::from_str_radix(text.trim_matches(['\0', ' ']), radix).unwrap()
}

#[derive(Clone, Copy, PartialEq)]
enum SizesBelieved {
    TheHeaders,
    AFilesOwn,
    AFilesOwnAndThoseForEveryFile,
}

#[derive(Clone, Copy)]
struct ReaderOfTars {
    sizes: SizesBelieved,
    passes_over_the_data_of_links: bool,
    takes_the_data_of_hard_links: bool,
}

impl ReaderOfTars {
    fn every() -> impl Iterator<Item = Self> {
        let by_the_headers_alone = Self {
            sizes: SizesBelieved::TheHeaders,
            passes_over_the_data_of_links: false,
            takes_the_data_of_hard_links: false,
        };
        (0..8)
            .map(|choice: u8| Self {
                sizes: if choice & 1 == 0 {
                    SizesBelieved::AFilesOwn
                } else {
                    SizesBelieved::AFilesOwnAndThoseForEveryFile
                },
                passes_over_the_data_of_links: choice & 2 != 0,
                takes_the_data_of_hard_links: choice & 4 != 0,
            })
            .chain([by_the_headers_alone])
    }

    fn files_of(self, archive: &[u8]) -> Option<Vec<&[u8]>> {
        let mut files = Vec::new();
        let (mut own, mut for_all) = (None, None);
        let mut at = 0;
        while let Some(header) = archive.get(at..at + BLOCK) {
            if header.iter().all(|byte| *byte == 0) {
                return Some(files);
            }
            let sum: usize = header.iter().map(|byte| usize::from(*byte)).sum();
            let stored: usize = header[148..156].iter().map(|byte| usize::from(*byte)).sum();
            let recorded = std::str::from_utf8(&header[148..154]).ok()?;
            if usize::from_str_radix(recorded, 8).ok()? != sum - stored + 8 * 32 {
                return None;
            }
            let mut size = number_at(&header[124..136], 8);
            let data_at = at + BLOCK;
            match header[156] {
                b'x' | b'g' => {
                    let record = std::str::from_utf8(archive.get(data_at..data_at + size)?).ok()?;
                    let value = record.trim_end().split_once('=')?.1.parse().ok();
                    if header[156] == b'x' && self.sizes != SizesBelieved::TheHeaders {
                        own = value;
                    } else if header[156] == b'g'
                        && self.sizes == SizesBelieved::AFilesOwnAndThoseForEveryFile
                    {
                        for_all = value;
                    }
                }
                link @ (b'1' | b'2' | b'5') => {
                    size = own.take().or(for_all).unwrap_or(size);
                    let goes_on_with_a_header = archive
                        .get(data_at + 257..data_at + 262)
                        .is_some_and(|magic| magic == b"ustar");
                    let takes =
                        link == b'1' && self.takes_the_data_of_hard_links && !goes_on_with_a_header;
                    if takes {
                        files.push(archive.get(data_at..data_at + size)?);
                    }
                    if !takes && !self.passes_over_the_data_of_links {
                        size = 0;
                    }
                }
                _ => {
                    size = own.take().or(for_all).unwrap_or(size);
                    files.push(archive.get(data_at..data_at + size)?);
                }
            }
            at = data_at + size.next_multiple_of(BLOCK);
        }
        None
    }
}

fn tars_that_state_a_size_twice() -> Vec<(String, Vec<u8>)> {
    let hidden = Entry::file("hidden", &text("hidden", 700)).record();
    let last = [
        Entry::file("last", &text("last", 300)).record(),
        vec![0; 2 * BLOCK],
    ]
    .concat();
    let sizes = [
        0,
        1,
        BLOCK - 1,
        BLOCK,
        BLOCK + 1,
        2 * BLOCK,
        BLOCK + hidden.len(),
        3 * BLOCK + hidden.len(),
        1 << 20,
    ];
    let mut archives = Vec::new();
    for by_the_header in sizes.iter().take(8) {
        let swallowing = |type_flag: u8| {
            let data = [text("first", BLOCK), hidden.clone(), last.clone()].concat();
            [
                Entry::of_type("first", type_flag, b"")
                    .declaring(*by_the_header)
                    .header(),
                data,
            ]
            .concat()
        };
        let headers_as_data = |type_flag: u8| {
            [
                Entry::of_type("first", type_flag, b"")
                    .declaring(*by_the_header)
                    .header(),
                Entry::file("swallows", b"")
                    .declaring(BLOCK + hidden.len())
                    .header(),
                text("between", BLOCK),
                hidden.clone(),
                last.clone(),
            ]
            .concat()
        };
        for type_flag in *b"01257" {
            for (shape, archive) in [
                ("text", swallowing(type_flag)),
                ("headers", headers_as_data(type_flag)),
            ] {
                let named = format!("{} {by_the_header} {shape}", char::from(type_flag));
                archives.push((named.clone(), archive.clone()));
                for stated in sizes {
                    for (kinds, before) in [
                        ("x", vec![extended(b'x', "size", &stated.to_string())]),
                        ("g", vec![extended(b'g', "size", &stated.to_string())]),
                        (
                            "g and x",
                            vec![
                                extended(b'g', "size", "1"),
                                extended(b'x', "size", &stated.to_string()),
                            ],
                        ),
                        (
                            "x before another x",
                            vec![
                                extended(b'x', "size", "1"),
                                extended(b'x', "size", &stated.to_string()),
                            ],
                        ),
                    ] {
                        archives.push((
                            format!("{kinds} {stated} over {named}"),
                            [before.concat(), archive.clone()].concat(),
                        ));
                    }
                }
            }
        }
    }
    archives
}

#[test]
fn whichever_of_its_sizes_a_reader_follows_no_file_of_a_tar_is_left_out_unnamed() {
    let mut lost = Vec::new();
    let archives = tars_that_state_a_size_twice();
    for (what, archive) in &archives {
        let scanned = scanned(&TAR_ARCHIVES, archive);
        if scanned.is_named {
            continue;
        }
        for reader in ReaderOfTars::every() {
            for file in reader.files_of(archive).unwrap_or_default() {
                let is_worth_scanning = file.length() > LARGEST_OBJECT_LEFT_UNSCANNED;
                if is_worth_scanning && !scanned.objects.iter().any(|object| object == file) {
                    lost.push(format!("{what}: {} bytes", file.len()));
                }
            }
        }
    }
    lost.dedup();
    assert_eq!(lost, Vec::<String>::new(), "of {} archives", archives.len());
}

fn record_of(type_flag: u8, data: &[u8]) -> Vec<u8> {
    Entry::of_type("PaxHeader", type_flag, data).record()
}

fn declaring_less_than_it_holds(records: &[u8], declared: usize) -> Vec<u8> {
    let mut header = Entry::of_type("PaxHeader", b'x', records)
        .declaring(declared)
        .header();
    header.extend(records);
    header.resize(2 * BLOCK, 0);
    header
}

#[test]
fn a_file_only_another_size_leads_to_is_scanned_however_a_reader_comes_to_it() {
    let contents = text("hidden", 700);
    let size = b"12 size=100\n";
    let hidden = |type_flag: u8| Entry::of_type("hidden", type_flag, &contents).record();
    let covering = |data: Vec<u8>| {
        let data = [text("cover", BLOCK), data].concat();
        Entry::file("covers", &data).record()
    };
    let last = [
        Entry::file("last", &text("last", 300)).record(),
        vec![0; 2 * BLOCK],
    ]
    .concat();
    let own = record_of(b'x', size);
    let agreeing = extended(b'x', "size", &(BLOCK + hidden(b'0').len()).to_string());
    let long_name = record_of(b'L', b"a name\0");
    let zeros = vec![0; BLOCK];
    let mut led_to = vec![
        (
            "two blanks",
            record_of(b'x', b"13  size=100\n"),
            hidden(b'0'),
        ),
        (
            "a long length",
            record_of(b'x', format!("{:0>90} size=100\n", 101).as_bytes()),
            hidden(b'0'),
        ),
        ("a tab", record_of(b'x', b"13 \tsize=100\n"), hidden(b'0')),
        (
            "a blank before",
            record_of(b'x', b" 13 size=100\n"),
            hidden(b'0'),
        ),
        (
            "records past the size",
            declaring_less_than_it_holds(b"12 a=bcdefg\n12 size=100\n", 12),
            hidden(b'0'),
        ),
        (
            "a header of one byte",
            declaring_less_than_it_holds(size, 1),
            hidden(b'0'),
        ),
        (
            "behind zeros",
            own.clone(),
            [zeros.clone(), hidden(b'0')].concat(),
        ),
        (
            "behind rubbish",
            own.clone(),
            [text("no", BLOCK), hidden(b'0')].concat(),
        ),
        (
            "two headers that agree",
            [agreeing.clone(), agreeing.clone()].concat(),
            hidden(b'0'),
        ),
        (
            "a size, then a long name",
            [agreeing, long_name.clone()].concat(),
            hidden(b'0'),
        ),
        (
            "a size, a long name, a size",
            [own.clone(), long_name, own.clone()].concat(),
            hidden(b'0'),
        ),
        (
            "a size for every file over a folder",
            [
                extended(b'g', "size", "512"),
                Entry::of_type("folder", b'5', b"").record(),
                zeros,
            ]
            .concat(),
            hidden(b'0'),
        ),
    ];
    for type_flag in *b"AEIN7DMV" {
        led_to.push(("a type of its own", own.clone(), hidden(type_flag)));
    }
    for (what, before, data) in led_to {
        let archive = [before, covering(data), last.clone()].concat();
        let scanned = scanned(&TAR_ARCHIVES, &archive);
        assert!(scanned.objects.contains(&contents), "{what}");
    }
}

#[test]
fn a_size_stated_where_it_cannot_be_read_is_named() {
    let hidden = Entry::file("hidden", &text("hidden", 700)).record();
    let covers = Entry::file("covers", &[text("cover", BLOCK), hidden].concat()).record();
    for record in [
        format!("{:>200} size=100\n", 212),
        format!("13{:200}size=100\n", ""),
        format!("{:0>100}{:12}size=100\n", 123, ""),
        format!("200 size={:0>190}\n", 100),
        "12 size=1e2\n".to_owned(),
        "12 size=100\n12 size=101\n".to_owned(),
    ] {
        let archive = [
            record_of(b'x', record.as_bytes()),
            covers.clone(),
            vec![0; 2 * BLOCK],
        ]
        .concat();
        assert!(scanned(&TAR_ARCHIVES, &archive).is_named, "{record}");
    }
}

fn with_checksum(mut header: Vec<u8>, written: impl Fn(u32) -> Vec<u8>) -> Vec<u8> {
    header[148..156].fill(b' ');
    let sum = header[..BLOCK].iter().map(|byte| u32::from(*byte)).sum();
    let field = written(sum);
    header[148..148 + field.len()].copy_from_slice(&field);
    header
}

fn with_size_written(mut entry: Vec<u8>, size: &[u8]) -> Vec<u8> {
    entry[124..136].fill(0);
    entry[124..124 + size.len()].copy_from_slice(size);
    with_checksum(entry, |sum| format!("{sum:06o}\0 ").into_bytes())
}

fn covering(data: &[u8]) -> Vec<u8> {
    Entry::file("covers", &[&text("cover", BLOCK), data].concat()).record()
}

type Written = fn(u32) -> Vec<u8>;

#[test]
fn a_header_whose_checksum_only_some_readers_find_is_read() {
    let contents = text("hidden", 700);
    let hidden = Entry::file("hidden", &contents).record();
    let size = record_of(b'x', b"12 size=100\n");
    let ways: [(&str, Written); 5] = [
        ("after a zero", |sum| format!("\0{sum:06o}\0").into_bytes()),
        ("in base 256", |sum| {
            [&[0x80, 0, 0, 0][..], &sum.to_be_bytes()].concat()
        }),
        ("of signed bytes", |sum| {
            format!("{:06o}\0 ", sum - 256).into_bytes()
        }),
        ("before other bytes", |sum| {
            format!("{sum:06o}xx").into_bytes()
        }),
        ("in base 64", |sum| {
            let digit = |at: u32| {
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                    [usize::try_from(u64::from(sum) >> (6 * at) & 63).unwrap()]
            };
            b"-".iter()
                .copied()
                .chain((0..7).rev().map(digit))
                .collect()
        }),
    ];
    for (what, written) in ways {
        let mut header = hidden.clone();
        header[20] = 0xff;
        let header = with_checksum(header, written);
        let within = tar_scanned(&[size.clone(), covering(&header)]);
        assert!(within.objects.contains(&contents), "{what}");
    }
}

fn beside_two_files(what: &[u8]) -> Vec<u8> {
    let first = Entry::file("first", &text("first", 90)).record();
    let last = Entry::file("last", &text("last", 900)).record();
    [&first, what, &last, &vec![0; 2 * BLOCK]].concat()
}

fn entry_with(contents: &[u8], change: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
    let mut entry = Entry::file("entry", contents).record();
    change(&mut entry);
    with_checksum(entry, |sum| format!("{sum:06o}\0 ").into_bytes())
}

#[test]
fn a_header_every_reader_takes_alike_names_nothing() {
    let contents = covering(&Entry::file("within", &text("within", 700)).record());
    let entry = entry_with(&contents, |_| ());
    let checksums: [Written; 10] = [
        |sum| format!("{sum:06o}\0 ").into_bytes(),
        |sum| format!("{sum:06o} \0").into_bytes(),
        |sum| format!("{sum:07o}\0").into_bytes(),
        |sum| format!("{sum:07o} ").into_bytes(),
        |sum| format!("{sum:08o}").into_bytes(),
        |sum| format!(" {sum:06o}\0").into_bytes(),
        |sum| format!(" {sum:06o} ").into_bytes(),
        |sum| format!("{sum:7o}\0").into_bytes(),
        |sum| format!("{sum:06o}\0\0").into_bytes(),
        |sum| format!("{sum:06o}  ").into_bytes(),
    ];
    for written in checksums {
        let archive = beside_two_files(&with_checksum(entry.clone(), written));
        assert!(
            !scanned(&TAR_ARCHIVES, &archive).is_named,
            "{:?}",
            written(0o12345)
        );
    }
    let size = contents.len();
    for written in [
        format!("{size:011o}\0"),
        format!("{size:011o} "),
        format!("{size:012o}"),
        format!("{size:010o} \0"),
        format!("{size:12o}"),
        format!("{size:11o} "),
        format!("{size:11o}\0"),
        format!("\t{size:010o}\0"),
        format!("{size:010o}\0x"),
    ] {
        let archive = beside_two_files(&with_size_written(entry.clone(), written.as_bytes()));
        assert!(!scanned(&TAR_ARCHIVES, &archive).is_named, "{written:?}");
    }
    let header_only = |name: &str, type_flag: u8, size: usize| {
        Entry::of_type(name, type_flag, b"")
            .declaring(size)
            .header()
    };
    for (what, entry) in [
        ("a folder with a size", header_only("folder/", b'5', 4096)),
        ("a file named as a folder", header_only("folder/", b'0', 0)),
        ("a hard link", header_only("link", b'1', 4096)),
        ("a link", header_only("link", b'2', 9)),
        ("a folder with a prefix alone", {
            let mut folder = Entry::of_type("", b'5', b"").header();
            folder[345..352].copy_from_slice(b"folder/");
            with_checksum(folder, |sum| format!("{sum:06o}\0 ").into_bytes())
        }),
        (
            "a folder's list",
            Entry::of_type("folder/", b'D', b"Yname\0\0").record(),
        ),
        (
            "a long name cut at a slash",
            [
                record_of(b'L', b"a folder/file\0"),
                Entry::file("a folder/", &contents).record(),
            ]
            .concat(),
        ),
        (
            "a path over a name",
            [
                extended(b'x', "path", "a folder/file"),
                Entry::file("a folder/", &contents).record(),
            ]
            .concat(),
        ),
    ] {
        let archive = beside_two_files(&entry);
        assert!(!scanned(&TAR_ARCHIVES, &archive).is_named, "{what}");
    }
}

#[test]
fn a_header_readers_take_otherwise_than_the_walk_is_named() {
    let contents = covering(&Entry::file("within", &text("within", 700)).record());
    let entry = entry_with(&contents, |_| ());
    let checksums: [Written; 7] = [
        |sum| format!("+{sum:06o}\0").into_bytes(),
        |sum| format!("\t{sum:06o}\0").into_bytes(),
        |sum| format!("\n{sum:06o}\0").into_bytes(),
        |sum| format!("{sum:06o}\t\0").into_bytes(),
        |sum| format!("{sum:06o}xx").into_bytes(),
        |sum| format!("{sum:06o}\0x").into_bytes(),
        |sum| format!("{sum:06o} x").into_bytes(),
    ];
    for written in checksums {
        let archive = beside_two_files(&with_checksum(entry.clone(), written));
        assert!(
            scanned(&TAR_ARCHIVES, &archive).is_named,
            "{:?}",
            written(0o12345)
        );
    }
    let data = text("data", BLOCK);
    let next_is = |name: &str| {
        let link = Entry::of_type("link", b'1', b"").declaring(2 * BLOCK);
        [link.header(), Entry::file(name, &data).record()].concat()
    };
    let before = |metadata: Vec<u8>| [metadata, entry.clone()].concat();
    let mut otherwise = vec![
        (
            "named as a folder",
            entry_with(&contents, |entry| entry[5] = b'/'),
        ),
        (
            "a long name of a folder",
            before(record_of(b'L', b"a folder/\0")),
        ),
        (
            "a long name longer than any path",
            before(record_of(
                b'L',
                format!("{}/\0", "a/b".repeat(3000)).as_bytes(),
            )),
        ),
        (
            "a path of a folder",
            before(extended(b'x', "path", "a folder/")),
        ),
        (
            "a prefix alone",
            entry_with(&contents, |entry| {
                entry[..5].fill(0);
                entry[345..351].copy_from_slice(b"prefix");
            }),
        ),
        (
            "a link after an extended header",
            [
                extended(b'x', "mtime", "5"),
                Entry::of_type("link", b'1', b"").declaring(4096).header(),
            ]
            .concat(),
        ),
        ("a link of another mark", {
            let mut link = Entry::of_type("link", b'1', b"").declaring(4096).header();
            link[257..265].copy_from_slice(b"ustar\0\0\0");
            with_checksum(link, |sum| format!("{sum:06o}\0 ").into_bytes())
        }),
        ("a link to what may be a program", next_is("MZ")),
        ("a link to what may be a cpio", next_is("070701")),
        ("a link to what may be compressed", next_is("\x1f")),
        (
            "a link that holds data",
            Entry::of_type("link", b'1', &data).record(),
        ),
    ];
    for type_flag in *b"346V" {
        let entry = Entry::of_type("no file", type_flag, b"").declaring(700);
        otherwise.push(("no file with a size", entry.header()));
    }
    for (what, entry) in otherwise {
        let archive = beside_two_files(&entry);
        assert!(scanned(&TAR_ARCHIVES, &archive).is_named, "{what}");
    }
}

#[test]
fn what_follows_the_end_is_read_past_a_header_it_cannot_be_opened_by_and_named() {
    let first = Entry::file("first", &text("first", 90)).record();
    let contents = text("after", 700);
    let after = Entry::file("after", &contents).record();
    let end = vec![0; 2 * BLOCK];
    let mut nameless = Entry::file("", b"").header();
    nameless[300] = 1;
    let nameless = with_checksum(nameless, |sum| format!("\0{sum:06o}\0").into_bytes());
    let loosely = with_checksum(after.clone(), |sum| format!("{sum:06o}xx").into_bytes());
    let mut of_another_kind = after.clone();
    of_another_kind[..4].copy_from_slice(b"\x1f\x8b\x08\x00");
    let of_another_kind =
        with_checksum(of_another_kind, |sum| format!("{sum:06o}\0 ").into_bytes());
    let cut = Entry::file("cut", b"").declaring(1 << 30).header();
    for (what, rest) in [
        ("a nameless header", [nameless, after].concat()),
        ("a loose checksum", loosely),
        ("another kind", of_another_kind.clone()),
        (
            "another kind behind a cut entry",
            [cut, of_another_kind].concat(),
        ),
    ] {
        let archive = [&first, &end, &rest, &end].map(Vec::as_slice).concat();
        let scanned = scanned(&TAR_ARCHIVES, &archive);
        assert!(scanned.objects.contains(&contents), "{what}");
        assert!(scanned.is_named, "{what}");
    }
}

#[test]
fn a_size_oddly_written_is_named_wherever_a_reader_comes_to_it() {
    let hidden = Entry::file("hidden", &text("hidden", 700)).record();
    let size = record_of(b'x', b"12 size=100\n");
    for written in [&b"\x000000001274\0"[..], b"+AAAAAAAAAAK", b"+700"] {
        let odd = |entry: &[u8]| with_size_written(entry.to_vec(), written);
        for (what, parts) in [
            ("a file", vec![size.clone(), covering(&odd(&hidden))]),
            ("a size's own", vec![size.clone(), covering(&odd(&size))]),
            (
                "a long name's",
                vec![size.clone(), covering(&odd(&record_of(b'L', b"a name\0")))],
            ),
            (
                "a link's",
                vec![odd(&Entry::of_type("link", b'1', b"").record())],
            ),
            (
                "a label's",
                vec![odd(&Entry::of_type("label", b'V', b"").record())],
            ),
        ] {
            assert!(tar_scanned(&parts).is_named, "{what}: {written:?}");
        }
    }
}

#[test]
fn sizes_that_disagree_behind_zeros_a_file_may_hold_are_named() {
    let contents = text("hidden", 700);
    let covers = covering(
        &[
            record_of(b'x', b"12 size=100\n12 size=700\n"),
            Entry::file("hidden", &contents).record(),
        ]
        .concat(),
    );
    let archive = [
        extended(b'x', "size", &(BLOCK + covers.len()).to_string()),
        Entry::file("empty", b"").record(),
        vec![0; BLOCK],
        covers,
        vec![0; 2 * BLOCK],
    ]
    .concat();
    assert!(scanned(&TAR_ARCHIVES, &archive).is_named);
}

#[test]
fn a_size_stated_for_an_entry_cut_after_the_end_leads_to_the_file_it_gives() {
    let contents = text("hidden", 700);
    let hidden = Entry::file("hidden", &contents).record();
    let first = Entry::file("first", &text("first", 90)).record();
    for type_flag in *b"xg" {
        let covered = [text("cover", 2 * BLOCK), covering(&hidden)].concat();
        let cut = Entry::file("cut", &covered).declaring(1 << 30).header();
        let archive = [
            first.clone(),
            vec![0; 2 * BLOCK],
            extended(type_flag, "size", "1024"),
            cut,
            covered,
            vec![0; 2 * BLOCK],
        ]
        .concat();
        assert!(scanned(&TAR_ARCHIVES, &archive).objects.contains(&contents));
    }
}

#[test]
fn a_links_data_is_scanned_whole_though_it_starts_with_zeros() {
    let data = [vec![0; 2 * BLOCK], text("volume", 3 * BLOCK)].concat();
    let mut link = Entry::of_type("link", b'1', &data).record();
    link.truncate(BLOCK + data.len());
    assert!(tar_scanned(&[link]).objects.contains(&data));
}

fn tar_scanned(parts: &[Vec<u8>]) -> Scanned {
    let ended = [parts.concat(), vec![0; 2 * BLOCK]].concat();
    scanned(&TAR_ARCHIVES, &ended)
}

#[test]
fn what_a_header_passed_over_leaves_unread_is_named() {
    let size = record_of(b'x', b"12 size=100\n");
    let covering =
        |data: Vec<u8>| Entry::file("covers", &[text("cover", BLOCK), data].concat()).record();
    let file = Entry::file("file", &text("file", 700));
    let mut unreadable_size = file.header();
    unreadable_size[124..136].copy_from_slice(b"no number   ");
    let sum: usize = unreadable_size[..148]
        .iter()
        .chain(&unreadable_size[156..])
        .map(|byte| usize::from(*byte))
        .sum();
    unreadable_size[148..156].copy_from_slice(format!("{:06o}\0 ", sum + 8 * 32).as_bytes());
    let holding_records = [
        b"1547 comment=".to_vec(),
        text("note", BLOCK - 13),
        size.clone(),
        b"0123456789\n".to_vec(),
    ]
    .concat();
    for (what, parts) in [
        (
            "a size past the archive",
            vec![extended(b'x', "size", "1048576"), file.record()],
        ),
        (
            "a size for every file",
            vec![extended(b'g', "size", "512"), file.record()],
        ),
        (
            "records in other records",
            vec![
                size.clone(),
                record_of(b'x', &holding_records),
                file.record(),
            ],
        ),
        (
            "broken records",
            vec![
                size.clone(),
                covering(record_of(b'x', &text("no records", 90))),
            ],
        ),
        (
            "a sparse file",
            vec![
                size.clone(),
                covering(Entry::of_type("sparse", b'S', &text("sparse", 90)).record()),
            ],
        ),
        (
            "a size that is no number",
            vec![size.clone(), covering(unreadable_size)],
        ),
        (
            "a length cut past the declared size",
            vec![
                declaring_less_than_it_holds(
                    format!("12 a=bcdefg\n{:0>200} size=100\n", 212).as_bytes(),
                    12,
                ),
                file.record(),
            ],
        ),
    ] {
        assert!(tar_scanned(&parts).is_named, "{what}");
    }
}

#[test]
fn a_size_stated_before_a_file_is_its_own_whatever_lies_between() {
    let size = record_of(b'x', b"12 size=100\n");
    let contents = text("file", 700);
    let file = Entry::file("file", &contents).record();
    for between in [vec![], record_of(b'L', b"a name\0"), text("rubbish", BLOCK)] {
        let scanned = tar_scanned(&[size.clone(), between, file.clone()]);
        assert!(
            scanned
                .objects
                .iter()
                .any(|object| *object == contents[..100])
        );
    }
    let for_all = tar_scanned(&[extended(b'g', "size", "512"), file.clone()]);
    assert!(
        for_all
            .objects
            .iter()
            .any(|object| *object == contents[..512])
    );
    let covers = Entry::file("covers", &[text("cover", BLOCK), file].concat()).record();
    let first = Entry::file("first", &text("first", 90)).record();
    let over_the_end = tar_scanned(&[first, size, vec![0; BLOCK], covers]);
    assert!(over_the_end.objects.contains(&contents));
}

#[test]
fn old_content_after_the_end_of_an_archive_read_in_full_names_nothing() {
    let archive = [
        Entry::file("file", &text("file", 1815)).record(),
        Entry::of_type("link", b'1', b"").declaring(1815).header(),
        vec![0; 2 * BLOCK],
        Entry::file("old", &text("old", 700)).record(),
        Entry::file("cut", &text("cut", 9000)).record()[..5 * BLOCK].to_vec(),
    ]
    .concat();
    assert!(!scanned(&TAR_ARCHIVES, &archive).is_named);
}

#[test]
fn a_hard_link_that_declares_its_files_size_and_holds_nothing_names_nothing() {
    let link = |size: usize| Entry::of_type("link", b'1', b"").declaring(size).header();
    let archive = [
        Entry::file("file", &text("file", 1815)).record(),
        link(1815).repeat(9),
        Entry::file("next", &text("next", 5000)).record(),
        link(5000),
        vec![0; 2 * BLOCK],
    ]
    .concat();
    let scanned = scanned(&TAR_ARCHIVES, &archive);
    assert!(!scanned.is_named);
    assert_eq!(scanned.objects.len(), 3);
}

#[test]
fn an_archive_behind_entries_cut_after_the_end_has_its_files_scanned_as_objects() {
    let file = text("hidden", 900);
    let first = tar_archive(&[Entry::file("a", &text("a", 40))]);
    let cut = |name: &str| Entry::file(name, b"").declaring(1 << 30).header();
    let appended = tar_archive(&[Entry::file("b", &file)]);
    for between in [
        cut("cut"),
        [extended(b'x', "size", "100"), cut("cut"), text("no", BLOCK)].concat(),
        [
            cut("cut"),
            cut("cut again"),
            text("no", 3 * BLOCK),
            cut("and again"),
        ]
        .concat(),
    ] {
        let archive = [first.clone(), between, appended.clone()].concat();
        assert!(scanned(&TAR_ARCHIVES, &archive).objects.contains(&file));
    }
    let left = text("left", 2 * BLOCK);
    let archive = [first, cut("cut"), left.clone(), appended].concat();
    assert!(scanned(&TAR_ARCHIVES, &archive).objects.contains(&left));
    for variant in Variant::ALL {
        let ended = cpio_archive(variant, &[cpio_archive::Entry::file("a", &text("a", 40))]);
        let long_name = "n".repeat(30_000);
        let header = cpio_archive::Entry::file(&long_name, b"").record(variant);
        let name_at = header.windows(9).position(|bytes| bytes == [b'n'; 9]);
        let header = &header[..name_at.unwrap()];
        let appended = cpio_archive(variant, &[cpio_archive::Entry::file("b", &file)]);
        for cut in [header.to_vec(), header.repeat(3)] {
            let archive = [ended.as_slice(), &[0; BLOCK], &cut, &appended].concat();
            let scanned = scanned(&CPIO_ARCHIVES, &archive);
            assert!(scanned.objects.contains(&file), "{variant:?}");
        }
    }
}

#[test]
fn an_archive_after_other_bytes_past_the_end_has_its_files_scanned_as_objects() {
    let file = text("appended", 900);
    let rubbish = [1, 127, 128, 129, 300].map(|blocks| text("rubbish", blocks * BLOCK));
    let archive = tar_archive(&[Entry::file("a", &text("a", 40))]);
    let appended = tar_archive(&[Entry::file("b", &file), Entry::file("c", &text("c", 900))]);
    for before in &rubbish {
        let whole = [archive.as_slice(), before, &appended].concat();
        for kept in [whole.len(), whole.len() - 3 * BLOCK] {
            let scanned = scanned(&TAR_ARCHIVES, &whole[..kept]);
            assert!(scanned.objects.contains(&file), "{kept}");
            assert!(!scanned.is_named, "{kept}");
        }
    }
    for variant in Variant::ALL {
        let ended = [
            cpio_archive(variant, &[cpio_archive::Entry::file("a", &text("a", 40))]),
            vec![0; BLOCK],
        ]
        .concat();
        let appended = [
            cpio_archive::Entry::file("b", &file).record(variant),
            cpio_archive::Entry::file("c", &text("c", 900)).record(variant),
        ]
        .concat();
        for before in rubbish.iter().map(Vec::as_slice).chain([&[][..]]) {
            let whole = [ended.as_slice(), before, &appended].concat();
            for kept in [whole.len(), whole.len() - 400] {
                let scanned = scanned(&CPIO_ARCHIVES, &whole[..kept]);
                assert!(scanned.objects.contains(&file), "{variant:?} {kept}");
                assert!(!scanned.is_named, "{variant:?} {kept}");
            }
        }
    }
}

#[test]
fn a_cpio_name_that_ends_before_its_size_says_is_named_unless_zeros_fill_it() {
    let hidden = text("hidden", 60);
    for variant in Variant::ALL {
        for (after_the_zero, is_named) in [(hidden.as_slice(), true), (&[0; 60], false)] {
            let name = [b"a\0", after_the_zero].concat();
            let name = std::str::from_utf8(&name).unwrap();
            let archive = cpio_archive(variant, &[cpio_archive::Entry::file(name, &text("a", 40))]);
            let scanned = scanned(&CPIO_ARCHIVES, &archive);
            assert_eq!(scanned.is_named, is_named, "{variant:?}");
        }
    }
}

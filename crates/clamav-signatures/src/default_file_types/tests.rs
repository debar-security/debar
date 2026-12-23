#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use super::*;

const COMPOUND_FILE: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FactUsed {
    entry: usize,
    piece: usize,
    choice: usize,
}

fn the_mark_begins_at(pieces: &[&Piece], file: &[u8], at: usize) -> Option<Vec<usize>> {
    let Some((piece, rest)) = pieces.split_first() else {
        return Some(Vec::new());
    };
    let after = |choice: usize, length: usize| {
        let mut choices = the_mark_begins_at(rest, file, at.checked_add(length)?)?;
        choices.insert(0, choice);
        Some(choices)
    };
    let here = file.get(at..)?;
    let one_of = |choices: &[&[u8]]| {
        choices
            .iter()
            .enumerate()
            .filter(|(_, bytes)| here.starts_with(bytes))
            .find_map(|(choice, bytes)| after(choice, bytes.len()))
    };
    match piece {
        Piece::Bytes(bytes) => one_of(&[bytes]),
        Piece::AnyOf(choices) | Piece::EachAsAPatternOfItsOwn(choices) => one_of(choices),
        Piece::OneOf(bytes) => {
            let choice = bytes.iter().position(|byte| here.first() == Some(byte))?;
            after(choice, 1)
        }
        Piece::AnyByteWithAHighHalfOf(halves) => {
            let half = here.first()? & 0xf0;
            after(halves.iter().position(|known| *known == half)?, 1)
        }
        Piece::AnyBytes(count) => here.get(..*count).and_then(|_| after(0, *count)),
        Piece::Between { fewest, most } => (*fewest..=*most)
            .map(|length| usize::try_from(length).unwrap())
            .take_while(|length| *length <= here.len())
            .find_map(|length| after(0, length)),
        Piece::AnyDistance => (0..=here.len()).find_map(|length| after(0, length)),
    }
}

fn the_mark_is_in(placement: Placement, pieces: &[&Piece], file: &[u8]) -> Option<Vec<usize>> {
    let place = |position: u32| usize::try_from(position).unwrap();
    let starts = match placement {
        Placement::Anywhere => 0..=file.len(),
        Placement::FromStart { distance, shift } => {
            place(distance)..=place(distance) + place(shift)
        }
        Placement::BeforeEnd { distance, shift } => {
            let start = file.len().checked_sub(place(distance))?;
            start..=start + place(shift)
        }
        Placement::InExecutable { .. } => return None,
    };
    starts
        .into_iter()
        .find_map(|at| the_mark_begins_at(pieces, file, at))
}

fn choices_in(piece: &Piece) -> usize {
    match piece {
        Piece::OneOf(bytes) | Piece::AnyByteWithAHighHalfOf(bytes) => bytes.len(),
        Piece::AnyOf(choices) | Piece::EachAsAPatternOfItsOwn(choices) => choices.len(),
        Piece::Bytes(_) | Piece::AnyBytes(_) | Piece::Between { .. } | Piece::AnyDistance => 1,
    }
}

fn pieces_of(mark: &Mark) -> Vec<&Piece> {
    mark.pieces.iter().copied().flatten().collect()
}

#[derive(Default)]
struct FactsUsed {
    magics: BTreeSet<Vec<u8>>,
    marks: BTreeSet<FactUsed>,
}

impl FactsUsed {
    fn kind_by_magic(&mut self, target: MagicTarget, file: &[u8]) -> Option<ObjectKind> {
        let magics = match target {
            MagicTarget::File => TIERS_A_LATER_ONE_WINS.into_iter().flatten().collect(),
            MagicTarget::Partition => PARTITION_MAGICS.iter().collect::<Vec<_>>(),
        };
        let mut kind = None;
        for magic in magics
            .into_iter()
            .flat_map(|magics| magic_lines(target, magics))
        {
            let offset = usize::try_from(magic.offset).unwrap();
            if file
                .get(offset..)
                .is_some_and(|rest| rest.starts_with(&magic.magic))
            {
                self.magics.insert(magic.magic);
                kind = Some(magic.found);
            }
        }
        kind
    }

    fn kinds_marked_in(&mut self, file: &[u8]) -> BTreeSet<ObjectKind> {
        let mut kinds = BTreeSet::new();
        for (found, marks) in BYTES_MARKING_A_KIND_ANYWHERE {
            for mark in *marks {
                if file.windows(mark.len()).any(|bytes| bytes == *mark) {
                    self.magics.insert([b"anywhere ", *mark].concat());
                    kinds.insert(*found);
                }
            }
        }
        for (entry, mark) in MARKS.iter().enumerate() {
            if let Some(choices) = the_mark_is_in(mark.placement, &pieces_of(mark), file) {
                self.marks
                    .extend(
                        choices
                            .into_iter()
                            .enumerate()
                            .map(|(piece, choice)| FactUsed {
                                entry,
                                piece,
                                choice,
                            }),
                    );
                kinds.insert(mark.found);
            }
        }
        kinds
    }
}

fn every_fact() -> FactsUsed {
    let magics = TIERS_A_LATER_ONE_WINS
        .into_iter()
        .flatten()
        .chain(PARTITION_MAGICS)
        .flat_map(|magics| magic_lines(MagicTarget::File, magics))
        .map(|magic| magic.magic)
        .chain(
            BYTES_MARKING_A_KIND_ANYWHERE
                .iter()
                .flat_map(|(_, marks)| marks.iter())
                .map(|mark| [b"anywhere ", *mark].concat()),
        )
        .collect();
    let marks = MARKS
        .iter()
        .enumerate()
        .flat_map(|(entry, mark)| {
            pieces_of(mark)
                .into_iter()
                .enumerate()
                .flat_map(move |(piece, bytes)| {
                    (0..choices_in(bytes)).map(move |choice| FactUsed {
                        entry,
                        piece,
                        choice,
                    })
                })
        })
        .collect();
    FactsUsed { magics, marks }
}

fn file(parts: &[(usize, &[u8])], length: usize) -> Vec<u8> {
    let mut file = vec![0u8; length];
    for (at, bytes) in parts {
        let end = at + bytes.len();
        if file.len() < end {
            file.resize(end, 0);
        }
        file.get_mut(*at..end).unwrap().copy_from_slice(bytes);
    }
    file
}

fn python(number: u16) -> Vec<u8> {
    [&number.to_le_bytes(), &b"\r\n\0\0\0\0"[..]].concat()
}

#[allow(clippy::too_many_lines)]
fn files_typed_by_how_they_begin() -> Vec<(ObjectKind, Vec<Vec<u8>>)> {
    let texts = |starts: &[&[u8]]| -> Vec<Vec<u8>> {
        starts
            .iter()
            .map(|start| [start, &b" and what follows"[..]].concat())
            .collect()
    };
    vec![
        (ObjectKind::WindowsExecutable, texts(&[b"MZ"])),
        (ObjectKind::Elf, texts(&[b"\x7fELF"])),
        (
            ObjectKind::MachO,
            texts(&[
                b"\xfe\xed\xfa\xce",
                b"\xfe\xed\xfa\xcf",
                b"\xce\xfa\xed\xfe",
                b"\xcf\xfa\xed\xfe",
            ]),
        ),
        (
            ObjectKind::Zip,
            texts(&[
                b"PK\x03\x04",
                b"PK00PK\x03\x04",
                b"PK\x03\x03PK\x03\x04",
                b"PK\x07\x08PK\x03\x04",
            ]),
        ),
        (ObjectKind::Arj, texts(&[b"\x60\xea"])),
        (ObjectKind::Alz, texts(&[b"ALZ\x01"])),
        (ObjectKind::Egg, texts(&[b"EGGA"])),
        (ObjectKind::Bzip2, texts(&[b"BZh"])),
        (ObjectKind::Gzip, texts(&[b"\x1f\x8b"])),
        (ObjectKind::Xz, texts(&[b"\xfd7zXZ\0"])),
        (ObjectKind::SevenZip, texts(&[b"7z\xbc\xaf\x27\x1c"])),
        (ObjectKind::Xar, texts(&[b"xar!"])),
        (ObjectKind::Rar, texts(&[b"Rar!\x1a\x07\0", b"Rar!"])),
        (ObjectKind::MicrosoftSzdd, texts(&[b"SZDD"])),
        (ObjectKind::MicrosoftCabinet, texts(&[b"MSCF\0\0\0\0"])),
        (ObjectKind::CpioNewc, texts(&[b"070701"])),
        (ObjectKind::CpioCrc, texts(&[b"070702"])),
        (ObjectKind::CpioOdc, texts(&[b"070707"])),
        (ObjectKind::CpioOld, texts(&[b"\x71\xc7", b"\xc7\x71"])),
        (
            ObjectKind::PosixTar,
            vec![
                file(&[(0, b"name.txt"), (257, &b"ustar\0"[..])], 512),
                file(&[(0, b"name.txt"), (257, &b"ustar  \0"[..])], 512),
                b"[aliases]\nname=value\n".to_vec(),
            ],
        ),
        (
            ObjectKind::BinHex,
            texts(&[b"(This file must be converted with BinHex 4.0)"]),
        ),
        (ObjectKind::Uuencoded, texts(&[b"begin "])),
        (ObjectKind::Tnef, texts(&[b"\x78\x9f\x3e\x22"])),
        (
            ObjectKind::CryptFf,
            texts(&[b"\xb6\xb9\xac\xae\xfe\xff\xff\xff"]),
        ),
        (ObjectKind::ScriptEncoded, texts(&[b"#@~^"])),
        (ObjectKind::MicrosoftHelp, texts(&[b"ITSF"])),
        (ObjectKind::Ole2, texts(&[COMPOUND_FILE])),
        (
            ObjectKind::HangulOle2,
            vec![file(&[(0, b"\0\x10\0\0"), (4, COMPOUND_FILE)], 512)],
        ),
        (
            ObjectKind::Hangul3,
            texts(&[b"HWP Document File V3.00 \x1a\x01\x02\x03\x04\x05"]),
        ),
        (ObjectKind::Pdf, texts(&[b"%PDF-"])),
        (ObjectKind::PostScript, texts(&[b"%!PS-Adobe-"])),
        (ObjectKind::RichText, texts(&[b"{\\rt"])),
        (
            ObjectKind::OneNote,
            texts(&[b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3"]),
        ),
        (
            ObjectKind::WindowsShortcut,
            texts(&[b"\x4c\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46"]),
        ),
        (ObjectKind::Flash, texts(&[b"FWS", b"CWS", b"ZWS"])),
        (ObjectKind::Gif, texts(&[b"GIF"])),
        (ObjectKind::Jpeg, texts(&[b"\xff\xd8\xff"])),
        (ObjectKind::Png, texts(&[b"\x89PNG"])),
        (ObjectKind::Tiff, texts(&[b"II*\0", b"MM"])),
        (
            ObjectKind::Graphics,
            texts(&[b"BM", b"\0\0\0\x0cjP  \r\n\x87\n"]),
        ),
        (ObjectKind::Riff, texts(&[b"RIFF", b"RIFX"])),
        (
            ObjectKind::BinaryData,
            texts(&[b"\0\0\x01\xb3", b"\0\0\x01\xba"]),
        ),
        (
            ObjectKind::Ignored,
            texts(&[
                b".RMF",
                b"ID3",
                b"OggS",
                b"\xff\xfb\x90",
                b"SIP-HIT (SIP/H",
                b"SQLite format 3\0",
                b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7",
                b"\x37\x7f\x06\x82\0\x2d\xe2\x18",
                b"\x37\x7f\x06\x83\0\x2d\xe2\x18",
                b"SYMC\x01\0",
            ]),
        ),
        (
            ObjectKind::Mail,
            texts(&[
                b"Date: ",
                b"Delivered-To: ",
                b"Delivery-date: ",
                b"Envelope-to: ",
                b"For: ",
                b"From ",
                b"From: ",
                b"Message-ID: ",
                b"Message-Id: ",
                b"Received: ",
                b"Received-SPF: ",
                b"Return-Path: ",
                b"Return-path: ",
                b"Subject: ",
                b"To: ",
                b"X-Apparently-To: ",
                b"X-EVS",
                b"X-Envelope-From: ",
                b"X-Original-To: ",
                b"X-Real-To: ",
                b"X-Sieve: ",
                b"X-Symantec-",
                b"X-UIDL: ",
                b">From ",
                b"Hi. This is the qmail-send",
                b"v:\nReceived: ",
                b"v:\r\nReceived: ",
            ]),
        ),
        (
            ObjectKind::AiModel,
            texts(&[
                b"GGUF\x01\0\0\0",
                b"GGUF\x02\0\0\0",
                b"GGUF\x03\0\0\0",
                b"\x1c\0\0\0TFL3",
            ]),
        ),
        (
            ObjectKind::ScannerMetadata,
            texts(&[b"{\n  \"Magic\":\"CLAMJSONv0\""]),
        ),
        (
            ObjectKind::GuidPartitionTable,
            vec![file(
                &[(510, b"\x55\xaa"), (512, &b"EFI PART\0\0\x01\0"[..])],
                1024,
            )],
        ),
        (ObjectKind::PythonCompiled, files_python_compiled()),
    ]
}

fn files_python_compiled() -> Vec<Vec<u8>> {
    let releases: [(&str, &[u16]); 23] = [
        ("1.3", &[11913]),
        ("1.4", &[5892]),
        ("1.5", &[20121]),
        ("1.6", &[50428, 50429]),
        ("2.0", &[50823, 50824]),
        ("2.1", &[60202, 60203]),
        ("2.2", &[60717, 60718]),
        ("2.3", &[62011, 62012, 62021]),
        ("2.4", &[62041, 62051, 62061, 62062]),
        (
            "2.5",
            &[
                62071, 62081, 62091, 62092, 62101, 62111, 62121, 62131, 62132,
            ],
        ),
        ("2.6", &[62151, 62161, 62162]),
        ("2.7", &[62171, 62181, 62191, 62201, 62211, 62212]),
        (
            "3.0",
            &[
                3000, 3010, 3020, 3030, 3040, 3050, 3060, 3061, 3071, 3081, 3091, 3101, 3103, 3111,
                3131,
            ],
        ),
        ("3.1", &[3141, 3151]),
        ("3.2", &[3160, 3170, 3180]),
        ("3.3", &[3190, 3200, 3210, 3220, 3230]),
        ("3.4", &[3250, 3260, 3270, 3280, 3290, 3300, 3310]),
        ("3.5", &[3320, 3330, 3340, 3350, 3351]),
        (
            "3.6",
            &[
                3360, 3361, 3370, 3371, 3372, 3373, 3375, 3376, 3377, 3378, 3379,
            ],
        ),
        ("3.7, before its release", &[3390, 3391]),
        ("PyPy 2.7", &[62218]),
        ("PyPy 3.7", &[3568]),
        ("PyPy 3.8 and 3.9", &[256, 336]),
    ];
    releases
        .iter()
        .flat_map(|(_, numbers)| numbers.iter().map(|number| python(*number)))
        .chain([
            b"\x02\x09\x99\0code".to_vec(),
            b"\x03\x09\x99\0code".to_vec(),
        ])
        .collect()
}

fn mail(first: &[u8], bytes_between: usize, last: &[u8]) -> Vec<u8> {
    [
        b"a\n",
        first,
        vec![b'x'; bytes_between].as_slice(),
        b"\n",
        last,
        b"text/plain\n",
    ]
    .concat()
}

fn between(first: &[u8], bytes: usize, last: &[u8]) -> Vec<u8> {
    [first, vec![b' '; bytes].as_slice(), last].concat()
}

const ISO_DESCRIPTOR: &[u8] = b"\x01CD001";
const ISO_NEXT_DESCRIPTOR: &[u8] = b"CD001";
const SPREADSHEET_START: &[u8] = b"<?xml version=\"1.0\"";

#[allow(clippy::too_many_lines)]
fn files_typed_by_a_mark_inside_them() -> Vec<(ObjectKind, Vec<Vec<u8>>)> {
    let texts = |marks: &[&[u8]]| -> Vec<Vec<u8>> {
        marks
            .iter()
            .map(|mark| [&b"some bytes "[..], mark, b" and more"].concat())
            .collect()
    };
    let starts = |marks: &[&[u8]]| -> Vec<Vec<u8>> {
        marks
            .iter()
            .map(|mark| [mark, &b" and more"[..]].concat())
            .collect()
    };
    vec![
        (
            ObjectKind::Html,
            [
                texts(&[
                    b"<HTML>",
                    b"<Html>",
                    b"<html>",
                    b"<HEAD>",
                    b"<Head>",
                    b"<head>",
                    b"<IFRAME",
                    b"<iframe",
                    b"<IMG",
                    b"<Img",
                    b"<img",
                    b"<OBJECT",
                    b"<Object",
                    b"<object",
                    b"<SCRIPT",
                    b"<Script",
                    b"<script",
                    b"<TABLE",
                    b"<table",
                    b"<a class=x href=y>",
                    b"<A class=x HREF=y>",
                ]),
                starts(&[b"<%@ LANGUAGE = VBScript %>"]),
            ]
            .concat(),
        ),
        (
            ObjectKind::Mail,
            vec![
                mail(b"From: a@b", 0, b"MIME-Version: 1.0\nx: "),
                mail(b"from: ", 1024, b"mime-version: 1.0\nx: "),
                mail(b"From: ", 2047, b"Content-Type: "),
                mail(b"from: ", 0, b"content-type: "),
                mail(b"MIME-Version: ", 2047, b"Content-Type: "),
                mail(b"mime-version: ", 0, b"content-type: "),
                mail(b"Message-Id: ", 1023, b"Content-Type: "),
                mail(b"message-id: ", 0, b"content-type: "),
                mail(b"Received: ", 2047, b"Content-Type: "),
                mail(b"received: ", 0, b"content-type: "),
                between(b"Delivered-To:", 256, b"Received:"),
                [
                    &[b'x'; 1023][..],
                    &mail(b"From: ", 0, b"Content-Type: ")[1..],
                ]
                .concat(),
                [
                    &[b'x'; 2047][..],
                    &mail(b"Received: ", 0, b"Content-Type: ")[1..],
                ]
                .concat(),
            ],
        ),
        (
            ObjectKind::Mhtml,
            vec![
                b"MIME-Version: 1.0\nContent-Type: multipart/related\n".to_vec(),
                b"mime-version: 1.0\ncontent-type: multipart/related\n".to_vec(),
                between(b"MIME-Version: ", 1024, b"\nContent-Type: "),
                between(b"text\nMIME-Version: ", 1024, b"\nContent-Type: "),
                b"text\nmime-version: 1.0\ncontent-type: multipart/related\n".to_vec(),
            ],
        ),
        (
            ObjectKind::WindowsExecutable,
            vec![
                between(b"ahead MZ", 60, b"PE\0\0"),
                between(b"ahead MZ", 300, b"PE\0\0"),
            ],
        ),
        (ObjectKind::ZipSelfExtracting, texts(&[b"PK\x03\x04"])),
        (ObjectKind::RarSelfExtracting, texts(&[b"Rar!\x1a\x07\0"])),
        (
            ObjectKind::SevenZipSelfExtracting,
            texts(&[b"7z\xbc\xaf\x27\x1c"]),
        ),
        (ObjectKind::CabinetSelfExtracting, texts(&[b"MSCF\0\0\0\0"])),
        (
            ObjectKind::ArjSelfExtracting,
            texts(&[
                b"\x60\xea\x2b\0\x22\x0b\x01\x0b\x10\0\x02",
                b"\x60\xea\x2b\0\x22\x0b\x01\x0b\x10\x01\x02",
                b"\x60\xea\x2b\0\x22\x0b\x01\x0b\x10\x02\x02",
            ]),
        ),
        (
            ObjectKind::NullsoftInstaller,
            texts(&[b"\xef\xbe\xad\xdeNullsoftInst"]),
        ),
        (
            ObjectKind::AutoIt,
            texts(&[
                b"\xa3\x48\x4b\xbe\x98\x6c\x4a\xa9\x99\x4c\x53\x0a\x86\xd6\x48\x7dAU3!EA05",
                b"\xa3\x48\x4b\xbe\x98\x6c\x4a\xa9\x99\x4c\x53\x0a\x86\xd6\x48\x7dAU3!EA06",
            ]),
        ),
        (
            ObjectKind::InstallShieldMsi,
            vec![between(
                b"ahead InstallShield\0",
                292,
                b"\x06\0\0\0\0\0\0\x0012345678\0\0\0\0\x01",
            )],
        ),
        (ObjectKind::XmlDataPackage, texts(&[b"<xdp:xdp"])),
        (ObjectKind::Pdf, texts(&[b"%PDF-1.", b"%pdf-1."])),
        (
            ObjectKind::Ignored,
            vec![
                [&b"/RGB\nID\n"[..], &[0xff; 24]].concat(),
                [&[b' '; 128][..], b"/RGB\nID\n", &[0xff; 24]].concat(),
            ],
        ),
        (
            ObjectKind::MachOUniversal,
            starts(&[b"\xca\xfe\xba\xbe\0\0\0\x02", b"\xca\xfe\xba\xbe\0\0\0\x1f"]),
        ),
        (
            ObjectKind::JavaClass,
            starts(&[
                b"\xca\xfe\xba\xbe\0\0\0\x20",
                b"\xca\xfe\xba\xbe\0\0\0\x2d",
                b"\xca\xfe\xba\xbe\0\0\0\x3f",
            ]),
        ),
        (
            ObjectKind::PythonCompiled,
            [3394, 3413, 3425, 3439, 3495, 3531, 3571]
                .into_iter()
                .map(python)
                .collect(),
        ),
        (
            ObjectKind::Lha,
            [
                "-lh0-", "-lh1-", "-lh2-", "-lh3-", "-lh4-", "-lh5-", "-lh6-", "-lh7-", "-lhd-",
                "-lhx-", "-lz4-", "-lz5-", "-lzs-", "-pm0-",
            ]
            .into_iter()
            .map(|method| [b"\x22\x5a", method.as_bytes(), b"name"].concat())
            .collect(),
        ),
        (
            ObjectKind::SymbianInstaller,
            vec![
                file(&[(8, b"\x19\x04\0\x10")], 64),
                file(&[(20, b"\x19\x04\0\x10")], 64),
            ],
        ),
        (
            ObjectKind::Iso9660,
            vec![
                file(
                    &[(32768, ISO_DESCRIPTOR), (34817, ISO_NEXT_DESCRIPTOR)],
                    40960,
                ),
                between(b"ahead\x01CD001", 2043, ISO_NEXT_DESCRIPTOR),
                between(b"ahead\x01CD001", 2443, ISO_NEXT_DESCRIPTOR),
            ],
        ),
        (
            ObjectKind::Udf,
            vec![
                file(&[(32768, b"\0BEA01\x01"), (34816, b"\0NSR02\x01")], 40960),
                b"\0BEA01\x01".to_vec(),
            ],
        ),
        (
            ObjectKind::AppleDiskImage,
            vec![
                file(&[(4096, b"koly\0\0\0\x04\0\0\x02\0")], 4608),
                file(&[(0, b"koly\0\0\0\x04\0\0\x02\0")], 512),
            ],
        ),
        (
            ObjectKind::ApplePartitionMap,
            vec![file(&[(0, b"ER\x02\0"), (512, b"PM\0\0\0\0")], 1024)],
        ),
        (
            ObjectKind::MasterBootRecord,
            vec![file(&[(0, b"\xeb\x63\x90"), (510, b"\x55\xaa")], 512)],
        ),
        (
            ObjectKind::XmlSpreadsheet,
            vec![
                between(SPREADSHEET_START, 1024, b"<Workbook"),
                between(SPREADSHEET_START, 1024, b"<x:Workbook"),
            ],
        ),
        (
            ObjectKind::XmlWord,
            vec![
                between(SPREADSHEET_START, 1024, b"<wordDocument"),
                between(SPREADSHEET_START, 1024, b"<w:wordDocument"),
                between(SPREADSHEET_START, 1024, b"progid=\"Word.Document\"?>"),
            ],
        ),
        (
            ObjectKind::XmlHangul,
            vec![between(
                b"\xef\xbb\xbf<?xml version=\"1.0\"",
                5000,
                b"<HWPML",
            )],
        ),
        (
            ObjectKind::AiModel,
            [
                "CNTK",
                "OnnxMLTools",
                "caffe:",
                "onnx-caffe2",
                "onnx-tool",
                "onnx_tool",
                "pytorch",
                "tf2onnx",
            ]
            .into_iter()
            .map(|producer| [b"\x08\x07\x12\x07", producer.as_bytes(), b"\x1a"].concat())
            .collect(),
        ),
    ]
}

fn files_that_nearly_are(kind: ObjectKind) -> Vec<Vec<u8>> {
    match kind {
        ObjectKind::Mail => vec![
            mail(b"From: ", 1025, b"MIME-Version: 1.0\nx: "),
            mail(b"From: ", 2049, b"Content-Type: "),
            mail(b"MIME-Version: ", 2049, b"Content-Type: "),
            mail(b"Message-Id: ", 1025, b"Content-Type: "),
            mail(b"Received: ", 2049, b"Content-Type: "),
            between(b"Delivered-To:", 257, b"Received:"),
            [&[b'x'; 1025][..], b"\nFrom: a\nContent-Type: "].concat(),
            [&[b'x'; 1025][..], b"\nFrom: a\nMIME-Version: "].concat(),
            [&[b'x'; 1025][..], b"\nMessage-Id: a\nContent-Type: "].concat(),
            [&[b'x'; 1025][..], b"\nMIME-Version: a\nContent-Type: "].concat(),
            [&[b'x'; 1025][..], b"Delivered-To: a\nReceived: "].concat(),
            [&[b'x'; 2049][..], b"\nReceived: a\nContent-Type: "].concat(),
        ],
        ObjectKind::Mhtml => vec![
            between(b"MIME-Version: ", 1025, b"\nContent-Type: "),
            between(b"text\nMIME-Version: ", 1025, b"\nContent-Type: "),
            b"text MIME-Version: 1.0\nContent-Type: ".to_vec(),
        ],
        ObjectKind::WindowsExecutable => vec![
            between(b"ahead MZ", 59, b"PE\0\0"),
            between(b"ahead MZ", 301, b"PE\0\0"),
        ],
        ObjectKind::ArjSelfExtracting => vec![
            b"ahead \x60\xea\x2b\0\x22\x0b\x01\x0b\0\x02 and more".to_vec(),
            b"ahead \x60\xea\x2b\0\x22\x0b\x01\x0b\x10\x10\0\x02 and more".to_vec(),
            b"ahead \x60\xea\x2b\0\x22\x0b\x01\x0b\x10\x03\x02 and more".to_vec(),
        ],
        ObjectKind::InstallShieldMsi => [291, 293]
            .into_iter()
            .map(|distance| {
                between(
                    b"ahead InstallShield\0",
                    distance,
                    b"\x06\0\0\0\0\0\0\x0012345678\0\0\0\0\x01",
                )
            })
            .collect(),
        ObjectKind::Ignored => vec![[&[b' '; 129][..], b"/RGB\nID\n", &[0xff; 24]].concat()],
        ObjectKind::MachOUniversal => vec![b"\xca\xfe\xba\xbe\0\0\0\x20".to_vec()],
        ObjectKind::JavaClass => vec![
            b"\xca\xfe\xba\xbe\0\0\0\x1f".to_vec(),
            b"\xca\xfe\xba\xbe\0\0\0\x40".to_vec(),
        ],
        ObjectKind::Lha => vec![b"\x22-lh5-name".to_vec(), b"\x22\x5a\x01-lh5-".to_vec()],
        ObjectKind::SymbianInstaller => vec![
            file(&[(7, b"\x19\x04\0\x10")], 64),
            file(&[(21, b"\x19\x04\0\x10")], 64),
        ],
        ObjectKind::Iso9660 => vec![
            between(b"\x01CD001", 2042, ISO_NEXT_DESCRIPTOR),
            between(b"\x01CD001", 2444, ISO_NEXT_DESCRIPTOR),
        ],
        ObjectKind::Udf => vec![file(&[(32769, b"\0BEA01")], 40960)],
        ObjectKind::AppleDiskImage => vec![
            file(&[(4095, b"koly")], 4608),
            file(&[(4097, b"koly")], 4608),
        ],
        ObjectKind::ApplePartitionMap => vec![
            file(&[(0, b"ER"), (511, b"PM\0\0")], 1024),
            file(&[(0, b"ER"), (513, b"PM\0\0")], 1024),
        ],
        ObjectKind::MasterBootRecord => vec![
            file(&[(509, b"\x55\xaa")], 512),
            file(&[(511, b"\x55\xaa")], 513),
        ],
        ObjectKind::XmlSpreadsheet => vec![
            between(SPREADSHEET_START, 1025, b"<Workbook"),
            between(SPREADSHEET_START, 1025, b"<x:Workbook"),
        ],
        ObjectKind::XmlWord => vec![
            between(SPREADSHEET_START, 1025, b"<wordDocument"),
            between(SPREADSHEET_START, 1025, b"<w:wordDocument"),
            between(SPREADSHEET_START, 1025, b"progid=\"Word.Document\"?>"),
        ],
        _ => Vec::new(),
    }
}

#[test]
fn each_kind_of_file_is_recognised_and_nothing_is_listed_that_no_file_here_shows() {
    let mut used = FactsUsed::default();
    for (kind, files) in files_typed_by_how_they_begin() {
        for file in files {
            assert_eq!(
                used.kind_by_magic(MagicTarget::File, &file),
                Some(kind),
                "{}",
                file.escape_ascii()
            );
        }
    }
    for (kind, files) in files_typed_by_a_mark_inside_them() {
        for file in files {
            assert!(
                used.kinds_marked_in(&file).contains(&kind),
                "{kind:?}: {}",
                file.escape_ascii()
            );
        }
        for file in files_that_nearly_are(kind) {
            assert!(
                !FactsUsed::default().kinds_marked_in(&file).contains(&kind),
                "nearly {kind:?}: {}",
                file.escape_ascii()
            );
        }
    }
    for volume in [&b"H+\0\x04"[..], b"HX\0\x05"] {
        assert_eq!(
            used.kind_by_magic(MagicTarget::Partition, &file(&[(1024, volume)], 1536)),
            Some(ObjectKind::HfsPlusPartition)
        );
    }

    let listed = every_fact();
    let not_shown: Vec<String> = listed
        .magics
        .difference(&used.magics)
        .map(|magic| magic.escape_ascii().to_string())
        .collect();
    assert_eq!(not_shown, Vec::<String>::new());
    let not_shown: Vec<_> = listed.marks.difference(&used.marks).collect();
    assert_eq!(not_shown, Vec::<&FactUsed>::new());
}

#[test]
fn a_file_with_the_marks_of_two_kinds_is_the_kind_that_opens_it() {
    let tar_mark: (usize, &[u8]) = (257, b"ustar");
    let partition_table: (usize, &[u8]) = (512, b"EFI PART");
    let model: (usize, &[u8]) = (4, b"TFL3");
    let hangul: (usize, &[u8]) = (4, COMPOUND_FILE);
    for (parts, kind) in [
        ([(0, &b"MZ"[..]), tar_mark], ObjectKind::PosixTar),
        ([(0, b"From: "), tar_mark], ObjectKind::PosixTar),
        ([(0, b"%PDF-1"), tar_mark], ObjectKind::Pdf),
        ([(0, b"{\\rtf1"), tar_mark], ObjectKind::RichText),
        ([tar_mark, partition_table], ObjectKind::GuidPartitionTable),
        ([hangul, tar_mark], ObjectKind::HangulOle2),
        ([model, tar_mark], ObjectKind::AiModel),
        (
            [(0, b"7z\xbc\xaf\x27\x1c"), partition_table],
            ObjectKind::GuidPartitionTable,
        ),
        (
            [(0, b"MZ"), partition_table],
            ObjectKind::GuidPartitionTable,
        ),
        ([hangul, partition_table], ObjectKind::HangulOle2),
        ([(0, b"{\\rtf1"), partition_table], ObjectKind::RichText),
        ([model, partition_table], ObjectKind::AiModel),
        ([(0, b"xar!"), hangul], ObjectKind::HangulOle2),
        ([(0, b"{\\rt"), hangul], ObjectKind::RichText),
        ([(0, b"xar!"), model], ObjectKind::AiModel),
        ([(0, b"{\\rt"), model], ObjectKind::AiModel),
    ] {
        assert_eq!(
            FactsUsed::default().kind_by_magic(MagicTarget::File, &file(&parts, 1024)),
            Some(kind),
            "{parts:02x?}"
        );
    }
}

fn both_can_start_a_file(one: &MagicLine, other: &MagicLine) -> bool {
    let byte_at = |magic: &MagicLine, at: u32| {
        at.checked_sub(magic.offset)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| magic.magic.get(index).copied())
    };
    (0..1024).all(|at| match (byte_at(one, at), byte_at(other, at)) {
        (Some(one), Some(other)) => one == other,
        (Some(_), None) | (None, Some(_) | None) => true,
    })
}

#[test]
fn within_a_tier_no_file_matches_the_magics_of_two_kinds() {
    for tier in TIERS_A_LATER_ONE_WINS {
        let magics: Vec<MagicLine> = tier
            .iter()
            .flat_map(|magics| magic_lines(MagicTarget::File, magics))
            .collect();
        for one in &magics {
            for other in &magics {
                assert!(
                    one.found == other.found || !both_can_start_a_file(one, other),
                    "{one:?} and {other:?}: their order would decide, so they need two tiers"
                );
            }
        }
    }
}

#[test]
fn a_link_is_a_pattern_of_its_own_for_each_case_of_its_first_and_last_letters() {
    let link = MARKS
        .iter()
        .find(|mark| mark.found == ObjectKind::Html)
        .map(bodies_of);

    assert_eq!(
        link.unwrap_or_default(),
        [
            "3c6120*(48|68)(52|72)6566",
            "3c6120*(48|68)(52|72)4546",
            "3c4120*(48|68)(52|72)6566",
            "3c4120*(48|68)(52|72)4546",
        ]
    );
}

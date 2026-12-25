use std::io::{self, Write as _};
use std::ops::Range;

use flate2::Crc;
use lzma_rust2::filter::bcj::BcjWriter;
use lzma_rust2::filter::bcj2::{Bcj2Options, Bcj2Writer};
use lzma_rust2::{Lzma2Options, Lzma2Writer, LzmaOptions, LzmaWriter};
use ppmd_rust::Ppmd7Encoder;

const SIGNATURE: &[u8] = b"7z\xbc\xaf\x27\x1c";
const VERSION: [u8; 2] = [0, 4];
const START_HEADER_BYTES: usize = 32;
const END: u8 = 0x00;
const HEADER: u8 = 0x01;
const MAIN_STREAMS_INFO: u8 = 0x04;
const FILES_INFO: u8 = 0x05;
const PACK_INFO: u8 = 0x06;
const UNPACK_INFO: u8 = 0x07;
const SUBSTREAMS_INFO: u8 = 0x08;
const SIZE: u8 = 0x09;
const CHECK: u8 = 0x0a;
const FOLDER: u8 = 0x0b;
const CODERS_UNPACK_SIZE: u8 = 0x0c;
const UNPACK_STREAM_COUNTS: u8 = 0x0d;
const EMPTY_STREAM: u8 = 0x0e;
const EMPTY_FILE: u8 = 0x0f;
const NAME: u8 = 0x11;
const ENCODED_HEADER: u8 = 0x17;
const LZMA2_DICTIONARY_PROPERTY: u8 = 16;
const LZMA2_DICTIONARY_BYTES: u32 = 1 << 20;
const LARGE_LZMA2_DICTIONARY_PROPERTY: u8 = 22;
const LARGE_LZMA2_DICTIONARY_BYTES: u32 = 8 << 20;
const LZMA_PRESET: u32 = 6;
const COMPLEX_CODER: u8 = 0x10;
const CODER_PROPERTIES: u8 = 0x20;
const X86_BRANCHES_IN_FOUR_STREAMS: [u8; 4] = [0x03, 0x03, 0x01, 0x1b];
const FOUR_STREAM_BIND_PAIRS: [(u8, u8); 3] = [(5, 0), (4, 1), (3, 2)];
const FOUR_STREAM_PACK_STREAMS: [u8; 4] = [2, 6, 1, 0];
const PPMD_ORDER: u8 = 6;
pub const PPMD_MEMORY: u32 = 1 << 20;
const MOST_LZMA_LITERAL_CONTEXT_BITS: u32 = 8;
const MOST_LZMA_LITERAL_POSITION_BITS: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Copy,
    Lzma,
    LzmaEndingInAMarker,
    LzmaOfTheMostLiteralCoders,
    LzmaRunningPastTheFolder { repeating_the_last_byte: usize },
    Lzma2,
    Lzma2WithALargeDictionary,
    Lzma2Stored { cut_after: Option<usize> },
    Aes,
    Deflate,
    Ppmd { memory: u32 },
    PpmdOfOrder { order: u8, memory: u32 },
    PpmdDeclaringMemory { declared: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Branches {
    X86,
    Arm,
    X86InFourStreams,
    X86InFourStreamsWithADamagedRangeCodedStream(RangeCodedDamage),
    X86InFourStreamsHoldingMore(MoreInFourStreams),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoreInFourStreams {
    Calls(&'static [u8]),
    Jumps(&'static [u8]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeCodedDamage {
    Cut { kept: usize },
    DeclaredPastTheArchive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Folder {
    pub method: Method,
    pub branches: Option<Branches>,
}

impl Folder {
    #[must_use]
    pub const fn of(method: Method) -> Self {
        Self {
            method,
            branches: None,
        }
    }

    #[must_use]
    pub const fn with_branches(method: Method, branches: Branches) -> Self {
        Self {
            method,
            branches: Some(branches),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    File { contents: Vec<u8>, folder: usize },
    EmptyFile,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: Vec<u16>,
    pub kind: Kind,
}

impl Entry {
    #[must_use]
    pub fn file(name: &str, contents: &[u8], folder: usize) -> Self {
        Self {
            name: name.encode_utf16().collect(),
            kind: Kind::File {
                contents: contents.to_vec(),
                folder,
            },
        }
    }

    #[must_use]
    pub fn empty_file(name: &str) -> Self {
        Self {
            name: name.encode_utf16().collect(),
            kind: Kind::EmptyFile,
        }
    }

    #[must_use]
    pub fn directory(name: &str) -> Self {
        Self {
            name: name.encode_utf16().collect(),
            kind: Kind::Directory,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Archive {
    pub folders: Vec<Folder>,
    pub entries: Vec<Entry>,
    pub file_checks: bool,
    pub names: bool,
    pub header_folder: Option<Folder>,
    pub header_replaced: Option<Vec<u8>>,
    pub declared_unpacked: Vec<(usize, u64)>,
    pub counted_streams: Vec<(usize, usize)>,
    pub substream_sizes: bool,
    pub folder_checks: Vec<(usize, u32)>,
    pub header_declared_beyond: u64,
    pub packed_padding: Vec<(usize, usize)>,
    pub unlisted: Vec<(usize, Vec<u8>)>,
    pub after_packed: Vec<(usize, Vec<u8>)>,
    pub before_packed: Vec<u8>,
    pub beside_the_packed_header: Option<BesideThePackedHeader>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BesideThePackedHeader {
    AnotherStream(Vec<u8>),
    MoreOfItsStream(Vec<u8>),
}

impl Archive {
    #[must_use]
    pub fn new(folders: &[Folder], entries: Vec<Entry>) -> Self {
        Self {
            folders: folders.to_vec(),
            entries,
            file_checks: true,
            names: true,
            header_folder: None,
            header_replaced: None,
            declared_unpacked: Vec::new(),
            counted_streams: Vec::new(),
            substream_sizes: true,
            folder_checks: Vec::new(),
            header_declared_beyond: 0,
            packed_padding: Vec::new(),
            unlisted: Vec::new(),
            after_packed: Vec::new(),
            before_packed: Vec::new(),
            beside_the_packed_header: None,
        }
    }

    #[must_use]
    pub fn with_bytes_after_the_packed_data_of(mut self, folder: usize, bytes: &[u8]) -> Self {
        self.after_packed.push((folder, bytes.to_vec()));
        self
    }

    #[must_use]
    pub fn with_bytes_before_the_packed_data(self, bytes: &[u8]) -> Self {
        Self {
            before_packed: bytes.to_vec(),
            ..self
        }
    }

    #[must_use]
    pub fn with_an_encoded_header_beside(
        self,
        method: Method,
        beside: BesideThePackedHeader,
    ) -> Self {
        Self {
            header_folder: Some(Folder::of(method)),
            beside_the_packed_header: Some(beside),
            ..self
        }
    }

    #[must_use]
    pub fn padding_folder(mut self, folder: usize, bytes: usize) -> Self {
        self.packed_padding.push((folder, bytes));
        self
    }

    #[must_use]
    pub fn with_unlisted_bytes_after(mut self, folder: usize, bytes: &[u8]) -> Self {
        self.unlisted.push((folder, bytes.to_vec()));
        self
    }

    #[must_use]
    pub fn without_file_checks(self) -> Self {
        Self {
            file_checks: false,
            ..self
        }
    }

    #[must_use]
    pub fn without_names(self) -> Self {
        Self {
            names: false,
            ..self
        }
    }

    #[must_use]
    pub fn with_an_encoded_header(self, method: Method) -> Self {
        Self {
            header_folder: Some(Folder::of(method)),
            ..self
        }
    }

    #[must_use]
    pub fn with_an_encoded_header_in(self, folder: Folder) -> Self {
        Self {
            header_folder: Some(folder),
            ..self
        }
    }

    #[must_use]
    pub fn with_the_header(self, header: Vec<u8>) -> Self {
        Self {
            header_replaced: Some(header),
            ..self
        }
    }

    #[must_use]
    pub fn with_an_encoded_header_declaring_more(self, method: Method, beyond: u64) -> Self {
        Self {
            header_folder: Some(Folder::of(method)),
            header_declared_beyond: beyond,
            ..self
        }
    }

    #[must_use]
    pub fn checking_folder(mut self, folder: usize, check: u32) -> Self {
        self.folder_checks.push((folder, check));
        self
    }

    #[must_use]
    pub fn without_substream_sizes(self) -> Self {
        Self {
            substream_sizes: false,
            ..self
        }
    }

    #[must_use]
    pub fn counting_streams_for_folder(mut self, folder: usize, streams: usize) -> Self {
        self.counted_streams.push((folder, streams));
        self
    }

    #[must_use]
    pub fn declaring_for_folder(mut self, folder: usize, unpacked: u64) -> Self {
        self.declared_unpacked.push((folder, unpacked));
        self
    }
}

pub struct Written {
    pub bytes: Vec<u8>,
    pub packed: Vec<Range<usize>>,
    pub streams: Vec<Vec<Range<usize>>>,
    pub header: Range<usize>,
}

pub fn seven_zip_archive(archive: &Archive) -> io::Result<Written> {
    let mut folder_contents: Vec<Vec<Vec<u8>>> = vec![Vec::new(); archive.folders.len()];
    for entry in &archive.entries {
        if let Kind::File { contents, folder } = &entry.kind
            && let Some(files) = folder_contents.get_mut(*folder)
        {
            files.push(contents.clone());
        }
    }
    let mut data = archive.before_packed.clone();
    let mut packed = Vec::new();
    let mut streams = Vec::new();
    let mut coded = Vec::new();
    for (index, (folder, files)) in archive.folders.iter().zip(&folder_contents).enumerate() {
        let coded_folder = folder_as_the_archive_says(archive, index, *folder, files)?;
        let start = START_HEADER_BYTES.saturating_add(data.len());
        let mut folder_streams = Vec::new();
        for stream in &coded_folder.pack_streams {
            let stream_start = START_HEADER_BYTES.saturating_add(data.len());
            data.extend_from_slice(stream);
            folder_streams.push(stream_start..START_HEADER_BYTES.saturating_add(data.len()));
        }
        streams.push(folder_streams);
        packed.push(start..START_HEADER_BYTES.saturating_add(data.len()));
        coded.push(coded_folder);
    }
    let mut header = vec![HEADER];
    streams_info(
        &mut header,
        length(archive.before_packed.len()),
        &coded,
        &folder_contents,
        &Substreams {
            checks: archive.file_checks,
            sizes: archive.substream_sizes,
            counted: &archive.counted_streams,
            folder_checks: &archive.folder_checks,
        },
    );
    files_info(&mut header, archive);
    header.push(END);
    if let Some(replaced) = &archive.header_replaced {
        header.clone_from(replaced);
    }
    if let Some(folder) = archive.header_folder {
        let mut encoded = coded_folder(folder, &header)?;
        encoded.unpacked_length = encoded
            .unpacked_length
            .saturating_add(archive.header_declared_beyond);
        match &archive.beside_the_packed_header {
            Some(BesideThePackedHeader::AnotherStream(bytes)) => {
                encoded.pack_streams.push(bytes.clone());
            }
            Some(BesideThePackedHeader::MoreOfItsStream(bytes)) => {
                if let Some(stream) = encoded.pack_streams.last_mut() {
                    stream.extend_from_slice(bytes);
                }
            }
            None => {}
        }
        let offset = length(data.len());
        for stream in &encoded.pack_streams {
            data.extend_from_slice(stream);
        }
        header = vec![ENCODED_HEADER];
        streams_info(
            &mut header,
            offset,
            &[encoded],
            &[],
            &Substreams {
                checks: false,
                sizes: true,
                counted: &[],
                folder_checks: &[],
            },
        );
    }
    let header_at = START_HEADER_BYTES.saturating_add(data.len());
    let mut bytes = start_header(length(data.len()), &header);
    bytes.extend_from_slice(&data);
    bytes.extend_from_slice(&header);
    let header_end = bytes.len();
    Ok(Written {
        bytes,
        packed,
        streams,
        header: header_at..header_end,
    })
}

fn folder_as_the_archive_says(
    archive: &Archive,
    index: usize,
    folder: Folder,
    files: &[Vec<u8>],
) -> io::Result<CodedFolder> {
    let unlisted = archive
        .unlisted
        .iter()
        .find(|(holding, _)| *holding == index)
        .map(|(_, bytes)| bytes.as_slice());
    let mut coded = coded_folder(
        folder,
        &[files.concat().as_slice(), unlisted.unwrap_or_default()].concat(),
    )?;
    coded.unused_stream = unlisted.is_some();
    if let Some((_, declared)) = archive
        .declared_unpacked
        .iter()
        .find(|(declaring, _)| *declaring == index)
    {
        coded.unpacked_length = *declared;
        coded.unused_stream = true;
    }
    if let Some((_, padding)) = archive
        .packed_padding
        .iter()
        .find(|(padded, _)| *padded == index)
        && let Some(first) = coded.pack_streams.first_mut()
    {
        first.resize(first.len().saturating_add(*padding), 0);
    }
    if let Some((_, after)) = archive
        .after_packed
        .iter()
        .find(|(followed, _)| *followed == index)
        && let Some(last) = coded.pack_streams.last_mut()
    {
        last.extend_from_slice(after);
    }
    Ok(coded)
}

#[must_use]
pub fn start_header(next_header_offset: u64, header: &[u8]) -> Vec<u8> {
    let mut fields = next_header_offset.to_le_bytes().to_vec();
    fields.extend_from_slice(&length(header.len()).to_le_bytes());
    fields.extend_from_slice(&crc32(header).to_le_bytes());
    let mut start = SIGNATURE.to_vec();
    start.extend_from_slice(&VERSION);
    start.extend_from_slice(&crc32(&fields).to_le_bytes());
    start.extend_from_slice(&fields);
    start
}

pub fn branch_filtered(branches: Branches, unpacked: &[u8]) -> io::Result<Vec<u8>> {
    let mut writer = match branches {
        Branches::X86 => BcjWriter::new_x86(Vec::new(), 0),
        Branches::Arm => BcjWriter::new_arm(Vec::new(), 0),
        Branches::X86InFourStreams
        | Branches::X86InFourStreamsWithADamagedRangeCodedStream(_)
        | Branches::X86InFourStreamsHoldingMore(_) => {
            return Ok(unpacked.to_vec());
        }
    };
    writer.write_all(unpacked)?;
    writer.finish()
}

struct CodedFolder {
    unused_stream: bool,
    pack_streams: Vec<Vec<u8>>,
    description: Vec<u8>,
    out_streams: usize,
    unpacked_length: u64,
    four_stream_lengths: Option<[u64; 3]>,
    declared_pack_lengths: Option<Vec<u64>>,
}

fn coded_folder(folder: Folder, unpacked: &[u8]) -> io::Result<CodedFolder> {
    let filtered = match folder.branches {
        None => unpacked.to_vec(),
        Some(branches) => branch_filtered(branches, unpacked)?,
    };
    let (packed, main) = main_coded(folder.method, &filtered)?;
    let unpacked_length = length(unpacked.len());
    let Some(branches) = folder.branches else {
        return Ok(CodedFolder {
            unused_stream: false,
            pack_streams: vec![packed],
            description: [&[1u8][..], &main].concat(),
            out_streams: 1,
            unpacked_length,
            four_stream_lengths: None,
            declared_pack_lengths: None,
        });
    };
    let filter = match branches {
        Branches::X86 => coder(&[0x03, 0x03, 0x01, 0x03], &[]),
        Branches::Arm => coder(&[0x03, 0x03, 0x05, 0x01], &[]),
        Branches::X86InFourStreams => {
            return x86_branches_in_four_streams(folder.method, &filtered, &main, None, None);
        }
        Branches::X86InFourStreamsWithADamagedRangeCodedStream(damage) => {
            return x86_branches_in_four_streams(
                folder.method,
                &filtered,
                &main,
                Some(damage),
                None,
            );
        }
        Branches::X86InFourStreamsHoldingMore(more) => {
            return x86_branches_in_four_streams(folder.method, &filtered, &main, None, Some(more));
        }
    };
    let mut description = vec![2u8];
    description.extend_from_slice(&main);
    description.extend_from_slice(&filter);
    description.extend_from_slice(&[1, 0]);
    Ok(CodedFolder {
        unused_stream: false,
        pack_streams: vec![packed],
        description,
        out_streams: 2,
        unpacked_length,
        four_stream_lengths: None,
        declared_pack_lengths: None,
    })
}

fn lzma2_coded(filtered: &[u8], dictionary: u32) -> io::Result<Vec<u8>> {
    let mut options = Lzma2Options::with_preset(LZMA_PRESET);
    options.lzma_options.dict_size = dictionary;
    let mut writer = Lzma2Writer::new(Vec::new(), options);
    writer.write_all(filtered)?;
    writer.finish()
}

fn main_coded(method: Method, filtered: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    Ok(match method {
        Method::Copy => (filtered.to_vec(), coder(&[0x00], &[])),
        Method::Lzma2 => (
            lzma2_coded(filtered, LZMA2_DICTIONARY_BYTES)?,
            coder(&[0x21], &[LZMA2_DICTIONARY_PROPERTY]),
        ),
        Method::Lzma2WithALargeDictionary => (
            lzma2_coded(filtered, LARGE_LZMA2_DICTIONARY_BYTES)?,
            coder(&[0x21], &[LARGE_LZMA2_DICTIONARY_PROPERTY]),
        ),
        Method::Lzma | Method::LzmaEndingInAMarker => {
            let options = LzmaOptions::with_preset(LZMA_PRESET);
            let end_marker = method == Method::LzmaEndingInAMarker;
            let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, end_marker)?;
            let mut properties = vec![writer.props()];
            properties.extend_from_slice(&options.dict_size.to_le_bytes());
            writer.write_all(filtered)?;
            (writer.finish()?, coder(&[0x03, 0x01, 0x01], &properties))
        }
        Method::LzmaOfTheMostLiteralCoders => {
            let mut options = LzmaOptions::with_preset(LZMA_PRESET);
            options.lc = MOST_LZMA_LITERAL_CONTEXT_BITS;
            options.lp = MOST_LZMA_LITERAL_POSITION_BITS;
            let mut writer = LzmaWriter::new_no_header(Vec::new(), &options, false)?;
            let mut properties = vec![writer.props()];
            properties.extend_from_slice(&options.dict_size.to_le_bytes());
            writer.write_all(filtered)?;
            (writer.finish()?, coder(&[0x03, 0x01, 0x01], &properties))
        }
        Method::LzmaRunningPastTheFolder {
            repeating_the_last_byte,
        } => {
            let mut running_past = filtered.to_vec();
            if let Some(&last) = filtered.last() {
                running_past.resize(filtered.len().saturating_add(repeating_the_last_byte), last);
            }
            main_coded(Method::Lzma, &running_past)?
        }
        Method::Lzma2Stored { cut_after } => (
            stored_lzma2(filtered, cut_after),
            coder(&[0x21], &[LZMA2_DICTIONARY_PROPERTY]),
        ),
        Method::Aes => (
            scrambled(filtered),
            coder(&[0x06, 0xf1, 0x07, 0x01], &[0x13]),
        ),
        Method::Deflate => (scrambled(filtered), coder(&[0x04, 0x01, 0x08], &[])),
        Method::PpmdDeclaringMemory { declared } => {
            let (packed, _) = main_coded(
                Method::Ppmd {
                    memory: PPMD_MEMORY,
                },
                filtered,
            )?;
            let mut properties = vec![PPMD_ORDER];
            properties.extend_from_slice(&declared.to_le_bytes());
            (packed, coder(&[0x03, 0x04, 0x01], &properties))
        }
        Method::Ppmd { memory } => main_coded(
            Method::PpmdOfOrder {
                order: PPMD_ORDER,
                memory,
            },
            filtered,
        )?,
        Method::PpmdOfOrder { order, memory } => {
            let mut encoder =
                Ppmd7Encoder::new(Vec::new(), u32::from(order), memory).map_err(|error| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("{error:?}"))
                })?;
            encoder.write_all(filtered)?;
            let mut properties = vec![order];
            properties.extend_from_slice(&memory.to_le_bytes());
            (
                encoder.finish(false)?,
                coder(&[0x03, 0x04, 0x01], &properties),
            )
        }
    })
}

pub fn split_by_bcj2(unpacked: &[u8]) -> io::Result<[Vec<u8>; 4]> {
    let options = Bcj2Options {
        uncompressed_size: Some(length(unpacked.len())),
        ..Bcj2Options::default()
    };
    let mut writer = Bcj2Writer::new(std::array::from_fn(|_| Vec::new()), &options)?;
    writer.write_all(unpacked)?;
    writer.finish()
}

fn x86_branches_in_four_streams(
    method: Method,
    unpacked: &[u8],
    main: &[u8],
    range_coded_damage: Option<RangeCodedDamage>,
    more: Option<MoreInFourStreams>,
) -> io::Result<CodedFolder> {
    let [main_stream, mut calls, mut jumps, mut range_coded] = split_by_bcj2(unpacked)?;
    match more {
        Some(MoreInFourStreams::Calls(more)) => calls.extend_from_slice(more),
        Some(MoreInFourStreams::Jumps(more)) => jumps.extend_from_slice(more),
        None => {}
    }
    if let Some(RangeCodedDamage::Cut { kept }) = range_coded_damage {
        range_coded.truncate(kept);
    }
    let range_declared = match range_coded_damage {
        Some(RangeCodedDamage::DeclaredPastTheArchive) => Some(u64::from(u32::MAX)),
        Some(RangeCodedDamage::Cut { .. }) | None => None,
    };
    let mut description = vec![4u8];
    for _ in 0..3 {
        description.extend_from_slice(main);
    }
    description
        .push(COMPLEX_CODER | u8::try_from(X86_BRANCHES_IN_FOUR_STREAMS.len()).unwrap_or(u8::MAX));
    description.extend_from_slice(&X86_BRANCHES_IN_FOUR_STREAMS);
    description.extend_from_slice(&[4, 1]);
    for (in_stream, out_stream) in FOUR_STREAM_BIND_PAIRS {
        description.extend_from_slice(&[in_stream, out_stream]);
    }
    description.extend_from_slice(&FOUR_STREAM_PACK_STREAMS);
    let four_stream_lengths = Some([
        length(jumps.len()),
        length(calls.len()),
        length(main_stream.len()),
    ]);
    let pack_streams = vec![
        main_coded(method, &main_stream)?.0,
        range_coded,
        main_coded(whole(method), &calls)?.0,
        main_coded(whole(method), &jumps)?.0,
    ];
    let declared_pack_lengths = range_declared.map(|range| {
        pack_streams
            .iter()
            .enumerate()
            .map(|(index, stream)| {
                if index == 1 {
                    range
                } else {
                    length(stream.len())
                }
            })
            .collect()
    });
    Ok(CodedFolder {
        unused_stream: false,
        pack_streams,
        description,
        out_streams: 4,
        unpacked_length: length(unpacked.len()),
        four_stream_lengths,
        declared_pack_lengths,
    })
}

const fn whole(method: Method) -> Method {
    match method {
        Method::Lzma2Stored { .. } => Method::Lzma2Stored { cut_after: None },
        Method::Copy
        | Method::Lzma
        | Method::LzmaEndingInAMarker
        | Method::LzmaOfTheMostLiteralCoders
        | Method::LzmaRunningPastTheFolder { .. }
        | Method::Lzma2
        | Method::Lzma2WithALargeDictionary
        | Method::Aes
        | Method::Deflate
        | Method::Ppmd { .. }
        | Method::PpmdOfOrder { .. }
        | Method::PpmdDeclaringMemory { .. } => method,
    }
}

fn coder(id: &[u8], properties: &[u8]) -> Vec<u8> {
    let id_length = u8::try_from(id.len()).unwrap_or(u8::MAX);
    let mut coder = vec![if properties.is_empty() {
        id_length
    } else {
        id_length | CODER_PROPERTIES
    }];
    coder.extend_from_slice(id);
    if !properties.is_empty() {
        number(&mut coder, length(properties.len()));
        coder.extend_from_slice(properties);
    }
    coder
}

struct Substreams<'c> {
    checks: bool,
    sizes: bool,
    counted: &'c [(usize, usize)],
    folder_checks: &'c [(usize, u32)],
}

fn streams_info(
    header: &mut Vec<u8>,
    data_offset: u64,
    folders: &[CodedFolder],
    files: &[Vec<Vec<u8>>],
    substreams: &Substreams<'_>,
) {
    if folders.is_empty() {
        return;
    }
    if header.first() == Some(&HEADER) {
        header.push(MAIN_STREAMS_INFO);
    }
    header.push(PACK_INFO);
    number(header, data_offset);
    number(
        header,
        length(folders.iter().map(|folder| folder.pack_streams.len()).sum()),
    );
    header.push(SIZE);
    for folder in folders {
        match &folder.declared_pack_lengths {
            Some(declared) => declared
                .iter()
                .for_each(|declared| number(header, *declared)),
            None => folder
                .pack_streams
                .iter()
                .for_each(|stream| number(header, length(stream.len()))),
        }
    }
    header.push(END);
    header.push(UNPACK_INFO);
    header.push(FOLDER);
    number(header, length(folders.len()));
    header.push(0);
    for folder in folders {
        header.extend_from_slice(&folder.description);
    }
    header.push(CODERS_UNPACK_SIZE);
    for folder in folders {
        unpack_sizes(header, folder);
    }
    folder_checks(header, folders.len(), substreams.folder_checks);
    header.push(END);
    if !files.is_empty() {
        header.push(SUBSTREAMS_INFO);
        let streams = |index: usize, folder: &Vec<Vec<u8>>| {
            substreams
                .counted
                .iter()
                .find(|(counted, _)| *counted == index)
                .map_or_else(
                    || {
                        folder.len().saturating_add(usize::from(
                            folders.get(index).is_some_and(|coded| coded.unused_stream),
                        ))
                    },
                    |(_, streams)| *streams,
                )
        };
        if files
            .iter()
            .enumerate()
            .any(|(index, folder)| streams(index, folder) != 1)
        {
            header.push(UNPACK_STREAM_COUNTS);
            for (index, folder) in files.iter().enumerate() {
                number(header, length(streams(index, folder)));
            }
        }
        if substreams.sizes
            && files
                .iter()
                .enumerate()
                .any(|(index, folder)| streams(index, folder) > 1)
        {
            header.push(SIZE);
            for (index, folder) in files.iter().enumerate() {
                let listed = streams(index, folder).saturating_sub(1);
                for file in folder.iter().take(listed) {
                    number(header, length(file.len()));
                }
            }
        }
        if substreams.checks {
            let mut defined = Vec::new();
            let mut checks = Vec::new();
            for (index, folder) in files.iter().enumerate() {
                for file in folder {
                    defined.push(true);
                    checks.extend_from_slice(&crc32(file).to_le_bytes());
                }
                if streams(index, folder) > folder.len() {
                    defined.push(false);
                }
            }
            header.push(CHECK);
            header.push(0);
            header.extend_from_slice(&flags(&defined));
            header.extend_from_slice(&checks);
        }
        header.push(END);
    }
    header.push(END);
}

fn unpack_sizes(header: &mut Vec<u8>, folder: &CodedFolder) {
    match folder.four_stream_lengths {
        Some(inner) => {
            for inner_length in inner {
                number(header, inner_length);
            }
            number(header, folder.unpacked_length);
        }
        None => {
            for _ in 0..folder.out_streams {
                number(header, folder.unpacked_length);
            }
        }
    }
}

fn folder_checks(header: &mut Vec<u8>, folders: usize, checks: &[(usize, u32)]) {
    if checks.is_empty() {
        return;
    }
    let check_of = |index: usize| {
        checks
            .iter()
            .find(|(checked, _)| *checked == index)
            .map(|(_, check)| *check)
    };
    header.push(CHECK);
    header.push(0);
    header.extend_from_slice(&flags(
        &(0..folders)
            .map(|index| check_of(index).is_some())
            .collect::<Vec<_>>(),
    ));
    for check in (0..folders).filter_map(check_of) {
        header.extend_from_slice(&check.to_le_bytes());
    }
}

fn files_info(header: &mut Vec<u8>, archive: &Archive) {
    header.push(FILES_INFO);
    number(header, length(archive.entries.len()));
    let no_stream: Vec<bool> = archive
        .entries
        .iter()
        .map(|entry| !matches!(entry.kind, Kind::File { .. }))
        .collect();
    if no_stream.contains(&true) {
        property(header, EMPTY_STREAM, &flags(&no_stream));
        let empty_files: Vec<bool> = archive
            .entries
            .iter()
            .filter(|entry| !matches!(entry.kind, Kind::File { .. }))
            .map(|entry| entry.kind == Kind::EmptyFile)
            .collect();
        property(header, EMPTY_FILE, &flags(&empty_files));
    }
    if archive.names {
        let mut names = vec![0u8];
        for entry in &archive.entries {
            for unit in entry.name.iter().chain(std::iter::once(&0u16)) {
                names.extend_from_slice(&unit.to_le_bytes());
            }
        }
        property(header, NAME, &names);
    }
    header.push(END);
}

fn property(header: &mut Vec<u8>, id: u8, value: &[u8]) {
    header.push(id);
    number(header, length(value.len()));
    header.extend_from_slice(value);
}

fn flags(values: &[bool]) -> Vec<u8> {
    values
        .chunks(8)
        .map(|chunk| {
            chunk
                .iter()
                .enumerate()
                .filter(|(_, set)| **set)
                .fold(0u8, |byte, (bit, _)| {
                    byte | 0x80u8
                        .checked_shr(u32::try_from(bit).unwrap_or(u32::MAX))
                        .unwrap_or(0)
                })
        })
        .collect()
}

fn number(into: &mut Vec<u8>, value: u64) {
    if let Ok(small) = u8::try_from(value)
        && small < 0x80
    {
        into.push(small);
        return;
    }
    into.push(0xff);
    into.extend_from_slice(&value.to_le_bytes());
}

#[must_use]
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(bytes);
    crc.sum()
}

#[must_use]
pub fn stored_lzma2(contents: &[u8], cut_after: Option<usize>) -> Vec<u8> {
    const LARGEST_STORED_CHUNK: usize = 64 * 1024;
    const INVALID_CONTROL: u8 = 0x03;
    let kept = contents
        .get(..cut_after.unwrap_or(contents.len()))
        .unwrap_or(contents);
    let mut data = Vec::new();
    for (number, chunk) in kept.chunks(LARGEST_STORED_CHUNK).enumerate() {
        data.push(if number == 0 { 0x01 } else { 0x02 });
        data.extend_from_slice(
            &u16::try_from(chunk.len().saturating_sub(1))
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        data.extend_from_slice(chunk);
    }
    data.push(if cut_after.is_some() {
        INVALID_CONTROL
    } else {
        0x00
    });
    data
}

fn scrambled(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|byte| byte ^ 0xa5).collect()
}

fn length(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

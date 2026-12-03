use crate::seven_zip::folder::{Coder, Folder};
use crate::seven_zip::header_reader::{Flags, HeaderReader, Malformed};

const END: u64 = 0x00;
const HEADER: u64 = 0x01;
const ARCHIVE_PROPERTIES: u64 = 0x02;
const MAIN_STREAMS_INFO: u64 = 0x04;
const FILES_INFO: u64 = 0x05;
const PACK_INFO: u64 = 0x06;
const UNPACK_INFO: u64 = 0x07;
const SUBSTREAMS_INFO: u64 = 0x08;
const SIZE: u64 = 0x09;
const CHECK: u64 = 0x0a;
const FOLDER: u64 = 0x0b;
const CODERS_UNPACK_SIZE: u64 = 0x0c;
const UNPACK_STREAM_COUNTS: u64 = 0x0d;
const EMPTY_STREAM: u64 = 0x0e;
const EMPTY_FILE: u64 = 0x0f;
const NAME: u64 = 0x11;
const MODIFIED: u64 = 0x14;
const ATTRIBUTES: u64 = 0x15;
pub const ENCODED_HEADER: u64 = 0x17;
const LARGEST_PROPERTY_ID: u64 = 0x7fff_ffff;
const MOST_CODERS: u32 = 32;
const MOST_CODER_STREAMS: u32 = 32;
const FILE_RECORD_BYTES: u64 = 32;
const LARGEST_HEADER_TABLE: u64 = 1 << 30;

#[derive(Debug, Default)]
pub struct StreamsInfo {
    pub data_offset: u64,
    pub pack_sizes: Option<Vec<u64>>,
    pub folders: Vec<Folder>,
    pub unpack_streams: Option<UnpackStreams>,
}

#[derive(Debug)]
pub struct UnpackStreams {
    pub count: u32,
    pub sizes: Vec<u64>,
    pub checks: Vec<Option<u32>>,
}

impl UnpackStreams {
    pub fn size(&self, index: u32) -> u64 {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.sizes.get(index))
            .copied()
            .unwrap_or(0)
    }

    pub fn check(&self, index: u32) -> Option<u32> {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.checks.get(index))
            .copied()
            .flatten()
    }
}

#[derive(Debug, Default)]
pub struct FilesInfo {
    pub count: u32,
    pub empty_streams: Option<Vec<bool>>,
    pub empty_files: Option<Vec<bool>>,
    pub names: Option<Vec<Vec<u8>>>,
}

#[derive(Debug)]
pub struct ArchiveHeader {
    pub streams: StreamsInfo,
    pub files: FilesInfo,
}

pub enum FirstProperty {
    Header,
    EncodedHeader,
    Other,
}

pub fn first_property(reader: &mut HeaderReader<'_>) -> Result<FirstProperty, Malformed> {
    Ok(match reader.number()? {
        HEADER => FirstProperty::Header,
        ENCODED_HEADER => FirstProperty::EncodedHeader,
        _ => FirstProperty::Other,
    })
}

pub fn archive_header(reader: &mut HeaderReader<'_>) -> Result<ArchiveHeader, Malformed> {
    let mut property = reader.number()?;
    if property == ARCHIVE_PROPERTIES {
        archive_properties_skipped(reader)?;
        property = reader.number()?;
    }
    let mut streams = StreamsInfo::default();
    if property == MAIN_STREAMS_INFO {
        streams = streams_info(reader)?;
        property = reader.number()?;
    }
    if property == END {
        return Ok(ArchiveHeader {
            streams,
            files: FilesInfo::default(),
        });
    }
    if property != FILES_INFO {
        return Err(Malformed);
    }
    let files = files_info(reader)?;
    Ok(ArchiveHeader { streams, files })
}

fn archive_properties_skipped(reader: &mut HeaderReader<'_>) -> Result<(), Malformed> {
    while reader.number()? != END {
        reader.sized_data_skipped_if_present()?;
    }
    Ok(())
}

fn awaited(reader: &mut HeaderReader<'_>, wanted: u64) -> Result<(), Malformed> {
    loop {
        let property = reader.number()?;
        if property == wanted {
            return Ok(());
        }
        if property == END {
            return Err(Malformed);
        }
        reader.sized_data_skipped()?;
    }
}

pub fn streams_info(reader: &mut HeaderReader<'_>) -> Result<StreamsInfo, Malformed> {
    let mut streams = StreamsInfo::default();
    loop {
        match reader.number()? {
            END => return Ok(streams),
            PACK_INFO if streams.pack_sizes.as_ref().is_none_or(Vec::is_empty) => {
                let (offset, sizes) = pack_info(reader)?;
                streams.data_offset = offset;
                streams.pack_sizes = Some(sizes);
            }
            UNPACK_INFO if streams.folders.is_empty() => streams.folders = unpack_info(reader)?,
            SUBSTREAMS_INFO if streams.unpack_streams.as_ref().is_none_or(|s| s.count == 0) => {
                streams.unpack_streams = Some(substreams_info(reader, &mut streams.folders)?);
            }
            _ => return Err(Malformed),
        }
    }
}

fn pack_info(reader: &mut HeaderReader<'_>) -> Result<(u64, Vec<u64>), Malformed> {
    let offset = reader.number()?;
    let count = reader.count()?;
    awaited(reader, SIZE)?;
    let mut sizes = Vec::new();
    for _ in 0..count {
        sizes.push(reader.number()?);
    }
    loop {
        match reader.number()? {
            END => return Ok((offset, sizes)),
            CHECK => {
                reader.checks(count)?;
            }
            _ => reader.sized_data_skipped()?,
        }
    }
}

fn unpack_info(reader: &mut HeaderReader<'_>) -> Result<Vec<Folder>, Malformed> {
    awaited(reader, FOLDER)?;
    let count = reader.count()?;
    reader.internal()?;
    let mut folders = Vec::new();
    for _ in 0..count {
        folders.push(folder(reader)?);
    }
    awaited(reader, CODERS_UNPACK_SIZE)?;
    for folder in &mut folders {
        for _ in 0..folder.out_streams() {
            folder.unpack_sizes.push(reader.number()?);
        }
    }
    loop {
        match reader.number()? {
            END => return Ok(folders),
            CHECK => {
                let checks = reader.checks(count)?;
                for (folder, check) in folders.iter_mut().zip(checks) {
                    folder.check = check;
                }
            }
            _ => reader.sized_data_skipped()?,
        }
    }
}

fn folder(reader: &mut HeaderReader<'_>) -> Result<Folder, Malformed> {
    let coder_count = reader.count()?;
    if coder_count > MOST_CODERS {
        return Err(Malformed);
    }
    let mut coders = Vec::new();
    for _ in 0..coder_count {
        coders.push(coder(reader)?);
    }
    let in_streams: u32 = coders.iter().map(|coder| coder.in_streams).sum();
    let out_streams: u32 = coders.iter().map(|coder| coder.out_streams).sum();
    let bind_pair_count = out_streams.checked_sub(1).ok_or(Malformed)?;
    let mut bind_pairs = Vec::new();
    for _ in 0..bind_pair_count {
        bind_pairs.push((reader.count()?, reader.count()?));
    }
    let pack_stream_count = in_streams.checked_sub(bind_pair_count).ok_or(Malformed)?;
    let pack_streams = if pack_stream_count == 1 {
        let unbound = (0..in_streams)
            .find(|stream| bind_pairs.iter().all(|(bound, _)| bound != stream))
            .ok_or(Malformed)?;
        vec![unbound]
    } else {
        let mut streams = Vec::new();
        for _ in 0..pack_stream_count {
            streams.push(reader.count()?);
        }
        streams
    };
    Ok(Folder {
        coders,
        bind_pairs,
        pack_streams,
        unpack_sizes: Vec::new(),
        check: None,
        unpack_stream_count: 1,
    })
}

fn coder(reader: &mut HeaderReader<'_>) -> Result<Coder, Malformed> {
    let mut flags = reader.byte()?;
    let id = reader.bytes(u64::from(flags & 0x0f))?;
    if id.len() > 8 {
        return Err(Malformed);
    }
    let method = id.iter().fold(0u64, |method, byte| {
        method.wrapping_shl(8) | u64::from(*byte)
    });
    let (in_streams, out_streams) = if flags & 0x10 == 0 {
        (1, 1)
    } else {
        let streams = (reader.count()?, reader.count()?);
        if streams.0 > MOST_CODER_STREAMS || streams.1 > MOST_CODER_STREAMS {
            return Err(Malformed);
        }
        streams
    };
    let properties = if flags & 0x20 == 0 {
        Vec::new()
    } else {
        let size = reader.number()?;
        reader.bytes(size)?.to_vec()
    };
    while flags & 0x80 != 0 {
        flags = reader.byte()?;
        reader.skip(u64::from(flags & 0x0f))?;
        if flags & 0x10 != 0 {
            reader.count()?;
            reader.count()?;
        }
        if flags & 0x20 != 0 {
            reader.sized_data_skipped()?;
        }
    }
    Ok(Coder {
        method,
        in_streams,
        out_streams,
        properties,
    })
}

fn substreams_info(
    reader: &mut HeaderReader<'_>,
    folders: &mut [Folder],
) -> Result<UnpackStreams, Malformed> {
    for folder in folders.iter_mut() {
        folder.unpack_stream_count = 1;
    }
    let mut count = u32::try_from(folders.len()).map_err(|_| Malformed)?;
    let mut property;
    loop {
        property = reader.number()?;
        if property == UNPACK_STREAM_COUNTS {
            count = 0;
            for folder in folders.iter_mut() {
                folder.unpack_stream_count = reader.count()?;
                count = count
                    .checked_add(folder.unpack_stream_count)
                    .ok_or(Malformed)?;
            }
            continue;
        }
        if property == CHECK || property == SIZE || property == END {
            break;
        }
        reader.sized_data_skipped()?;
    }
    let mut sizes = Vec::new();
    for folder in folders.iter() {
        if folder.unpack_stream_count == 0 {
            continue;
        }
        let mut sum = 0u64;
        if property == SIZE {
            for _ in 1..folder.unpack_stream_count {
                let size = reader.number()?;
                sizes.push(size);
                sum = sum.wrapping_add(size);
            }
        }
        sizes.push(folder.unpack_size().wrapping_sub(sum));
    }
    if property == SIZE {
        property = reader.number()?;
    }
    let mut checks = Vec::new();
    loop {
        if property == CHECK {
            checks = substream_checks(reader, folders, count)?;
        } else if property == END {
            sizes.truncate(usize::try_from(count).unwrap_or(usize::MAX));
            return Ok(UnpackStreams {
                count,
                sizes,
                checks,
            });
        } else {
            reader.sized_data_skipped()?;
        }
        property = reader.number()?;
    }
}

fn substream_checks(
    reader: &mut HeaderReader<'_>,
    folders: &[Folder],
    count: u32,
) -> Result<Vec<Option<u32>>, Malformed> {
    let listed: u32 = folders
        .iter()
        .filter(|folder| folder.unpack_stream_count != 1 || folder.check.is_none())
        .map(|folder| folder.unpack_stream_count)
        .fold(0u32, u32::wrapping_add);
    let mut listed_checks = reader.checks(listed)?.into_iter();
    let capacity = usize::try_from(count).unwrap_or(usize::MAX);
    let mut checks = Vec::new();
    for folder in folders {
        if folder.unpack_stream_count == 1
            && let Some(check) = folder.check
        {
            if checks.len() < capacity {
                checks.push(Some(check));
            }
            continue;
        }
        for _ in 0..folder.unpack_stream_count {
            let Some(check) = listed_checks.next() else {
                break;
            };
            if checks.len() < capacity {
                checks.push(check);
            }
        }
    }
    Ok(checks)
}

fn files_info(reader: &mut HeaderReader<'_>) -> Result<FilesInfo, Malformed> {
    let mut files = FilesInfo {
        count: reader.count()?,
        ..FilesInfo::default()
    };
    if u64::from(files.count).saturating_mul(FILE_RECORD_BYTES) > LARGEST_HEADER_TABLE {
        return Err(Malformed);
    }
    let mut empty_stream_count = 0u32;
    loop {
        let property = reader.number()?;
        if property == END {
            return Ok(files);
        }
        let size = reader.number()?;
        if size > reader.left() {
            return Err(Malformed);
        }
        if property > LARGEST_PROPERTY_ID {
            reader.skip(size)?;
            continue;
        }
        match property {
            NAME => {
                if files.names.is_some() {
                    return Err(Malformed);
                }
                reader.internal()?;
                let names_size = size.wrapping_sub(1);
                if names_size % 2 != 0 {
                    return Err(Malformed);
                }
                files.names = Some(names(reader.bytes(names_size)?, files.count)?);
            }
            EMPTY_STREAM => {
                if files.empty_streams.is_some() {
                    return Err(Malformed);
                }
                let flags = reader.flags(files.count)?;
                empty_stream_count =
                    u32::try_from(flags.iter().filter(|flag| **flag).count()).unwrap_or(u32::MAX);
                files.empty_streams = Some(flags);
            }
            EMPTY_FILE => {
                if files.empty_files.is_some() {
                    return Err(Malformed);
                }
                files.empty_files = Some(reader.flags(empty_stream_count)?);
            }
            ATTRIBUTES => defined_values_skipped(reader, files.count, 4)?,
            MODIFIED => defined_values_skipped(reader, files.count, 8)?,
            _ => reader.skip(size)?,
        }
    }
}

fn defined_values_skipped(
    reader: &mut HeaderReader<'_>,
    count: u32,
    value_bytes: u64,
) -> Result<(), Malformed> {
    let defined = reader.flags_or_all(count)?;
    reader.internal()?;
    let defined_count = match &defined {
        Flags::All => count,
        Flags::Each(_) => defined.defined(count),
    };
    for _ in 0..defined_count {
        reader.skip(value_bytes)?;
    }
    Ok(())
}

fn names(utf16: &[u8], count: u32) -> Result<Vec<Vec<u8>>, Malformed> {
    let (whole_units, odd_byte) = utf16.as_chunks::<2>();
    if !odd_byte.is_empty() {
        return Err(Malformed);
    }
    let mut units = whole_units.iter();
    let mut names = Vec::new();
    for _ in 0..count {
        let mut name = Vec::new();
        let mut ended = false;
        for unit in units.by_ref() {
            if *unit == [0, 0] {
                ended = true;
                break;
            }
            name.push(unit[0]);
        }
        if !ended {
            return Err(Malformed);
        }
        if let Some(end) = name.iter().position(|byte| *byte == 0) {
            name.truncate(end);
        }
        names.push(name);
    }
    if units.next().is_some() {
        return Err(Malformed);
    }
    Ok(names)
}

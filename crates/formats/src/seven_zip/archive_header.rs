use debar_matching::SevenZipHeaderWork;

use crate::seven_zip::folder::{Coder, Folder, streams_left_unbound};
use crate::seven_zip::folder_on_demand::held_for_each_folder_member;
use crate::seven_zip::folders::Folders;
use crate::seven_zip::header_meter::HeaderMeter;
use crate::seven_zip::header_reader::{Bits, Checks, ChecksPassed, HeaderReader, Unread};
use crate::seven_zip::listed::Listed;
use crate::seven_zip::methods::method_of;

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
const ANTI_ITEMS: u64 = 0x10;
const NAME: u64 = 0x11;
const CREATED: u64 = 0x12;
const ACCESSED: u64 = 0x13;
const MODIFIED: u64 = 0x14;
const ATTRIBUTES: u64 = 0x15;
const START_POSITIONS: u64 = 0x18;
pub const ENCODED_HEADER: u64 = 0x17;
pub const MOST_CODERS: usize = 32;
const MOST_CODER_STREAMS: u32 = 32;
const FILE_RECORD_BYTES: u64 = 32;
const LARGEST_HEADER_TABLE: u64 = 1 << 30;
const NUMBER_HELD_BYTES: u64 = 8;
const STREAM_INDEX_HELD_BYTES: u64 = 4;
const NAME_END_HELD_BYTES: u64 = 4;
const TIME_BYTES: u64 = 8;
const POSITION_BYTES: u64 = 8;
const ATTRIBUTES_BYTES: u64 = 4;

fn held_bytes<T>() -> u64 {
    u64::try_from(size_of::<T>()).unwrap_or(u64::MAX)
}

#[derive(Debug, Default)]
struct GivenOnce(Vec<u64>);

impl GivenOnce {
    fn is_given(&mut self, property: u64, reader: &mut HeaderReader<'_>) {
        if self.0.contains(&property) {
            reader.holds_content_beside_the_list();
        } else {
            self.0.push(property);
        }
    }
}

#[derive(Debug, Default)]
pub struct StreamsInfo {
    pub data_offset: u64,
    pub bytes_of_all_packs: u64,
    pub pack_sizes: Option<Vec<u64>>,
    pub folders: Folders,
    pub unpack_streams: Option<UnpackStreams>,
}

impl StreamsInfo {
    fn held_by_folders(&self, meter: &HeaderMeter) -> Result<u64, Unread> {
        Ok(self
            .folders
            .walked(meter)?
            .map(|folder| u64::from(folder.unpack_stream_count))
            .fold(0, u64::saturating_add))
    }
}

#[derive(Debug)]
pub struct UnpackStreams {
    pub count: u32,
    pub sizes: Vec<u64>,
    pub sizes_listed: bool,
    pub checks: Checks,
}

impl UnpackStreams {
    pub fn size(&self, index: u32) -> Option<u64> {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.sizes.get(index))
            .copied()
    }

    pub fn next_check_if_of(&self, index: u32, passed: &mut ChecksPassed) -> Option<u32> {
        self.checks.next_if_of(index, passed)
    }
}

#[derive(Debug, Default)]
pub struct FilesInfo {
    pub count: u32,
    pub empty_streams: Option<Bits>,
    pub empty_files: Option<Bits>,
    pub names: Option<Names>,
}

#[derive(Debug, Default)]
pub struct Names {
    low_bytes: Vec<u8>,
    ends: Vec<u32>,
}

impl Names {
    pub fn name(&self, index: u32) -> Option<&[u8]> {
        let index = usize::try_from(index).ok()?;
        let end = usize::try_from(*self.ends.get(index)?).ok()?;
        let start = match index.checked_sub(1) {
            Some(before) => usize::try_from(*self.ends.get(before)?).ok()?,
            None => 0,
        };
        self.low_bytes.get(start..end)
    }
}

#[derive(Debug)]
pub struct ArchiveHeader {
    pub streams: StreamsInfo,
    pub files: FilesInfo,
}

pub type StreamsOfFolders = Listed<()>;

pub enum FirstProperty {
    Header,
    EncodedHeader,
    Other,
}

pub fn first_property(reader: &mut HeaderReader<'_>) -> Result<FirstProperty, Unread> {
    Ok(match reader.number()? {
        HEADER => FirstProperty::Header,
        ENCODED_HEADER => FirstProperty::EncodedHeader,
        _ => FirstProperty::Other,
    })
}

pub fn archive_header(
    reader: &mut HeaderReader<'_>,
) -> Result<(ArchiveHeader, StreamsOfFolders), Unread> {
    let mut property = reader.number()?;
    if property == ARCHIVE_PROPERTIES {
        archive_properties(reader)?;
        property = reader.number()?;
    }
    let mut streams = StreamsInfo::default();
    let mut of_folders = reader.listed(Vec::new());
    if property == MAIN_STREAMS_INFO {
        (streams, of_folders) = streams_info(reader)?;
        property = reader.number()?;
    }
    if property == END {
        let files = FilesInfo::default();
        return Ok((ArchiveHeader { streams, files }, of_folders));
    }
    if property != FILES_INFO {
        return Err(Unread::Damaged);
    }
    let files = files_info(reader)?;
    reader.taken_if_next(END)?;
    Ok((ArchiveHeader { streams, files }, of_folders))
}

fn archive_properties(reader: &mut HeaderReader<'_>) -> Result<(), Unread> {
    loop {
        match reader.number()? {
            END => return Ok(()),
            property => reader.property_of_the_archive(property)?,
        }
    }
}

fn awaited(reader: &mut HeaderReader<'_>, wanted: u64) -> Result<(), Unread> {
    loop {
        let property = reader.number()?;
        if property == wanted {
            return Ok(());
        }
        if property == END {
            return Err(Unread::Damaged);
        }
        reader.property_beside_the_list(property)?;
    }
}

pub fn streams_info(
    reader: &mut HeaderReader<'_>,
) -> Result<(StreamsInfo, StreamsOfFolders), Unread> {
    let mut streams = StreamsInfo::default();
    let mut packs: Option<PackInfo> = None;
    let mut given = GivenOnce::default();
    loop {
        let property = reader.number()?;
        if property != END {
            given.is_given(property, reader);
        }
        match property {
            END => break,
            PACK_INFO
                if packs
                    .as_ref()
                    .is_none_or(|packs| packs.sizes.still_listed().is_empty()) =>
            {
                packs = Some(pack_info(reader)?);
            }
            UNPACK_INFO if streams.folders.is_empty() => streams.folders = unpack_info(reader)?,
            SUBSTREAMS_INFO if streams.unpack_streams.as_ref().is_none_or(|s| s.count == 0) => {
                streams.unpack_streams = Some(substreams_info(reader, &mut streams.folders)?);
            }
            _ => return Err(Unread::Damaged),
        }
    }
    if let Some(packs) = packs {
        streams.take_the_packs(packs, reader.meter())?;
    }
    if streams
        .folders
        .walked(reader.meter())?
        .any(Folder::sizes_contradict)
    {
        reader.holds_content_beside_the_list();
    }
    let held =
        usize::try_from(streams.held_by_folders(reader.meter())?).map_err(|_| Unread::Damaged)?;
    let of_folders = reader.listed(vec![(); held]);
    Ok((streams, of_folders))
}

impl StreamsInfo {
    fn take_the_packs(&mut self, mut packs: PackInfo, meter: &HeaderMeter) -> Result<(), Unread> {
        self.data_offset = packs.offset;
        self.bytes_of_all_packs = packs
            .sizes
            .still_listed()
            .iter()
            .fold(0, |all, size| all.saturating_add(*size));
        let mut taken = Vec::new();
        let of_folders = self
            .folders
            .walked(meter)?
            .flat_map(|folder| &folder.pack_streams);
        for (index, _) in (0u32..).zip(of_folders) {
            let Some(size) = packs.sizes.taken() else {
                break;
            };
            taken.push(size);
            packs.digests.taken_if(|(of, _)| *of == index);
        }
        self.pack_sizes = Some(taken);
        Ok(())
    }
}

struct PackInfo {
    offset: u64,
    sizes: Listed<u64>,
    digests: Listed<(u32, u32)>,
}

fn pack_info(reader: &mut HeaderReader<'_>) -> Result<PackInfo, Unread> {
    let offset = reader.number()?;
    let count = reader.count()?;
    awaited(reader, SIZE)?;
    let mut sizes = Vec::new();
    for _ in 0..count {
        let size = reader.number()?;
        reader.hold(NUMBER_HELD_BYTES)?;
        sizes.push(size);
    }
    let mut given = GivenOnce::default();
    let mut digests = Vec::new();
    loop {
        match reader.number()? {
            END => {
                return Ok(PackInfo {
                    offset,
                    sizes: reader.listed(sizes),
                    digests: reader.listed(digests),
                });
            }
            CHECK => {
                given.is_given(CHECK, reader);
                digests = reader.checks(count)?.defined;
            }
            property => reader.property_beside_the_list(property)?,
        }
    }
}

fn unpack_info(reader: &mut HeaderReader<'_>) -> Result<Folders, Unread> {
    awaited(reader, FOLDER)?;
    let count = reader.count()?;
    reader.internal()?;
    let mut folders = Folders::default();
    for _ in 0..count {
        reader.hold(held_bytes::<Folder>())?;
        folders.list(folder(reader)?);
    }
    awaited(reader, CODERS_UNPACK_SIZE)?;
    for folder in folders.walked_to_change_them(reader.meter())? {
        for _ in 0..folder.out_streams() {
            let size = reader.number()?;
            reader.hold(NUMBER_HELD_BYTES)?;
            folder.unpack_sizes.push(size);
        }
    }
    let mut given = GivenOnce::default();
    loop {
        match reader.number()? {
            END => return Ok(folders),
            CHECK => {
                given.is_given(CHECK, reader);
                let checks = reader.checks(count)?;
                let mut passed = ChecksPassed::default();
                for (index, folder) in (0u32..).zip(folders.walked_to_change_them(reader.meter())?)
                {
                    folder.check = checks.next_if_of(index, &mut passed);
                }
            }
            property => reader.property_beside_the_list(property)?,
        }
    }
}

fn folder(reader: &mut HeaderReader<'_>) -> Result<Folder, Unread> {
    reader.meter().pay(SevenZipHeaderWork::FolderRead)?;
    let coder_count = reader.count()?;
    if !usize::try_from(coder_count).is_ok_and(|count| count <= MOST_CODERS) {
        return Err(Unread::Damaged);
    }
    let mut coders = Vec::new();
    for _ in 0..coder_count {
        reader.hold(held_bytes::<Coder>())?;
        coders.push(coder(reader)?);
    }
    let in_streams: u32 = coders.iter().map(|coder| coder.in_streams).sum();
    let out_streams: u32 = coders.iter().map(|coder| coder.out_streams).sum();
    let bind_pair_count = out_streams.checked_sub(1).ok_or(Unread::Damaged)?;
    let mut bind_pairs = Vec::new();
    for _ in 0..bind_pair_count {
        let pair = (reader.count()?, reader.count()?);
        reader.hold(held_bytes::<(u32, u32)>())?;
        bind_pairs.push(pair);
    }
    let pack_stream_count = in_streams
        .checked_sub(bind_pair_count)
        .ok_or(Unread::Damaged)?;
    let pack_streams = if pack_stream_count == 1 {
        let unbound = streams_left_unbound(in_streams, bind_pairs.iter().map(|(bound, _)| *bound))
            .next()
            .ok_or(Unread::Damaged)?;
        reader.hold(STREAM_INDEX_HELD_BYTES)?;
        vec![unbound]
    } else {
        let mut streams = Vec::new();
        for _ in 0..pack_stream_count {
            let stream = reader.count()?;
            reader.hold(STREAM_INDEX_HELD_BYTES)?;
            streams.push(stream);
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

fn coder(reader: &mut HeaderReader<'_>) -> Result<Coder, Unread> {
    reader.meter().pay(SevenZipHeaderWork::CoderRead)?;
    let mut flags = reader.byte()?;
    let id = reader.bytes(u64::from(flags & 0x0f))?;
    if id.len() > 8 {
        return Err(Unread::Damaged);
    }
    let method = id.iter().fold(0u64, |method, byte| {
        method.wrapping_shl(8) | u64::from(*byte)
    });
    let (in_streams, out_streams) = if flags & 0x10 == 0 {
        (1, 1)
    } else {
        let streams = (reader.count()?, reader.count()?);
        if streams.0 > MOST_CODER_STREAMS || streams.1 > MOST_CODER_STREAMS {
            return Err(Unread::Damaged);
        }
        streams
    };
    let properties = if flags & 0x20 == 0 {
        Vec::new()
    } else {
        let size = reader.number()?;
        reader.hold(size)?;
        reader.bytes(size)?.to_vec()
    };
    match method_of(method) {
        Some(method) => reader.holds_beside_the_list(
            properties
                .get(method.properties_bytes..)
                .unwrap_or_default(),
        ),
        None => reader.holds_content_beside_the_list(),
    }
    while flags & 0x80 != 0 {
        reader.holds_content_beside_the_list();
        flags = reader.byte()?;
        reader.bytes(u64::from(flags & 0x0f))?;
        if flags & 0x10 != 0 {
            reader.count()?;
            reader.count()?;
        }
        if flags & 0x20 != 0 {
            let size = reader.number()?;
            reader.bytes(size)?;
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
    folders: &mut Folders,
) -> Result<UnpackStreams, Unread> {
    for folder in folders.walked_to_change_them(reader.meter())? {
        folder.unpack_stream_count = 1;
    }
    let mut count = u32::try_from(folders.count()).map_err(|_| Unread::Damaged)?;
    let mut given = GivenOnce::default();
    let mut property;
    loop {
        property = reader.number()?;
        if property == UNPACK_STREAM_COUNTS {
            given.is_given(UNPACK_STREAM_COUNTS, reader);
            count = 0;
            for folder in folders.walked_to_change_them(reader.meter())? {
                folder.unpack_stream_count = reader.count()?;
                count = count
                    .checked_add(folder.unpack_stream_count)
                    .ok_or(Unread::Damaged)?;
            }
            continue;
        }
        if property == CHECK || property == SIZE || property == END {
            break;
        }
        reader.property_beside_the_list(property)?;
    }
    reader.hold(u64::from(count).saturating_mul(held_for_each_folder_member()))?;
    let mut sizes = Vec::new();
    for folder in folders.walked(reader.meter())? {
        if folder.unpack_stream_count == 0 {
            continue;
        }
        let mut sum = 0u64;
        if property == SIZE {
            for _ in 1..folder.unpack_stream_count {
                let size = reader.number()?;
                reader.hold(NUMBER_HELD_BYTES)?;
                sizes.push(size);
                sum = sum.wrapping_add(size);
            }
        }
        reader.hold(NUMBER_HELD_BYTES)?;
        sizes.push(folder.unpack_size().wrapping_sub(sum));
    }
    let sizes_listed = property == SIZE
        || folders
            .walked(reader.meter())?
            .all(|folder| folder.unpack_stream_count <= 1);
    if property == SIZE {
        property = reader.number()?;
    }
    let mut checks = Checks::default();
    loop {
        if property == CHECK {
            given.is_given(CHECK, reader);
            checks = substream_checks(reader, folders, count)?;
        } else if property == END {
            sizes.truncate(usize::try_from(count).unwrap_or(usize::MAX));
            return Ok(UnpackStreams {
                count,
                sizes,
                sizes_listed,
                checks,
            });
        } else {
            reader.property_beside_the_list(property)?;
        }
        property = reader.number()?;
    }
}

fn substream_checks(
    reader: &mut HeaderReader<'_>,
    folders: &Folders,
    count: u32,
) -> Result<Checks, Unread> {
    let listed_count: u32 = folders
        .walked(reader.meter())?
        .filter(|folder| folder.unpack_stream_count != 1 || folder.check.is_none())
        .map(|folder| folder.unpack_stream_count)
        .fold(0u32, u32::wrapping_add);
    let listed = reader.checks(listed_count)?;
    reader.meter().pay(SevenZipHeaderWork::StreamsWalked {
        streams: listed_count,
    })?;
    let mut checks = Checks::default();
    let mut stream = 0u32;
    let mut listed_index = 0u32;
    let mut passed = ChecksPassed::default();
    for folder in folders.walked(reader.meter())? {
        if folder.unpack_stream_count == 1
            && let Some(check) = folder.check
        {
            if stream < count {
                reader.hold(NUMBER_HELD_BYTES)?;
                checks.defined.push((stream, check));
                stream = stream.saturating_add(1);
            }
            continue;
        }
        let taken = folder
            .unpack_stream_count
            .min(listed_count.saturating_sub(listed_index));
        for _ in 0..taken {
            if stream < count {
                if let Some(check) = listed.next_if_of(listed_index, &mut passed) {
                    reader.hold(NUMBER_HELD_BYTES)?;
                    checks.defined.push((stream, check));
                }
                stream = stream.saturating_add(1);
            }
            listed_index = listed_index.saturating_add(1);
        }
    }
    Ok(checks)
}

fn files_info(reader: &mut HeaderReader<'_>) -> Result<FilesInfo, Unread> {
    let mut files = FilesInfo {
        count: reader.count()?,
        ..FilesInfo::default()
    };
    if u64::from(files.count).saturating_mul(FILE_RECORD_BYTES) > LARGEST_HEADER_TABLE {
        return Err(Unread::Damaged);
    }
    let mut empty_stream_count = 0u32;
    let mut given = GivenOnce::default();
    loop {
        let property = reader.number()?;
        if property == END {
            return Ok(files);
        }
        let size = reader.number()?;
        if size > reader.left() {
            return Err(Unread::Damaged);
        }
        match property {
            NAME => {
                if files.names.is_some() {
                    return Err(Unread::Damaged);
                }
                reader.internal()?;
                let names_size = size.wrapping_sub(1);
                if names_size % 2 != 0 {
                    return Err(Unread::Damaged);
                }
                let utf16 = reader.bytes(names_size)?;
                files.names = Some(names(reader, utf16, files.count)?);
            }
            EMPTY_STREAM => {
                if files.empty_streams.is_some() {
                    return Err(Unread::Damaged);
                }
                let flags = reader.flags(files.count)?;
                empty_stream_count = flags.set_count(reader.meter())?;
                files.empty_streams = Some(flags);
            }
            EMPTY_FILE => {
                if files.empty_files.is_some() {
                    return Err(Unread::Damaged);
                }
                files.empty_files = Some(reader.flags(empty_stream_count)?);
            }
            ATTRIBUTES => {
                given.is_given(property, reader);
                reader.values_of_each_file(files.count, ATTRIBUTES_BYTES)?;
            }
            MODIFIED => {
                given.is_given(property, reader);
                reader.values_of_each_file(files.count, TIME_BYTES)?;
            }
            CREATED | ACCESSED | START_POSITIONS | ANTI_ITEMS => {
                given.is_given(property, reader);
                let data = reader.bytes(size)?;
                let beyond = match property {
                    ANTI_ITEMS => reader.beyond_the_flags(data, empty_stream_count),
                    START_POSITIONS => {
                        reader.beyond_the_values_of_each_file(data, files.count, POSITION_BYTES)
                    }
                    _ => reader.beyond_the_values_of_each_file(data, files.count, TIME_BYTES),
                };
                match beyond {
                    Ok(beyond) => reader.holds_beside_the_list(beyond),
                    Err(Unread::WorkSpent) => return Err(Unread::WorkSpent),
                    Err(Unread::Damaged | Unread::BeyondTheAllowance) => {
                        reader.holds_content_beside_the_list();
                    }
                }
            }
            _ => reader.sized_property_beside_the_list(property, size)?,
        }
    }
}

fn names(reader: &mut HeaderReader<'_>, utf16: &[u8], count: u32) -> Result<Names, Unread> {
    let (mut units, odd_byte) = utf16.as_chunks::<2>();
    if !odd_byte.is_empty() {
        return Err(Unread::Damaged);
    }
    let mut names = Names::default();
    for _ in 0..count {
        let ends_at = units.iter().position(|unit| *unit == [0, 0]);
        let (name, after) = units.split_at(ends_at.unwrap_or(units.len()));
        reader.meter().pay(SevenZipHeaderWork::NameRead {
            characters: name.len(),
        })?;
        let cut_at = name.iter().position(|[low, _]| *low == 0);
        let kept = name.get(..cut_at.unwrap_or(name.len())).unwrap_or_default();
        reader.hold(u64::try_from(kept.len()).unwrap_or(u64::MAX))?;
        names.low_bytes.extend(kept.iter().map(|[low, _]| *low));
        let [_, after_the_end @ ..] = after else {
            return Err(Unread::Damaged);
        };
        units = after_the_end;
        reader.hold(NAME_END_HELD_BYTES)?;
        let end = u32::try_from(names.low_bytes.len()).map_err(|_| Unread::Damaged)?;
        names.ends.push(end);
    }
    if !units.is_empty() {
        return Err(Unread::Damaged);
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::{CODERS_UNPACK_SIZE, END, FOLDER, streams_info, unpack_info};
    use debar_matching::WorkMeter;

    use crate::seven_zip::header_meter::HeaderMeter;
    use crate::seven_zip::header_reader::{HeaderReader, Unread};

    const HELD_PER_HEADER_BYTE: u64 = 16;

    #[test]
    fn checks_of_streams_follow_the_check_of_a_folder_that_holds_one() -> Result<(), Unread> {
        const UNPACK_INFO: [u8; 3] = [0x07, 0x0b, 2];
        const TWO_COPYING_FOLDERS: [u8; 7] = [0, 1, 1, 0, 1, 1, 0];
        const SIZES_OF_THE_FOLDERS: [u8; 3] = [0x0c, 1, 2];
        const CHECK_OF_THE_FIRST_FOLDER: [u8; 8] = [0x0a, 0, 0b1000_0000, 11, 0, 0, 0, 0];
        const ONE_STREAM_AND_TWO: [u8; 4] = [0x08, 0x0d, 1, 2];
        const SIZE_OF_THE_SECOND_STREAM: [u8; 2] = [0x09, 1];
        const CHECKS_OF_THE_LAST_TWO: [u8; 12] = [0x0a, 1, 22, 0, 0, 0, 33, 0, 0, 0, 0, 0];
        let header = [
            &UNPACK_INFO[..],
            &TWO_COPYING_FOLDERS,
            &SIZES_OF_THE_FOLDERS,
            &CHECK_OF_THE_FIRST_FOLDER,
            &ONE_STREAM_AND_TWO,
            &SIZE_OF_THE_SECOND_STREAM,
            &CHECKS_OF_THE_LAST_TWO,
        ]
        .concat();

        let (streams, _) = streams_info(&mut HeaderReader::new(
            &header,
            u64::MAX,
            HeaderMeter::charging(WorkMeter::unlimited()),
        ))?;

        let checks = streams.unpack_streams.map(|streams| streams.checks.defined);
        assert_eq!(checks, Some(vec![(0, 11), (1, 22), (2, 33)]));
        Ok(())
    }

    #[test]
    fn a_header_of_many_one_byte_folders_is_held_within_its_allowance() {
        const FOLDERS: usize = 100_000;
        const COPY_CODER: [u8; 3] = [1, 1, 0];
        let mut header = vec![u8::try_from(FOLDER).unwrap_or(0), 0xff];
        header.extend_from_slice(&u64::try_from(FOLDERS).unwrap_or(0).to_le_bytes());
        header.push(0);
        for _ in 0..FOLDERS {
            header.extend_from_slice(&COPY_CODER);
        }
        header.push(u8::try_from(CODERS_UNPACK_SIZE).unwrap_or(0));
        header.extend(std::iter::repeat_n(1u8, FOLDERS));
        header.push(u8::try_from(END).unwrap_or(0));
        let allowance = u64::try_from(header.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(HELD_PER_HEADER_BYTE);

        let read = unpack_info(&mut HeaderReader::new(
            &header,
            allowance,
            HeaderMeter::charging(WorkMeter::unlimited()),
        ));

        assert_eq!(read.err(), Some(Unread::BeyondTheAllowance));
    }
}

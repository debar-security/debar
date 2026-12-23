use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, AfterTheWindow, BytesInUse};
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::seven_zip::archive_header::{FirstProperty, first_property, streams_info};
use crate::seven_zip::header_reader::{HeaderReader, Unread};
use crate::seven_zip::opening::{
    HELD_PER_HEADER_BYTE, START_HEADER_BYTES, StartHeader, next_header, start_header,
};

const ROMVAULT_MARK: [u8; 11] = *b"RomVault7Z0";
const ROMVAULT_RECORD_BYTES: u64 = 32;

pub fn bytes_in_use(
    archive: &Object<'_>,
    accounts: &Accounts,
    each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
) -> Result<BytesInUse, InputError> {
    let Some(next) = next_header(archive)? else {
        return Ok(BytesInUse::Stated);
    };
    let Some(header) = next.within(archive) else {
        return Ok(BytesInUse::Stated);
    };
    if start_header(archive)? == StartHeader::Fails && !next.check_holds_over(archive, header)? {
        return Ok(BytesInUse::Stated);
    }
    let packed_header = match packed_header(archive, header, accounts)? {
        HeaderPacked::As(window) => window,
        HeaderPacked::WithoutRoom => return Ok(BytesInUse::NotLearnedForWantOfRoom),
    };
    let start = packed_header.offset.min(header.offset);
    let after = packed_header.end().max(START_HEADER_BYTES);
    let end = start_of_a_romvault_record_before(archive, header)?.unwrap_or(header.offset);
    for (from, to) in [(START_HEADER_BYTES, start.min(end)), (after, end)] {
        let in_use = ObjectWindow {
            offset: from,
            length: to.saturating_sub(from),
        };
        if in_use.length > 0 && each(in_use) == AfterTheWindow::Stop {
            break;
        }
    }
    Ok(BytesInUse::Stated)
}

fn start_of_a_romvault_record_before(
    archive: &Object<'_>,
    header: ObjectWindow,
) -> Result<Option<u64>, InputError> {
    let mut mark = [0u8; ROMVAULT_MARK.len()];
    let Some(start) = header
        .offset
        .checked_sub(ROMVAULT_RECORD_BYTES)
        .filter(|start| *start >= START_HEADER_BYTES)
    else {
        return Ok(None);
    };
    archive.read_at(start, &mut mark)?;
    Ok((mark == ROMVAULT_MARK).then_some(start))
}

enum HeaderPacked {
    As(ObjectWindow),
    WithoutRoom,
}

fn packed_header(
    archive: &Object<'_>,
    header: ObjectWindow,
    accounts: &Accounts,
) -> Result<HeaderPacked, InputError> {
    let nowhere = HeaderPacked::As(ObjectWindow {
        offset: header.offset,
        length: 0,
    });
    let mut first = [0u8; 1];
    if header.length == 0 {
        return Ok(nowhere);
    }
    archive.read_at(header.offset, &mut first)?;
    let names_another = matches!(
        first_property(&mut HeaderReader::new(&first, 0)),
        Ok(FirstProperty::EncodedHeader)
    );
    if !names_another {
        return Ok(nowhere);
    }
    let parsed = header.length.saturating_mul(HELD_PER_HEADER_BYTE);
    let Some(room) = accounts
        .memory()
        .room_for(header.length.saturating_add(parsed))
    else {
        return Ok(HeaderPacked::WithoutRoom);
    };
    let mut bytes = vec![0u8; usize::try_from(header.length).unwrap_or(0)];
    archive.read_at(header.offset, &mut bytes)?;
    archive.charge_decoded(bytes.len())?;
    let mut reader = HeaderReader::new(&bytes, parsed);
    let streams = first_property(&mut reader).and_then(|_| streams_info(&mut reader));
    drop(room);
    Ok(match streams {
        Ok(streams) => HeaderPacked::As(ObjectWindow {
            offset: START_HEADER_BYTES.saturating_add(streams.data_offset),
            length: streams
                .pack_sizes
                .unwrap_or_default()
                .into_iter()
                .fold(0, u64::saturating_add),
        }),
        Err(Unread::Damaged) => nowhere,
        Err(Unread::BeyondTheAllowance) => HeaderPacked::WithoutRoom,
    })
}

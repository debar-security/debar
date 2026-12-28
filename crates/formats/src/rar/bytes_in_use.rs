use debar_matching::ByteWork;
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AfterTheWindow, BytesInUse};
use crate::held_bytes::BoundedMemory;
use crate::module::ObjectWindow;
use crate::object::Object;
use crate::rar::blocks::block_at;
use crate::rar::headers::{
    Block, BlockKind, CommentInAHeader, Content, EntryKind, FileHeader, Format, MainHeader,
    OldStyleComment, Read, RecoveryData,
};
use crate::rar::marker::{Opening, Search, archive_opening, search};
use crate::rar::present::bytes_present;
use crate::rar::rar5_headers::{CopyOfAHeader, copy_of_a_header_at};
use crate::rar::what_a_mark_opens::opens_nothing;
use crate::unix_path::names_a_path;

const UNITS_FOR_A_BLOCK: u64 = 128;
const COPIED_BYTES_COMPARED_AT_ONCE: u64 = 4096;
const RECOVERY_PIECE_MARK: &[u8] = b"{RB}";
const RECOVERY_PIECE_LENGTH_AT: usize = 12;
const RECOVERY_PIECE_START: u64 = 16;

type Each<'e> = &'e mut dyn FnMut(ObjectWindow) -> AfterTheWindow;

pub fn bytes_in_use(archive: &Object<'_>, each: Each<'_>) -> Result<BytesInUse, InputError> {
    told_to(archive, each).map(|_| BytesInUse::Stated)
}

pub fn end_of_an_archive(archive: &Object<'_>, _: &BoundedMemory) -> Result<Vec<u64>, InputError> {
    told_to(archive, &mut |_| AfterTheWindow::GoOn).map(|end| end.into_iter().collect())
}

fn told_to(archive: &Object<'_>, each: Each<'_>) -> Result<Option<u64>, InputError> {
    let opening = match search(archive)? {
        Search::Opened(opening) => opening,
        Search::PastTheReferenceSearch(marker) => archive_opening(archive, marker)?,
    };
    let Opening::Archive { format, blocks_at } = opening else {
        return Ok(None);
    };
    if opens_nothing(archive, format, blocks_at)? {
        return Ok(None);
    }
    let mut at = blocks_at;
    loop {
        archive.work().charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
        let block = match block_at(format, archive, at, at == blocks_at)? {
            Read::Block(block) if block.next_at > at => block,
            Read::EndOfFile => return Ok(None),
            Read::Block(_) | Read::Refused(_) => {
                each(within(archive, at, archive.length()));
                return Ok(None);
            }
        };
        if content_of(&block, at, format, archive, each)? == AfterTheWindow::Stop {
            return Ok(None);
        }
        if is_the_last_read(&block.kind) {
            return Ok(matches!(block.kind, BlockKind::End).then_some(block.next_at));
        }
        at = block.next_at;
    }
}

const fn is_the_last_read(kind: &BlockKind) -> bool {
    match kind {
        BlockKind::End | BlockKind::HeadersEncrypted => true,
        BlockKind::Main(main) => main.headers_encrypted,
        BlockKind::File(_)
        | BlockKind::Comment(_)
        | BlockKind::ServiceData(_)
        | BlockKind::HeaderCopies
        | BlockKind::RecoveryData(_)
        | BlockKind::Other => false,
    }
}

fn content_of(
    block: &Block,
    block_at: u64,
    format: Format,
    archive: &Object<'_>,
    each: Each<'_>,
) -> Result<AfterTheWindow, InputError> {
    let data = within(
        archive,
        block.data_at,
        block.next_at.saturating_sub(block.data_at),
    );
    let in_its_header = match &block.kind {
        BlockKind::Main(MainHeader {
            old_style_comment: Some(OldStyleComment::Readable(comment)),
            ..
        }) => Some((comment.data.at, comment.data.packed_size)),
        BlockKind::File(file) => file
            .comment_in_its_header
            .as_deref()
            .map(|found| match *found {
                CommentInAHeader::Readable { comment, ends_at } => {
                    (comment.data.at, ends_at.saturating_sub(comment.data.at))
                }
                CommentInAHeader::Unread(window) => (window.offset, window.length),
            }),
        BlockKind::Main(_)
        | BlockKind::HeadersEncrypted
        | BlockKind::Comment(_)
        | BlockKind::ServiceData(_)
        | BlockKind::HeaderCopies
        | BlockKind::RecoveryData(_)
        | BlockKind::Other
        | BlockKind::End => None,
    };
    if let Some((offset, length)) = in_its_header
        && each(within(archive, offset, length)) == AfterTheWindow::Stop
    {
        return Ok(AfterTheWindow::Stop);
    }
    let of_the_archive_itself = match &block.kind {
        BlockKind::File(file) => {
            format == Format::Rar4 && is_a_stored_link(file) && names_a_path(archive, data)?
        }
        BlockKind::HeaderCopies => {
            format == Format::Rar5 && copies_headers_only(archive, block_at, data)?
        }
        BlockKind::RecoveryData(recovery) => is_recovery_data(archive, *recovery, data)?,
        BlockKind::Main(_)
        | BlockKind::HeadersEncrypted
        | BlockKind::Comment(_)
        | BlockKind::ServiceData(_)
        | BlockKind::Other
        | BlockKind::End => false,
    };
    Ok(if of_the_archive_itself || data.length == 0 {
        AfterTheWindow::GoOn
    } else {
        each(data)
    })
}

fn within(archive: &Object<'_>, offset: u64, length: u64) -> ObjectWindow {
    ObjectWindow {
        offset,
        length: length.min(archive.length().saturating_sub(offset)),
    }
}

fn is_a_stored_link(file: &FileHeader) -> bool {
    file.entry == EntryKind::Link && file.data.content == Content::Stored
}

fn copies_headers_only(
    archive: &Object<'_>,
    block_at: u64,
    data: ObjectWindow,
) -> Result<bool, InputError> {
    let mut at = data.offset;
    while at < data.end() {
        archive.work().charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
        let Some(copy) = copy_of_a_header_at(archive, at)? else {
            return Ok(false);
        };
        if copy.next_at <= at || copy.next_at > data.end() || !is_true(&copy, archive, block_at)? {
            return Ok(false);
        }
        at = copy.next_at;
    }
    Ok(true)
}

fn is_true(copy: &CopyOfAHeader, archive: &Object<'_>, block_at: u64) -> Result<bool, InputError> {
    let Some(original_at) = block_at.checked_sub(copy.back_from_the_copies) else {
        return Ok(false);
    };
    archive
        .work()
        .charge_bytes_within_the_budget(ByteWork::Digested, copy.header.length)?;
    let mut compared = 0u64;
    while compared < copy.header.length {
        let taken = copy
            .header
            .length
            .saturating_sub(compared)
            .min(COPIED_BYTES_COMPARED_AT_ONCE);
        let copied = bytes_present(archive, copy.header.offset.saturating_add(compared), taken)?;
        let original = bytes_present(archive, original_at.saturating_add(compared), taken)?;
        if copied != original {
            return Ok(false);
        }
        compared = compared.saturating_add(taken);
    }
    Ok(true)
}

fn is_recovery_data(
    archive: &Object<'_>,
    recovery: RecoveryData,
    data: ObjectWindow,
) -> Result<bool, InputError> {
    match recovery {
        RecoveryData::CountedInItsHeader { length } => Ok(data.length == length),
        RecoveryData::InMarkedPieces => is_whole_recovery_pieces(archive, data),
    }
}

fn is_whole_recovery_pieces(archive: &Object<'_>, data: ObjectWindow) -> Result<bool, InputError> {
    let mut at = data.offset;
    while at < data.end() {
        archive.work().charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
        let start = bytes_present(archive, at, RECOVERY_PIECE_START)?;
        let length = start
            .get(RECOVERY_PIECE_LENGTH_AT..)
            .and_then(|length| length.first_chunk::<4>())
            .map(|length| u64::from(u32::from_le_bytes(*length)))
            .filter(|length| {
                start.starts_with(RECOVERY_PIECE_MARK) && *length > RECOVERY_PIECE_START
            });
        let Some(length) = length else {
            return Ok(false);
        };
        at = at.saturating_add(length);
    }
    Ok(at == data.end())
}

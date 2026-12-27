use debar_image::FoundBy;
use debar_matching::PageStep;
use memchr::memmem;

use crate::accounts::{DecodingEnd, ReadFrom, WhereItLies, everything_in};
use crate::context::ModuleContext;
use crate::encoded_scripts::block_in_chunks::{BlockInChunks, LENGTH_FIELD_BYTES};
use crate::encoded_scripts::mark::MARK;
use crate::html::text_in_chunks::{Reread, TextInChunks};
use crate::html::view_work::ViewWork;
use crate::module::{ModuleError, Part, PartBytes, PartRole};
use crate::object::Object;

const SCRIPT_OPENS: &[u8] = b"<script>";
const SCRIPT_CLOSES: &[u8] = b"</script>";

pub fn first_block_as_a_page<'o>(
    file: &Object<'o>,
    context: &ModuleContext,
) -> Result<Option<Part<'o>>, ModuleError> {
    let work = ViewWork::charged_to(file.work());
    let mut chunks = TextInChunks::from(0);
    let mut chunk = Vec::new();
    let mut state = Awaits::Mark;
    let mut page = context.produce()?;
    page.write(SCRIPT_OPENS)?;
    while chunks.read_the_next_into(&mut chunk, file, Reread::No, &work)? {
        let mut at = 0;
        if let Awaits::Mark = state {
            work.take(PageStep::PackedWordByteSearched, chunk.len());
            if let Some(mark_at) = memmem::find(&chunk, MARK) {
                at = mark_at.saturating_add(MARK.len());
                state = Awaits::Length(Vec::with_capacity(LENGTH_FIELD_BYTES));
            }
        }
        if let Awaits::Length(field) = &mut state {
            let rest = chunk.get(at..).unwrap_or_default();
            let wanted = LENGTH_FIELD_BYTES.saturating_sub(field.len());
            let taken = rest.get(..wanted).unwrap_or(rest);
            field.extend_from_slice(taken);
            at = at.saturating_add(taken.len());
            if field.len() == LENGTH_FIELD_BYTES {
                state = Awaits::EndOf(BlockInChunks::of_the_length_in(field));
            }
        }
        if let Awaits::EndOf(block) = &mut state {
            if block.is_read_whole() {
                break;
            }
            let read = block.decode_where_it_lies(&mut chunk, at);
            work.take(PageStep::ScriptByteDecoded, read);
            let decoded = chunk.get(at..).unwrap_or_default();
            work.take(PageStep::ViewByteWritten, decoded.len());
            page.write(decoded)?;
            if block.is_read_whole() {
                break;
            }
        }
        work.paid()?;
    }
    work.paid()?;
    if !matches!(state, Awaits::EndOf(_)) {
        return Ok(None);
    }
    page.write(SCRIPT_CLOSES)?;
    let mut lies = WhereItLies::noted_in(context.accounts());
    lies.read_on_from(everything_in(file).up_to(chunks.next_at()));
    Ok(Some(Part {
        bytes: PartBytes::Decoded {
            kept: page.finished(),
            from: ReadFrom::TheObject(Box::new(lies)),
            ended: DecodingEnd::WhereTheFormatEndsIt,
        },
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    }))
}

enum Awaits {
    Mark,
    Length(Vec<u8>),
    EndOf(BlockInChunks),
}

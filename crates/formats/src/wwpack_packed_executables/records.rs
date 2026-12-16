use crate::context::ModuleContext;
use crate::packed_executables::working_image::WorkingImage;
use crate::wwpack_packed_executables::decompressor::decoded;

const FIRST_RECORD_AT: usize = 0x2a1;
const RECORD_BYTES: usize = 17;
const DELTA_AT: usize = 0;
const DWORDS_AT: usize = 8;
const SOURCE_END_AT: usize = 12;
const FLAG_AT: usize = 16;
const WORD_BYTES: u32 = 4;
const OVERWRITTEN_BY: u8 = 0xff;

pub enum Walk {
    Ended,
    Failed,
    CopyRefused,
}

struct Block {
    at: usize,
    length: u32,
    more: bool,
}

pub fn walked(
    image: &mut WorkingImage<'_, '_>,
    packer: &[u8],
    packer_address: u32,
    context: &ModuleContext,
) -> Walk {
    let mut record_at = FIRST_RECORD_AT;
    loop {
        let Some(record) = record_at
            .checked_add(RECORD_BYTES)
            .and_then(|end| packer.get(record_at..end))
        else {
            return Walk::Ended;
        };
        let Some(block) = block(record, packer_address, image.length()) else {
            return Walk::Ended;
        };
        let Ok(_block_memory) = context.decoder_memory_charged(u64::from(block.length)) else {
            return Walk::CopyRefused;
        };
        if decoded_in_place(image, &block).is_none() {
            return Walk::Failed;
        }
        if !block.more {
            return Walk::Ended;
        }
        let Some(next) = record_at.checked_add(RECORD_BYTES) else {
            return Walk::Ended;
        };
        record_at = next;
    }
}

fn block(record: &[u8], packer_address: u32, image_length: usize) -> Option<Block> {
    let field = |at: usize| {
        let bytes = record.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    let source = packer_address.wrapping_sub(field(DELTA_AT)?);
    let length = field(DWORDS_AT)?.wrapping_mul(WORD_BYTES);
    let at = u64::from(source)
        .checked_add(u64::from(field(SOURCE_END_AT)?))?
        .checked_add(u64::from(WORD_BYTES))?
        .checked_sub(u64::from(length))?;
    let at = usize::try_from(at).ok()?;
    let end = at.checked_add(usize::try_from(length).ok()?)?;
    if length == 0 || end > image_length {
        return None;
    }
    Some(Block {
        at,
        length,
        more: *record.get(FLAG_AT)? != 0,
    })
}

fn decoded_in_place(image: &mut WorkingImage<'_, '_>, block: &Block) -> Option<()> {
    let end = block.at.checked_add(usize::try_from(block.length).ok()?)?;
    let region = image.bytes_mut().get_mut(block.at..end)?;
    let input = region.to_vec();
    region.fill(OVERWRITTEN_BY);
    image.charge(u64::from(block.length).checked_mul(2)?)?;
    decoded(image, &input, block.at)
}

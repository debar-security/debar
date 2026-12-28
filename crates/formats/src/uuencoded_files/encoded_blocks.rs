use debar_image::ObjectKind;
use debar_matching::WorkMeter;
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::AccountsForItself;
use crate::context::ModuleContext;
use crate::module::{FormatModule, ModuleError, ModuleOutput, PartSource, Stage};
use crate::object::Object;
use crate::uuencoded_files::every_block::EveryBlock;

pub struct EncodedBlocks;

pub static ENCODED_BLOCKS: EncodedBlocks = EncodedBlocks;

impl FormatModule for EncodedBlocks {
    fn kinds(&self) -> &[ObjectKind] {
        &[]
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsParts
    }

    fn open<'o>(
        &self,
        text: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let blocks = EveryBlock::of_one_byte_a_character(&text, context)?;
        Ok(Box::new(Blocks {
            in_two_bytes_too: blocks.is_some().then_some(text),
            blocks,
        }))
    }
}

pub struct TextWithEncodedBlocks<'o>(pub Object<'o>);

impl<'o> PartSource<'o> for TextWithEncodedBlocks<'o> {
    fn next(&mut self, _: &mut ModuleContext) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(None)
    }

    fn copy_to_read_again(
        &mut self,
        most_bytes: u64,
        work: WorkMeter,
    ) -> Result<Option<Vec<u8>>, InputError> {
        let length = self.0.length();
        if length > most_bytes {
            return Ok(None);
        }
        let mut copy = vec![0; usize::try_from(length).unwrap_or(0)];
        let text = self.0.clone().read_again_and_metered_by(work);
        text.read_at(0, &mut copy)?;
        Ok(Some(copy))
    }
}

struct Blocks<'o> {
    blocks: Option<EveryBlock<'o>>,
    in_two_bytes_too: Option<Object<'o>>,
}

impl<'o> PartSource<'o> for Blocks<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        while let Some(blocks) = &mut self.blocks {
            let found = blocks.next(context)?;
            if found.is_some() {
                return Ok(found);
            }
            self.blocks = match self.in_two_bytes_too.take() {
                Some(text) => EveryBlock::of_two_bytes_a_character(&text, context)?,
                None => None,
            };
        }
        Ok(None)
    }
}

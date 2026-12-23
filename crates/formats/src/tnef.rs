mod attributes;
mod compressed_rich_text;
mod content_passed_over;
mod contents;
mod files_joined;
mod files_the_reference_reads;
mod macintosh_files;
mod properties;
mod value_in_place;

use debar_image::{EngineFeature, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::facts::Unsupported;

use crate::module::{
    FeatureSwitch, FormatModule, ModuleError, ModuleOutput, ObjectWindow, PartSource, Stage,
};
use crate::object::Object;
use crate::tnef::compressed_rich_text::{RichText, rich_text_in};
use crate::tnef::content_passed_over::ContentPassedOver;
use crate::tnef::contents::{Content, Contents};
use crate::tnef::files_joined::handed_on;
use crate::tnef::files_the_reference_reads::FilesTheReferenceReads;

pub struct TnefFiles;

pub static TNEF_FILES: TnefFiles = TnefFiles;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::Tnef];
const UNITS_TO_BEGIN_A_PART: u64 = 2_000;
const SIGNATURE: [u8; 4] = [0x78, 0x9f, 0x3e, 0x22];

impl FormatModule for TnefFiles {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::MailTnef,
            left_unopened_when_off: tnef_file_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let next = if signed(&object)? {
            Next::FilesTheReferenceReads(FilesTheReferenceReads::of(&object)?)
        } else {
            Next::Nothing
        };
        Ok(Box::new(ContentOfAFile { file: object, next }))
    }
}

impl StatesBytesInUse for TnefFiles {
    fn bytes_in_use(
        &self,
        file: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        if !signed(file)? {
            return Ok(BytesInUse::Stated);
        }
        let mut contents = Contents::without_reading_checksums();
        while let Some(content) = contents.next(file)? {
            let window = match content {
                Content::AttachedFile(window)
                | Content::Value(window)
                | Content::NotAsTheFormatDefines(window) => window,
                Content::RichText(window) => match rich_text_in(file, window)? {
                    RichText::Stored(stored) => stored.text,
                    RichText::Packed(_) | RichText::PackedInAnUnknownWay => window,
                },
                Content::InsideAnAttachedFile(_) | Content::Damage => continue,
            };
            if each(window) == AfterTheWindow::Stop {
                break;
            }
        }
        Ok(BytesInUse::Stated)
    }
}

fn tnef_file_left_unopened(object: &Object<'_>) -> Result<Option<Unsupported>, InputError> {
    Ok(signed(object)?.then_some(Unsupported::TnefFile))
}

fn charge_for_a_part(file: &Object<'_>, length: u64) -> Result<(), InputError> {
    if length > LARGEST_OBJECT_LEFT_UNSCANNED {
        file.work()
            .charge_within_the_budget(UNITS_TO_BEGIN_A_PART)?;
    }
    Ok(())
}

fn signed(object: &Object<'_>) -> Result<bool, InputError> {
    let mut start = [0; SIGNATURE.len()];
    if object.length() < start.length() {
        return Ok(false);
    }
    object.read_at(0, &mut start)?;
    Ok(start == SIGNATURE)
}

struct ContentOfAFile<'o> {
    file: Object<'o>,
    next: Next<'o>,
}

enum Next<'o> {
    FilesTheReferenceReads(FilesTheReferenceReads),
    ContentPassedOver(Box<ContentPassedOver<'o>>),
    Nothing,
}

impl<'o> PartSource<'o> for ContentOfAFile<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match &mut self.next {
                Next::FilesTheReferenceReads(files) => match files.next(&self.file)? {
                    Some(joined) => {
                        if let Some(output) = handed_on(&self.file, &joined, context)? {
                            return Ok(Some(output));
                        }
                    }
                    None => {
                        self.next = match context.beyond_the_reference() {
                            Some(beyond) => Next::ContentPassedOver(Box::new(
                                ContentPassedOver::of(&self.file, &beyond),
                            )),
                            None => Next::Nothing,
                        };
                    }
                },
                Next::ContentPassedOver(passed_over) => {
                    let output = passed_over.next(context)?;
                    if output.is_none() {
                        self.next = Next::Nothing;
                    }
                    return Ok(output);
                }
                Next::Nothing => return Ok(None),
            }
        }
    }
}

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, DecodingEnd, ReadFrom,
    StatesBytesInUse, WhereItLies,
};
use crate::byte_store::StoreError;
use crate::context::ModuleContext;
use crate::formats::Format;
use crate::limits::Limit;
use crate::module::{
    FormatModule, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
    Stage,
};
use crate::object::Object;
use crate::where_it_ends::WhereItEnds;

pub struct CryptFfFiles;

pub static CRYPTFF_FILES: CryptFfFiles = CryptFfFiles;

pub const FORMAT: Format = Format {
    name: "cryptff",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&CRYPTFF_FILES],
    ends: WhereItEnds::NotTold {
        because: "every byte behind its header is content",
    },
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::CryptFf];
const HEADER_BYTES: u64 = 16;
const BYTES_DECODED_TOGETHER: u64 = 8 * 1024;

impl FormatModule for CryptFfFiles {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn open<'o>(
        &self,
        file: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Content { file: Some(file) }))
    }
}

impl StatesBytesInUse for CryptFfFiles {
    fn bytes_in_use(
        &self,
        file: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        if let Some(inverted) = content_of(file) {
            each(inverted);
        }
        Ok(BytesInUse::Stated)
    }
}

fn content_of(file: &Object<'_>) -> Option<ObjectWindow> {
    Some(ObjectWindow {
        offset: HEADER_BYTES,
        length: file.length().checked_sub(HEADER_BYTES)?,
    })
}

struct Content<'o> {
    file: Option<Object<'o>>,
}

impl<'o> PartSource<'o> for Content<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(file) = self.file.take() else {
            return Ok(None);
        };
        let owed = context.content_owed();
        let Some(inverted) = content_of(&file) else {
            context
                .left_out_where_found(FoundBy::DebarAlone, Limit::DamagedStructure)
                .settles(owed);
            return Ok(None);
        };
        match decoded(&file, inverted, context) {
            Ok(part) => Ok(Some(owed.handed_on_as(part))),
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                context.left_out_under(limit).settles(owed);
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

fn decoded<'o>(
    file: &Object<'o>,
    inverted: ObjectWindow,
    context: &ModuleContext,
) -> Result<Part<'o>, ModuleError> {
    let mut production = context.produce()?;
    let mut piece = Vec::new();
    let mut at = inverted.offset;
    while at < inverted.end() {
        let length = inverted
            .end()
            .saturating_sub(at)
            .min(BYTES_DECODED_TOGETHER);
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        file.charge_decoded(piece.len())?;
        file.read_at(at, &mut piece)?;
        for byte in &mut piece {
            *byte = !*byte;
        }
        production.write(&piece)?;
        at = at.saturating_add(length);
    }
    let mut lies = WhereItLies::noted_in(context.accounts());
    lies.read_on_from(inverted);
    Ok(Part {
        bytes: PartBytes::Decoded {
            kept: production.finished(),
            from: ReadFrom::TheObject(Box::new(lies)),
            ended: DecodingEnd::WhereTheFormatEndsIt,
        },
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    })
}

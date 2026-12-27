use std::rc::Rc;

use debar_formats::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, ContentOwed, DecodingEnd,
    FormatModule, Limit, ModuleContext, ModuleError, ModuleOutput, Object, ObjectWindow, Part,
    PartBytes, PartRole, PartSource, ReadFrom, Stage, StatesBytesInUse, StoreError, WhereItLies,
};
use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

const KINDS: [ObjectKind; 1] = [ObjectKind::MicrosoftSzdd];
const FIRST_RECORD_AT: u64 = 4;
const RECORD_HEADER: usize = 5;
const PIECE: u64 = 4096;
const UNITS_FOR_A_RECORD: u64 = 64;

pub struct RecordArchives;

impl FormatModule for RecordArchives {
    fn kinds(&self) -> &[ObjectKind] {
        &KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn open<'o>(
        &self,
        archive: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Records {
            archive,
            at: FIRST_RECORD_AT,
        }))
    }
}

impl StatesBytesInUse for RecordArchives {
    fn bytes_in_use(
        &self,
        archive: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        let mut at = FIRST_RECORD_AT;
        while let Some(record) = record_at(archive, at)? {
            if each(record.data) == AfterTheWindow::Stop {
                break;
            }
            at = record.data.end();
        }
        Ok(BytesInUse::Stated)
    }
}

enum Packing {
    Stored,
    Inverted,
    Unknown,
    HeaderCutShort,
}

struct Record {
    packing: Packing,
    data: ObjectWindow,
    ended: DecodingEnd,
}

fn record_at(archive: &Object<'_>, at: u64) -> Result<Option<Record>, InputError> {
    archive
        .work()
        .charge_within_the_budget(UNITS_FOR_A_RECORD)?;
    let left = archive.length().saturating_sub(at);
    if left == 0 {
        return Ok(None);
    }
    let mut header = [0; RECORD_HEADER];
    let data_at = at.saturating_add(header.length());
    let Some(present) = left.checked_sub(header.length()) else {
        return Ok(Some(Record {
            packing: Packing::HeaderCutShort,
            data: ObjectWindow {
                offset: at,
                length: left,
            },
            ended: DecodingEnd::BeforeIt,
        }));
    };
    archive.read_at(at, &mut header)?;
    let [packing, declared @ ..] = header;
    let declared = u64::from(u32::from_le_bytes(declared));
    Ok(Some(Record {
        packing: match packing {
            b'S' => Packing::Stored,
            b'I' => Packing::Inverted,
            _ => Packing::Unknown,
        },
        data: ObjectWindow {
            offset: data_at,
            length: declared.min(present),
        },
        ended: if declared > present {
            DecodingEnd::BeforeIt
        } else {
            DecodingEnd::WhereTheFormatEndsIt
        },
    }))
}

struct Records<'o> {
    archive: Object<'o>,
    at: u64,
}

impl<'o> PartSource<'o> for Records<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        while let Some(record) = record_at(&self.archive, self.at)? {
            self.at = record.data.end();
            let owed = context.content_owed();
            if record.ended == DecodingEnd::BeforeIt {
                context.reached_silently(Limit::DamagedStructure);
            }
            match record.packing {
                Packing::Stored => {
                    return Ok(Some(owed.handed_on_as(child(PartBytes::Window {
                        offset: record.data.offset,
                        length: record.data.length,
                    }))));
                }
                Packing::Inverted => {
                    if let Some(part) = self.decoded(&record, owed, context)? {
                        return Ok(Some(part));
                    }
                }
                Packing::Unknown => context
                    .left_out_under(Limit::UndecodedCompression)
                    .settles(owed),
                Packing::HeaderCutShort => context
                    .left_out_under(Limit::DamagedStructure)
                    .settles(owed),
            }
        }
        Ok(None)
    }
}

impl<'o> Records<'o> {
    fn decoded(
        &self,
        record: &Record,
        owed: ContentOwed,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let kept = match self.kept_inverted(record.data, context) {
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                context.left_out_under(limit).settles(owed);
                return Ok(None);
            }
            kept => kept?,
        };
        let mut lies = WhereItLies::noted_in(context.accounts());
        lies.read_on_from(record.data);
        Ok(Some(owed.handed_on_as(child(PartBytes::Decoded {
            kept,
            from: ReadFrom::TheObject(Box::new(lies)),
            ended: record.ended,
        }))))
    }

    fn kept_inverted(
        &self,
        data: ObjectWindow,
        context: &ModuleContext,
    ) -> Result<Rc<dyn ObjectBytes>, ModuleError> {
        let mut production = context.produce()?;
        let mut piece = Vec::new();
        let mut at = data.offset;
        while at < data.end() {
            let length = data.end().saturating_sub(at).min(PIECE);
            piece.resize(usize::try_from(length).unwrap_or(0), 0);
            self.archive.charge_decoded(piece.len())?;
            self.archive.read_at(at, &mut piece)?;
            for byte in &mut piece {
                *byte = !*byte;
            }
            production.write(&piece)?;
            at = at.saturating_add(length);
        }
        Ok(production.finished())
    }
}

const fn child(bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    }
}

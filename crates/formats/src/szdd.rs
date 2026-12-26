mod header;
mod unpacking;

use debar_image::{FoundBy, ObjectKind};
use debar_matching::WorkMeter;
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
use crate::szdd::header::{Header, PackedFile, header_of};
use crate::szdd::unpacking::{Reading, Unpacked, unpack};
use crate::where_it_ends::WhereItEnds;

pub struct SzddFiles;

pub static SZDD_FILES: SzddFiles = SzddFiles;

pub const FORMAT: Format = Format {
    name: "szdd",
    kinds: &CLAIMED_KINDS,
    found_inside: &[],
    opened_by: &[&SZDD_FILES],
    ends: WhereItEnds::ItsModuleReadsOrNamesWhatFollows,
    marked_away_from_its_first_byte: None,
};

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::MicrosoftSzdd];
const OUTPUT_STEP_OF_THE_REFERENCE: u64 = 2048;
const HISTORY_OF_THE_REFERENCE: u8 = 0;
const HISTORY_OF_THE_FORMAT: u8 = b' ';
const PADDING_READ_AT_ONCE: u64 = 4096;
const PADDING_COMPARED_FOR_A_UNIT: u64 = 64;

impl FormatModule for SzddFiles {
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
        object: Object<'o>,
        _: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(Readings {
            next: match header_of(&object)? {
                Header::NotOfThisFormat => Next::Nothing,
                Header::CutShort => Next::NamedAs(Limit::DamagedStructure),
                Header::UnknownMethod => Next::NamedAs(Limit::UndecodedCompression),
                Header::Whole(file) => Next::AsTheReferenceReads(file),
            },
        }))
    }
}

impl StatesBytesInUse for SzddFiles {
    fn bytes_in_use(
        &self,
        object: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        if let Header::Whole(file) = header_of(object)? {
            each(file.window_of_its_data(file.data.length()));
        }
        Ok(BytesInUse::Stated)
    }
}

impl PackedFile<'_> {
    fn metered_by(&self, work: WorkMeter) -> Self {
        Self {
            data: self.data.clone().read_again_and_metered_by(work),
            ..*self
        }
    }

    const fn window_of_its_data(&self, length: u64) -> ObjectWindow {
        ObjectWindow {
            offset: self.data_at,
            length,
        }
    }

    fn as_the_reference_reads(&self) -> Reading {
        Reading {
            content_starts_at_in_the_history: self.content_starts_at_in_the_history,
            history_starts_filled_with: HISTORY_OF_THE_REFERENCE,
            stops_at: self
                .declared_length
                .max(1)
                .next_multiple_of(OUTPUT_STEP_OF_THE_REFERENCE),
        }
    }

    const fn as_the_format_defines(&self) -> Reading {
        Reading {
            content_starts_at_in_the_history: self.content_starts_at_in_the_history,
            history_starts_filled_with: HISTORY_OF_THE_FORMAT,
            stops_at: self.declared_length,
        }
    }

    fn reads_the_same_either_way(&self, unpacked: &Unpacked) -> bool {
        !unpacked.copied_from_before_its_start && unpacked.length <= self.declared_length
    }

    fn is_whole(&self, unpacked: &Unpacked) -> Result<bool, InputError> {
        match unpacked.declared_length_reached {
            Some(reached) if !reached.inside_a_copy => {
                holds_one_byte_repeated(&self.data, reached.data_read)
            }
            Some(_) | None => Ok(false),
        }
    }
}

fn holds_one_byte_repeated(data: &Object<'_>, from: u64) -> Result<bool, InputError> {
    let mut piece = Vec::new();
    let mut repeated = None;
    let mut at = from;
    while at < data.length() {
        let length = data.length().saturating_sub(at).min(PADDING_READ_AT_ONCE);
        piece.resize(usize::try_from(length).unwrap_or(0), 0);
        data.work()
            .charge_within_the_budget(length.div_ceil(PADDING_COMPARED_FOR_A_UNIT))?;
        data.read_at(at, &mut piece)?;
        let first = *repeated.get_or_insert(piece.first().copied().unwrap_or(0));
        if piece.iter().fold(0, |unlike, byte| unlike | (byte ^ first)) != 0 {
            return Ok(false);
        }
        at = at.saturating_add(length);
    }
    Ok(true)
}

enum Next<'o> {
    NamedAs(Limit),
    AsTheReferenceReads(PackedFile<'o>),
    AsTheFormatDefines(PackedFile<'o>, DamageNamed),
    Nothing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DamageNamed {
    WithTheFirstReading,
    NotYet,
}

struct Readings<'o> {
    next: Next<'o>,
}

impl<'o> PartSource<'o> for Readings<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let read = match std::mem::replace(&mut self.next, Next::Nothing) {
                Next::Nothing => return Ok(None),
                Next::NamedAs(limit) => {
                    let owed = context.content_owed();
                    context
                        .left_out_where_found(FoundBy::DebarAlone, limit)
                        .settles(owed);
                    None
                }
                Next::AsTheReferenceReads(file) => self.as_the_reference_reads(file, context)?,
                Next::AsTheFormatDefines(file, damage_named) => {
                    as_the_format_defines(&file, damage_named, context)?
                }
            };
            if read.is_some() {
                return Ok(read);
            }
        }
    }
}

impl<'o> Readings<'o> {
    fn as_the_reference_reads(
        &mut self,
        file: PackedFile<'o>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if !file.opened_by_the_reference
            || context
                .admit_a_declared_size(Some(file.declared_length))
                .is_err()
        {
            self.next = Next::AsTheFormatDefines(file, DamageNamed::NotYet);
            return Ok(None);
        }
        let owed = context.content_owed();
        let (unpacked, part) = handed_on(
            &file,
            file.as_the_reference_reads(),
            FoundBy::TheReference,
            context,
        )?;
        if !file.is_whole(&unpacked)? {
            context.reached_silently(Limit::DamagedStructure);
        }
        if !file.reads_the_same_either_way(&unpacked) {
            self.next = Next::AsTheFormatDefines(file, DamageNamed::WithTheFirstReading);
        }
        Ok(Some(owed.handed_on_as(part)))
    }
}

fn as_the_format_defines<'o>(
    file: &PackedFile<'o>,
    damage_named: DamageNamed,
    context: &mut ModuleContext,
) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
    let Some(mut beyond) = context.beyond_the_reference() else {
        return Ok(None);
    };
    let owed = beyond.content_owed();
    let read = match beyond.no_place_beyond_the_reference() {
        Some(limit) => Err(ModuleError::Store(StoreError::Refused(limit))),
        None => read_beyond_the_reference(file, damage_named, &mut beyond),
    };
    let limit = match read {
        Ok(part) => {
            context.name_what_was_left_out_of(beyond);
            return Ok(Some(owed.handed_on_as(part)));
        }
        Err(ModuleError::Store(StoreError::Refused(limit))) => limit,
        Err(ModuleError::Input(InputError::WorkSpent)) if !context.scan_stopped() => {
            Limit::AddedScanTime
        }
        Err(error) => return Err(error),
    };
    beyond.left_out_under(limit).settles(owed);
    context.name_what_was_left_out_of(beyond);
    Ok(None)
}

fn read_beyond_the_reference<'o>(
    file: &PackedFile<'o>,
    damage_named: DamageNamed,
    beyond: &mut ModuleContext,
) -> Result<Part<'o>, ModuleError> {
    let file = file.metered_by(beyond.work());
    let (unpacked, part) = handed_on(
        &file,
        file.as_the_format_defines(),
        FoundBy::DebarAlone,
        beyond,
    )?;
    if damage_named == DamageNamed::NotYet && !file.is_whole(&unpacked)? {
        beyond.reached_silently(Limit::DamagedStructure);
    }
    Ok(part)
}

fn handed_on<'o>(
    file: &PackedFile<'o>,
    reading: Reading,
    found_by: FoundBy,
    context: &ModuleContext,
) -> Result<(Unpacked, Part<'o>), ModuleError> {
    let mut production = context.produce()?;
    let unpacked = unpack(
        &file.data,
        file.declared_length,
        reading,
        production.as_mut(),
    )?;
    let mut lies = WhereItLies::noted_in(context.accounts());
    lies.read_on_from(file.window_of_its_data(unpacked.data_read));
    let part = Part {
        bytes: PartBytes::Decoded {
            kept: production.finished(),
            from: ReadFrom::TheObject(Box::new(lies)),
            ended: match unpacked.declared_length_reached {
                Some(_) => DecodingEnd::WhereTheFormatEndsIt,
                None => DecodingEnd::BeforeIt,
            },
        },
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    };
    Ok((unpacked, part))
}

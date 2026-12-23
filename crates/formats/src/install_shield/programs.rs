use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AccountsForItself, DecodingEnd, ReadFrom, WhereItLies};
use crate::byte_store::released_unfinished;
use crate::context::{ModuleContext, PartOutcome};
use crate::executable_layout::{
    PackingLayout, narrow_packing_layout, places_an_install_shield_setup_is_looked_for,
    where_certificates_at_the_end_start,
};
use crate::install_shield::cabinet_tables::Generation;
use crate::install_shield::chunks::{ChunkInflater, SetFile};
use crate::install_shield::encoded_files::is_opened_by_the_reference_at;
use crate::install_shield::gaps::{holds_more_than_padding, what_follows};
use crate::install_shield::kept_cabinets::{Kept, KeptCabinet, KeptCabinets, SecondOfANumber};
use crate::install_shield::packages::{PACKAGE_MARK, SETUP_STREAM_MARK};
use crate::install_shield::records::{LastRecord, NamedAs, Record, Records};
use crate::install_shield::set_as_the_reference_reads::{Item, Items};
use crate::limits::Limit;
use crate::little_endian::read_within;
use crate::module::{
    ContainerEntry, FormatModule, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes,
    PartRole, PartSource, Stage,
};
use crate::object::Object;

pub struct InstallShieldPrograms;

pub static INSTALL_SHIELD_PROGRAMS: InstallShieldPrograms = InstallShieldPrograms;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::WindowsExecutable];

impl FormatModule for InstallShieldPrograms {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::AfterOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsParts
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let records_start_at = narrow_packing_layout(&object)?
            .and_then(|layout| where_the_reference_reads_records(&layout, object.length()));
        let certificates_at = where_certificates_at_the_end_start(&object)?;
        let step = match records_start_at {
            Some(at) => Step::Records(Records::starting_at(
                object.clone(),
                at,
                LastRecord::IsFollowedByAByte,
            )),
            None => Step::PlacesTheReferencePassesOver,
        };
        Ok(Box::new(Carried {
            object,
            records_start_at,
            certificates_at,
            header: None,
            cabinets: KeptCabinets::none_yet(
                context.regenerated_reading(),
                SecondOfANumber::IsTurnedAwayAsTheReferenceDoes,
            ),
            position: 0,
            data_of_the_record: None,
            is_odd: false,
            records_are: RecordsAre::OfAnything,
            left_to_the_format: false,
            awaiting_a_part: false,
            step,
        }))
    }
}

fn where_the_reference_reads_records(layout: &PackingLayout, length: u64) -> Option<u64> {
    let mut highest = None;
    let mut starts_at = 0;
    for section in &layout.sections {
        let ends_at_the_address = section.virtual_address.wrapping_add(section.length);
        match highest {
            None => highest = Some(ends_at_the_address),
            Some(so_far) if ends_at_the_address > so_far => {
                highest = Some(ends_at_the_address);
                starts_at = section.start.wrapping_add(section.length);
            }
            Some(_) => {}
        }
    }
    let starts_at = u64::from(starts_at);
    (starts_at > 0 && starts_at < length).then_some(starts_at)
}

enum Step<'o> {
    Records(Records<'o>),
    SetFiles(Items<'o>, Box<ChunkInflater<'o>>),
    TheHeaderWhole,
    CabinetsWhole { next: usize },
    TheWholeChainByTheFormat,
    PlacesTheReferencePassesOver,
    Finished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordsAre {
    OfAnything,
    OfASetup,
}

struct Carried<'o> {
    object: Object<'o>,
    records_start_at: Option<u64>,
    certificates_at: Option<u64>,
    header: Option<ObjectWindow>,
    cabinets: KeptCabinets,
    position: u64,
    data_of_the_record: Option<ObjectWindow>,
    is_odd: bool,
    records_are: RecordsAre,
    left_to_the_format: bool,
    awaiting_a_part: bool,
    step: Step<'o>,
}

impl<'o> PartSource<'o> for Carried<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if std::mem::take(&mut self.awaiting_a_part)
                && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
            {
                self.ended_early();
            }
            if let Some(data) = self.data_of_the_record.take() {
                self.awaiting_a_part = true;
                return Ok(Some(window_of(data, None, FoundBy::TheReference)));
            }
            let output = match &mut self.step {
                Step::Records(records) => {
                    let record = records.next()?;
                    if record.is_none() {
                        self.records_ended(context)?;
                    }
                    record.map(|record| self.entry_of(record, context))
                }
                Step::SetFiles(..) => self.next_file_of_the_set(context)?,
                Step::TheHeaderWhole => {
                    self.step = Step::CabinetsWhole { next: 0 };
                    self.data_of_the_record = self.header.filter(|header| header.length > 0);
                    None
                }
                Step::CabinetsWhole { next } => {
                    let cabinet = self.cabinets.at(*next);
                    *next = next.saturating_add(1);
                    if cabinet.is_none() {
                        self.step = Step::TheWholeChainByTheFormat;
                    }
                    self.data_of_the_record = cabinet.filter(|cabinet| cabinet.length > 0);
                    None
                }
                Step::TheWholeChainByTheFormat => {
                    self.step = Step::Finished;
                    match self.records_start_at.filter(|_| self.left_to_the_format) {
                        Some(at) => self.read_by_the_format_from(at, context)?,
                        None => None,
                    }
                }
                Step::PlacesTheReferencePassesOver => {
                    self.step = Step::Finished;
                    self.found_only_by_debar(context)?
                }
                Step::Finished => return Ok(None),
            };
            if output.is_some() {
                return Ok(output);
            }
        }
    }
}

impl<'o> Carried<'o> {
    fn entry_of(&mut self, record: Record, context: &mut ModuleContext) -> ModuleOutput<'o> {
        if record.is_plausibly_a_file() || record.named_as() != NamedAs::AnyOtherFile {
            self.records_are = RecordsAre::OfASetup;
        }
        let kept = match record.named_as() {
            NamedAs::TheHeader if self.header.is_none() => {
                self.header = Some(record.data);
                Kept::Yes
            }
            NamedAs::TheCabinet(number) => self.cabinets.keep(KeptCabinet {
                number,
                window: record.data,
                files_were_read_from_it: false,
            }),
            NamedAs::TheHeader | NamedAs::AnyOtherFile => Kept::TurnedAway,
        };
        match kept {
            Kept::Yes => {}
            Kept::TurnedAway => {
                self.data_of_the_record = Some(record.data).filter(|data| data.length > 0);
            }
            Kept::NoRoom => context.reached_silently(Limit::RegeneratedReadingMemory),
        }
        let position = self.position;
        self.position = position.saturating_add(1);
        ModuleOutput::Entry(ContainerEntry {
            name: Some(record.name),
            compressed_size: record.data.length,
            real_size: record.data.length,
            encrypted: false,
            position,
        })
    }

    fn records_ended(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        if self.position == 0 {
            self.step = Step::PlacesTheReferencePassesOver;
            return Ok(());
        }
        if let Step::Records(records) = &self.step
            && self.records_are == RecordsAre::OfASetup
        {
            let after_them = what_follows(
                records.next_at(),
                self.end_of_what_starts_at(records.next_at())?,
            );
            if holds_more_than_padding(&self.object, after_them)? {
                context.reached_beyond_the_reference(Limit::DamagedStructure);
            }
            let next_at = records.next_at();
            let mut to_the_end =
                Records::starting_at(self.object.clone(), next_at, LastRecord::MayEndTheObject);
            self.left_to_the_format = to_the_end.next()?.is_some();
        }
        if self.header.is_none() && self.cabinets.count() == 0 {
            self.step = Step::TheWholeChainByTheFormat;
            return Ok(());
        }
        let items = match self.header {
            Some(header) if self.cabinets.count() > 0 => {
                Items::listed_in(self.object.clone(), header)?
            }
            _ => None,
        };
        let Some(items) = items else {
            self.left_to_the_format = true;
            self.step = Step::TheHeaderWhole;
            return Ok(());
        };
        self.left_to_the_format |=
            Generation::of_the_version(items.version()) == Generation::PointedAt;
        self.cabinets.put_in_order_of_their_numbers();
        self.step = Step::SetFiles(items, Box::new(ChunkInflater::of(self.object.clone())));
        self.position = 0;
        Ok(())
    }

    fn next_file_of_the_set(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Step::SetFiles(items, inflater) = &mut self.step else {
            return Ok(None);
        };
        let item = items.next(&self.cabinets)?;
        if matches!(item, Some(Item::Opened(_) | Item::WithoutItsData))
            && context.admit_a_declared_size(Some(0)).is_err()
        {
            self.ended_early();
            return Ok(None);
        }
        let data = match item {
            Some(Item::Opened(data)) => data,
            Some(Item::WithoutItsData | Item::BeyondTheEnd) => {
                self.is_odd = true;
                return Ok(None);
            }
            Some(Item::OpenedOnlyByTheFormat) => {
                self.left_to_the_format = true;
                return Ok(None);
            }
            Some(Item::PassedOver) => return Ok(None),
            None => {
                self.cabinets.put_in_order_of_their_places();
                self.left_to_the_format |= self.is_odd;
                self.step = if self.is_odd {
                    Step::TheHeaderWhole
                } else {
                    Step::TheWholeChainByTheFormat
                };
                return Ok(None);
            }
        };
        self.position = self.position.saturating_add(1);
        if context
            .most_files()
            .is_some_and(|most| self.position >= most)
        {
            context.reached_silently(Limit::MostFiles);
            self.ended_early();
            return Ok(None);
        }
        let mut production = context.produce()?;
        match inflater.set_file(data, production.as_mut(), context)? {
            SetFile::Whole => {}
            SetFile::Failed => {
                released_unfinished(production);
                self.is_odd = true;
                return Ok(None);
            }
            SetFile::LeftOutUnder(limit) => {
                released_unfinished(production);
                context.reached_silently(limit);
                self.ended_early();
                return Ok(None);
            }
        }
        let mut lies = WhereItLies::noted_in(context.accounts());
        lies.read_on_from(data);
        self.awaiting_a_part = true;
        Ok(Some(ModuleOutput::Part(Part {
            bytes: PartBytes::Decoded {
                kept: production.finished(),
                from: ReadFrom::TheObject(Box::new(lies)),
                ended: DecodingEnd::WhereTheFormatEndsIt,
            },
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::TheReference,
            },
        })))
    }

    fn ended_early(&mut self) {
        self.left_to_the_format = true;
        self.step = Step::TheWholeChainByTheFormat;
    }

    fn end_of_what_starts_at(&self, at: u64) -> Result<u64, InputError> {
        let to_the_end = self.object.length();
        let Some(certificates_at) = self.certificates_at.filter(|starts_at| *starts_at >= at)
        else {
            return Ok(to_the_end);
        };
        let mut from_the_certificates = Records::starting_at(
            self.object.clone(),
            certificates_at,
            LastRecord::MayEndTheObject,
        );
        Ok(match from_the_certificates.next()? {
            Some(_) => to_the_end,
            None => certificates_at,
        })
    }

    fn read_by_the_format_from(
        &self,
        at: u64,
        context: &ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, InputError> {
        if !context.content_the_reference_passes_over_is_scanned() {
            return Ok(None);
        }
        let ends_at = self.end_of_what_starts_at(at)?;
        Ok(Some(window_of(
            ObjectWindow {
                offset: at,
                length: ends_at.saturating_sub(at),
            },
            Some(ObjectKind::InstallShieldMsi),
            FoundBy::DebarAlone,
        )))
    }

    fn found_only_by_debar(
        &self,
        context: &ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        for at in places_an_install_shield_setup_is_looked_for(&self.object)? {
            if self.a_setup_starts_at(at)? {
                return Ok(self.read_by_the_format_from(at, context)?);
            }
        }
        Ok(None)
    }

    fn a_setup_starts_at(&self, at: u64) -> Result<bool, InputError> {
        let mark_bytes = u64::try_from(PACKAGE_MARK.len()).unwrap_or(u64::MAX);
        let Some(start) = read_within(&self.object, at, mark_bytes)? else {
            return Ok(false);
        };
        if start == SETUP_STREAM_MARK {
            return Ok(true);
        }
        if start == PACKAGE_MARK {
            return Ok(!is_opened_by_the_reference_at(&self.object, at)?);
        }
        let mut records =
            Records::starting_at(self.object.clone(), at, LastRecord::MayEndTheObject);
        Ok(records
            .next()?
            .is_some_and(|record| record.is_plausibly_a_file()))
    }
}

const fn window_of<'o>(
    window: ObjectWindow,
    kind: Option<ObjectKind>,
    found_by: FoundBy,
) -> ModuleOutput<'o> {
    ModuleOutput::Part(Part {
        bytes: PartBytes::Window {
            offset: window.offset,
            length: window.length,
        },
        role: PartRole::Child { kind, found_by },
    })
}

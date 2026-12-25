use std::collections::BTreeSet;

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
use crate::install_shield::cabinet_volumes::{FIRST_VOLUME, TablesRead, Volume};
use crate::install_shield::chunks::{ChunkInflater, SetFile};
use crate::install_shield::encoded_files::is_opened_by_the_reference_at;
use crate::install_shield::gaps::{Gaps, holds_unlike_bytes, what_follows};
use crate::install_shield::kept_cabinets::{Kept, KeptCabinet, KeptCabinets, SecondOfANumber};
use crate::install_shield::records::{EvidenceOfAnInstaller, LastRecord, NamedAs, Record, Records};
use crate::install_shield::set_as_the_reference_reads::{Item, Items};
use crate::install_shield::setups::{
    FollowedBy, SetupForm, UnmarkedFiles, a_mark_lies_in_the_start_of, form_marked_at,
    records_lead_to_the_end, setup_read_by_the_format, setup_starting_at,
    what_a_setup_is_followed_by,
};
use crate::limits::Limit;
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
            records_end_at: None,
            certificates_at,
            header: None,
            cabinets: KeptCabinets::none_yet(
                context.regenerated_reading(),
                SecondOfANumber::IsTurnedAwayAsTheReferenceDoes,
            ),
            position: 0,
            data_of_the_record: None,
            is_odd: false,
            evidence: EvidenceOfAnInstaller::none_yet(),
            lies_in: if context.found_inside_another() {
                LiesIn::AnotherFile
            } else {
                LiesIn::AFileOfItsOwn
            },
            left_to_the_format: false,
            strings_hold: StringsHold::Paths,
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
    SetupsOnlyDebarFinds { places: BTreeSet<u64> },
    Finished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiesIn {
    AFileOfItsOwn,
    AnotherFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StringsHold {
    Paths,
    MoreThanPaths,
}

struct Carried<'o> {
    object: Object<'o>,
    records_start_at: Option<u64>,
    records_end_at: Option<u64>,
    certificates_at: Option<u64>,
    header: Option<ObjectWindow>,
    cabinets: KeptCabinets,
    position: u64,
    data_of_the_record: Option<(ObjectWindow, PartRole)>,
    is_odd: bool,
    evidence: EvidenceOfAnInstaller,
    lies_in: LiesIn,
    left_to_the_format: bool,
    strings_hold: StringsHold,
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
            if let Some((data, role)) = self.data_of_the_record.take() {
                self.awaiting_a_part = true;
                return Ok(Some(window_handed_on(data, role)));
            }
            let output = match &mut self.step {
                Step::Records(records) => {
                    let record = records.next()?;
                    if record.is_none() {
                        self.records_ended(context)?;
                    }
                    match record {
                        Some(record) => Some(self.entry_of(record, context)?),
                        None => None,
                    }
                }
                Step::SetFiles(..) => self.next_file_of_the_set(context)?,
                Step::TheHeaderWhole => {
                    self.step = Step::CabinetsWhole { next: 0 };
                    self.data_of_the_record = self.header.and_then(of_a_set);
                    None
                }
                Step::CabinetsWhole { next } => {
                    let cabinet = self.cabinets.at(*next);
                    *next = next.saturating_add(1);
                    if cabinet.is_none() {
                        self.step = Step::TheWholeChainByTheFormat;
                    }
                    self.data_of_the_record = cabinet.and_then(of_a_set);
                    None
                }
                Step::TheWholeChainByTheFormat => {
                    if let Some(at) = self.records_start_at.filter(|_| self.left_to_the_format) {
                        self.step = Step::PlacesTheReferencePassesOver;
                        self.read_by_the_format_from(at, context)?
                    } else {
                        self.step = Step::PlacesTheReferencePassesOver;
                        None
                    }
                }
                Step::PlacesTheReferencePassesOver => {
                    self.step = if context.content_the_reference_passes_over_is_scanned() {
                        Step::SetupsOnlyDebarFinds {
                            places: self.places_not_read()?,
                        }
                    } else {
                        Step::Finished
                    };
                    None
                }
                Step::SetupsOnlyDebarFinds { places } => {
                    let mut places = std::mem::take(places);
                    let setup = self.found_only_by_debar(&mut places, context)?;
                    self.step = if setup.is_some() {
                        Step::SetupsOnlyDebarFinds { places }
                    } else {
                        self.marks_nothing_leads_to_named(context)?;
                        Step::Finished
                    };
                    setup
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
    fn entry_of(
        &mut self,
        record: Record,
        context: &mut ModuleContext,
    ) -> Result<ModuleOutput<'o>, InputError> {
        if record.strings_hold_more_than_a_path {
            self.strings_hold = StringsHold::MoreThanPaths;
            self.left_to_the_format = true;
        }
        self.evidence.note(&record, &self.object)?;
        let kept = match record.named_as {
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
            Kept::TurnedAway if record.named_as == NamedAs::AnyOtherFile => {
                let role = PartRole::Child {
                    kind: None,
                    found_by: FoundBy::TheReference,
                };
                self.data_of_the_record =
                    Some((record.data, role)).filter(|(data, _)| data.length > 0);
            }
            Kept::TurnedAway => {
                self.left_to_the_format = true;
                self.data_of_the_record = of_a_set(record.data);
            }
            Kept::NoRoom => context.reached_silently(Limit::RegeneratedReadingMemory),
        }
        let position = self.position;
        self.position = position.saturating_add(1);
        Ok(ModuleOutput::Entry(ContainerEntry {
            name: Some(record.name),
            compressed_size: record.data.length,
            real_size: record.data.length,
            encrypted: false,
            position,
        }))
    }

    fn records_ended(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        if self.position == 0 {
            self.step = Step::TheWholeChainByTheFormat;
            self.left_to_the_format = match self.records_start_at {
                Some(at) => records_lead_to_the_end(&self.object, at, &mut self.evidence)?,
                None => false,
            };
            return Ok(());
        }
        if let Step::Records(records) = &self.step {
            let end = records.next_at();
            self.records_end_at = Some(end);
            let after_them = what_follows(end, self.end_of_what_starts_at(end)?);
            let unmarked = self.unmarked_files();
            let goes_on = match what_a_setup_is_followed_by(&self.object, after_them, unmarked)? {
                FollowedBy::NothingButPaddingAndCertificates => false,
                FollowedBy::ASetup { .. } => {
                    self.evidence.a_mark_was_seen();
                    true
                }
                FollowedBy::SomethingElse => {
                    let goes_on = self.records_go_on_at(after_them.offset)?;
                    if !goes_on
                        && self.evidence.is_enough()
                        && self.lies_in == LiesIn::AFileOfItsOwn
                    {
                        context.reached_beyond_the_reference(Limit::DamagedStructure);
                    }
                    goes_on
                }
            };
            self.left_to_the_format |= goes_on;
        }
        if self.strings_hold == StringsHold::MoreThanPaths && self.evidence.is_enough() {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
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
            self.records_are_handed_on_whole();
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
                if self.is_odd {
                    self.records_are_handed_on_whole();
                } else {
                    self.left_to_the_format |= self.a_cabinet_holds_data_left_unread(context)?;
                    self.step = Step::TheWholeChainByTheFormat;
                }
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

    fn records_go_on_at(&self, at: u64) -> Result<bool, InputError> {
        let mut to_the_end =
            Records::starting_at(self.object.clone(), at, LastRecord::MayEndTheObject);
        while to_the_end.next()?.is_some() {}
        Ok(to_the_end.next_at() > at)
    }

    fn a_cabinet_holds_data_left_unread(
        &self,
        context: &ModuleContext,
    ) -> Result<bool, ModuleError> {
        if !context.content_the_reference_passes_over_is_scanned() {
            return Ok(false);
        }
        if context.accounts().is_none() {
            return Ok(true);
        }
        let header = match self.header {
            Some(header) => Volume::read_from(&self.object, FIRST_VOLUME, header)?,
            None => None,
        };
        let Some(header) = header else {
            return Ok(true);
        };
        let tables = header.tables_as_read();
        if tables.run_past_the_cabinet || self.holds_data_left_unread(&header, &tables, context)? {
            return Ok(true);
        }
        let mut place = 0usize;
        while let Some(window) = self.cabinets.at(place) {
            place = place.saturating_add(1);
            let Some(volume) = Volume::read_from(&self.object, FIRST_VOLUME, window)? else {
                return Ok(true);
            };
            if self.holds_data_left_unread(&volume, &tables, context)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn holds_data_left_unread(
        &self,
        volume: &Volume,
        tables: &TablesRead,
        context: &ModuleContext,
    ) -> Result<bool, ModuleError> {
        let data = volume.where_data_may_lie(Some(tables), &self.object, context.accounts())?;
        if holds_unlike_bytes(&self.object, data.behind_the_header)? {
            return Ok(true);
        }
        let mut gaps = Gaps::however_small_in(data.beside_the_tables);
        while let Some(gap) = gaps.next(context)? {
            if holds_unlike_bytes(&self.object, gap)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn records_are_handed_on_whole(&mut self) {
        self.left_to_the_format = true;
        self.step = Step::TheHeaderWhole;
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
        let ends_at = match self.lies_in {
            LiesIn::AFileOfItsOwn => self.end_of_what_starts_at(at)?,
            LiesIn::AnotherFile => self.end_of_the_records_at(at)?,
        };
        Ok(Some(setup_read_by_the_format(what_follows(at, ends_at))))
    }

    fn end_of_the_records_at(&self, at: u64) -> Result<u64, InputError> {
        let to_the_end = self.end_of_what_starts_at(at)?;
        let mut records =
            Records::starting_at(self.object.clone(), at, LastRecord::MayEndTheObject);
        while records.next()?.is_some() {}
        let end = records.next_at();
        if end == at {
            return Ok(to_the_end);
        }
        let after_them = what_follows(end, to_the_end);
        let unmarked = UnmarkedFiles::CountInAnInstaller;
        Ok(
            match what_a_setup_is_followed_by(&self.object, after_them, unmarked)? {
                FollowedBy::ASetup { .. } => to_the_end,
                FollowedBy::NothingButPaddingAndCertificates | FollowedBy::SomethingElse => end,
            },
        )
    }

    fn unmarked_files(&self) -> UnmarkedFiles {
        if self.evidence.is_enough() {
            UnmarkedFiles::CountInAnInstaller
        } else {
            UnmarkedFiles::CountWhereTheyLeadToAMark
        }
    }

    fn marks_nothing_leads_to_named(&self, context: &mut ModuleContext) -> Result<(), InputError> {
        if self.evidence.is_enough() || self.lies_in == LiesIn::AnotherFile {
            return Ok(());
        }
        let mut places: BTreeSet<u64> = places_an_install_shield_setup_is_looked_for(&self.object)?
            .into_iter()
            .collect();
        places.extend(self.records_start_at);
        places.extend(self.records_end_at);
        places.retain(|at| *at > 0);
        for at in places {
            let what_is_there = what_follows(at, self.object.length());
            if a_mark_lies_in_the_start_of(&self.object, what_is_there)? {
                context.reached_beyond_the_reference(Limit::DamagedStructure);
                return Ok(());
            }
        }
        Ok(())
    }

    fn places_not_read(&mut self) -> Result<BTreeSet<u64>, InputError> {
        let mut places: BTreeSet<u64> = places_an_install_shield_setup_is_looked_for(&self.object)?
            .into_iter()
            .collect();
        let files_were_read_from_the_records = self.evidence.is_enough();
        for at in places.iter().copied().chain(self.records_start_at) {
            if form_marked_at(&self.object, at)?.is_some() {
                self.evidence.a_mark_was_seen();
            }
        }
        if let Some(starts_at) = self.records_start_at {
            if files_were_read_from_the_records {
                self.are_read_with_the_records_at(
                    starts_at,
                    LastRecord::IsFollowedByAByte,
                    &mut places,
                )?;
            }
            if self.left_to_the_format {
                places.remove(&starts_at);
            }
        }
        Ok(places)
    }

    fn are_read_with_the_records_at(
        &self,
        starts_at: u64,
        last_record: LastRecord,
        places: &mut BTreeSet<u64>,
    ) -> Result<(), InputError> {
        places.remove(&starts_at);
        let mut leading_to = Vec::with_capacity(places.len());
        for place in places.iter() {
            let mut from_there = Records::starting_at(self.object.clone(), *place, last_record);
            if let Some(record) = from_there.next()? {
                leading_to.push((*place, record.data));
            }
        }
        let mut records = Records::starting_at(self.object.clone(), starts_at, last_record);
        while !places.is_empty()
            && let Some(record) = records.next()?
        {
            places.retain(|place| !leading_to.contains(&(*place, record.data)));
            places.remove(&records.next_at());
        }
        Ok(())
    }

    fn found_only_by_debar(
        &mut self,
        places: &mut BTreeSet<u64>,
        context: &ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        while let Some(at) = places.pop_first() {
            let form = setup_starting_at(&self.object, at, self.unmarked_files())?;
            if form.is_some() {
                self.evidence.a_mark_was_seen();
            }
            let is_read_by_the_format = match form {
                Some(SetupForm::Package) => !is_opened_by_the_reference_at(&self.object, at)?,
                Some(SetupForm::Stream) => true,
                Some(SetupForm::Records) => {
                    self.are_read_with_the_records_at(at, LastRecord::MayEndTheObject, places)?;
                    true
                }
                None => false,
            };
            if is_read_by_the_format {
                return Ok(self.read_by_the_format_from(at, context)?);
            }
        }
        Ok(None)
    }
}

fn of_a_set(window: ObjectWindow) -> Option<(ObjectWindow, PartRole)> {
    let role = PartRole::ChildAnotherPartOpensAs {
        format: ObjectKind::InstallShieldMsi,
    };
    (window.length > 0).then_some((window, role))
}

const fn window_handed_on<'o>(window: ObjectWindow, role: PartRole) -> ModuleOutput<'o> {
    ModuleOutput::Part(Part {
        bytes: PartBytes::Window {
            offset: window.offset,
            length: window.length,
        },
        role,
    })
}

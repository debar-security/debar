use std::collections::BTreeSet;

use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{AccountsForItself, DecodingEnd, ReadFrom, WhereItLies};
use crate::beyond_the_reference::{contained_beyond_the_reference, read_beyond_the_reference};
use crate::byte_store::released_unfinished;
use crate::context::{ModuleContext, PartOutcome};
use crate::executable_layout::{
    PackingLayout, narrow_packing_layout, places_an_install_shield_setup_is_looked_for,
    where_certificates_at_the_end_start,
};
use crate::facts::{Fact, Unsupported};
use crate::install_shield::cabinet_sets::a_file_hides_behind_the_tables;
use crate::install_shield::cabinet_tables::{CabinetTables, Generation};
use crate::install_shield::cabinet_volumes::{FIRST_VOLUME, TablesRead, Volume};
use crate::install_shield::chunks::{ChunkInflater, SetFile};
use crate::install_shield::encoded_files::is_opened_by_the_reference_at;
use crate::install_shield::gaps::{Gaps, holds_unlike_bytes, what_follows};
use crate::install_shield::kept_cabinets::{Kept, KeptCabinet, KeptCabinets, SecondOfANumber};
use crate::install_shield::records::{EvidenceOfAnInstaller, LastRecord, NamedAs, Record, Records};
use crate::install_shield::set_as_the_reference_reads::{Item, Items};
use crate::install_shield::setups::{
    FollowedBy, SetupForm, UnmarkedFiles, form_marked_at, nothing_but_padding_and_certificates,
    records_lead_to_the_end, setup_read_by_the_format, setup_starting_at,
    what_a_setup_is_followed_by, where_whole_setups_end,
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
        let step = match records_start_at {
            Some(at) => Step::Records(Records::starting_at(
                object.clone(),
                at,
                LastRecord::IsFollowedByAByte,
            )),
            None => Step::PlacesTheReferencePassesOver,
        };
        Ok(Box::new(Carried {
            read_apart: read_beyond_the_reference(&object, context),
            object,
            records_start_at,
            not_read_whole: None,
            read_whole: Vec::new(),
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
    read_apart: Object<'o>,
    records_start_at: Option<u64>,
    not_read_whole: Option<Unsupported>,
    read_whole: Vec<ObjectWindow>,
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
            if let Some(installer) = self.not_read_whole.take() {
                let named = Fact::Unsupported(installer);
                return Ok(Some(context.content_owed().named_by(named)));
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
                    self.step = Step::PlacesTheReferencePassesOver;
                    match self.records_start_at.filter(|_| self.left_to_the_format) {
                        Some(at) => {
                            let setup = self.read_by_the_format_from(at, context);
                            beyond_the_reference(setup, context)?.flatten()
                        }
                        None => None,
                    }
                }
                Step::PlacesTheReferencePassesOver => {
                    self.step = Step::Finished;
                    if context.content_the_reference_passes_over_is_scanned() {
                        let places = self.places_not_read();
                        if let Some(places) = beyond_the_reference(places, context)? {
                            self.step = Step::SetupsOnlyDebarFinds { places };
                        }
                    }
                    None
                }
                Step::SetupsOnlyDebarFinds { places } => {
                    let mut places = std::mem::take(places);
                    let setup = self.found_only_by_debar(&mut places, context);
                    let setup = beyond_the_reference(setup, context)?.flatten();
                    self.step = if setup.is_some() {
                        Step::SetupsOnlyDebarFinds { places }
                    } else {
                        if self.a_package_lies_beside_what_was_read() {
                            self.not_read_whole = Some(Unsupported::InstallShieldInstaller);
                        }
                        Step::Finished
                    };
                    setup
                }
                Step::Finished if self.not_read_whole.is_some() => None,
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
            if let Some(at) = self.records_start_at {
                let lead_to_the_end =
                    records_lead_to_the_end(&self.read_apart, at, &mut self.evidence);
                self.left_to_the_format =
                    beyond_the_reference(lead_to_the_end, context)?.unwrap_or(true);
            }
            return Ok(());
        }
        if let Step::Records(records) = &self.step {
            let end = records.next_at();
            let goes_on = self.the_installer_goes_on_at(end, context);
            self.left_to_the_format |= beyond_the_reference(goes_on, context)?.unwrap_or(true);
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

    fn the_installer_goes_on_at(
        &mut self,
        end: u64,
        context: &mut ModuleContext,
    ) -> Result<bool, InputError> {
        if let Some(starts_at) = self.records_start_at {
            self.read_whole.push(what_follows(starts_at, end));
        }
        let after_them = what_follows(end, self.end_of_what_starts_at(end)?);
        let unmarked = self.unmarked_files();
        Ok(
            match what_a_setup_is_followed_by(&self.read_apart, after_them, unmarked)? {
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
            },
        )
    }

    fn next_file_of_the_set(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Step::SetFiles(items, inflater) = &mut self.step else {
            return Ok(None);
        };
        let item = items.next(&self.cabinets)?;
        let last_name_at = items.last_name_at();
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
                    let left = self.a_cabinet_holds_data_left_unread(last_name_at, context);
                    self.left_to_the_format |=
                        contained_beyond_the_reference(FoundBy::DebarAlone, left, context)?
                            .unwrap_or(true);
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
            Records::starting_at(self.read_apart.clone(), at, LastRecord::MayEndTheObject);
        while to_the_end.next()?.is_some() {}
        Ok(to_the_end.next_at() > at)
    }

    fn a_cabinet_holds_data_left_unread(
        &self,
        last_name_at: u32,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        if !context.content_the_reference_passes_over_is_scanned() {
            return Ok(false);
        }
        if context.accounts().is_none() {
            return Ok(true);
        }
        let header = match self.header {
            Some(header) => Volume::read_from(&self.read_apart, FIRST_VOLUME, header)?,
            None => None,
        };
        let listed = match self.header {
            Some(header) => CabinetTables::listed_in(&self.read_apart, header)?,
            None => None,
        };
        let (Some(header), Some(mut listed)) = (header, listed) else {
            return Ok(true);
        };
        let mut tables = header.tables_as_read();
        listed.were_read_with_the_records(last_name_at);
        tables.were_read_up_to(listed.read_up_to_with_the_last_name()?);
        if tables.run_past_the_cabinet || self.holds_data_left_unread(&header, &tables, context)? {
            return Ok(true);
        }
        let mut place = 0usize;
        while let Some(window) = self.cabinets.at(place) {
            place = place.saturating_add(1);
            let Some(volume) = Volume::read_from(&self.read_apart, FIRST_VOLUME, window)? else {
                return Ok(true);
            };
            if self.holds_data_left_unread(&volume, &tables, context)? {
                return Ok(true);
            }
        }
        a_file_hides_behind_the_tables(&self.read_apart, &header, &tables, context)
    }

    fn holds_data_left_unread(
        &self,
        volume: &Volume,
        tables: &TablesRead,
        context: &ModuleContext,
    ) -> Result<bool, ModuleError> {
        let data = volume.where_data_may_lie(Some(tables), &self.read_apart, context.accounts())?;
        if holds_unlike_bytes(&self.read_apart, data.behind_the_header)? {
            return Ok(true);
        }
        let mut gaps = Gaps::however_small_in(data.beside_the_tables);
        while let Some(gap) = gaps.next(context)? {
            if holds_unlike_bytes(&self.read_apart, gap)? {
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
        let certificates_at = where_certificates_at_the_end_start(&self.read_apart)?;
        let Some(certificates_at) = certificates_at.filter(|starts_at| *starts_at >= at) else {
            return Ok(to_the_end);
        };
        let mut from_the_certificates = Records::starting_at(
            self.read_apart.clone(),
            certificates_at,
            LastRecord::MayEndTheObject,
        );
        Ok(match from_the_certificates.next()? {
            Some(_) => to_the_end,
            None => certificates_at,
        })
    }

    fn read_by_the_format_from(
        &mut self,
        at: u64,
        context: &ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, InputError> {
        if !context.content_the_reference_passes_over_is_scanned() {
            return Ok(None);
        }
        let to_the_end = self.end_of_what_starts_at(at)?;
        let marked = form_marked_at(&self.read_apart, at)?;
        let form = marked.unwrap_or(SetupForm::Records);
        let whole_ones_end_at = self.where_those_read_whole_end(at, form)?;
        let ends_at = match self.lies_in {
            LiesIn::AFileOfItsOwn => to_the_end.max(whole_ones_end_at.unwrap_or(to_the_end)),
            LiesIn::AnotherFile => whole_ones_end_at.unwrap_or(to_the_end),
        };
        if self.lies_in == LiesIn::AnotherFile
            && marked.is_some()
            && !self.is_read_whole_up_to(whole_ones_end_at, to_the_end)?
        {
            self.not_read_whole = Some(Unsupported::InstallShieldInstaller);
        }
        Ok(Some(setup_read_by_the_format(what_follows(at, ends_at))))
    }

    fn where_those_read_whole_end(
        &mut self,
        at: u64,
        form: SetupForm,
    ) -> Result<Option<u64>, InputError> {
        let ends_at = where_whole_setups_end(&self.read_apart, at, form)?;
        self.read_whole
            .extend(ends_at.map(|ends_at| what_follows(at, ends_at)));
        Ok(ends_at)
    }

    fn a_package_lies_beside_what_was_read(&self) -> bool {
        self.object
            .where_the_reference_found(ObjectKind::InstallShieldMsi)
            .any(|at| {
                !self
                    .read_whole
                    .iter()
                    .any(|read| (read.offset..read.end()).contains(&at))
            })
    }

    fn is_read_whole_up_to(
        &self,
        whole_ones_end_at: Option<u64>,
        to_the_end: u64,
    ) -> Result<bool, InputError> {
        let Some(ends_at) = whole_ones_end_at else {
            return Ok(false);
        };
        let after_them = what_follows(ends_at, to_the_end);
        nothing_but_padding_and_certificates(&self.read_apart, after_them)
    }

    fn unmarked_files(&self) -> UnmarkedFiles {
        if self.evidence.is_enough() {
            UnmarkedFiles::CountInAnInstaller
        } else {
            UnmarkedFiles::CountWhereTheyLeadToAMark
        }
    }

    fn places_not_read(&mut self) -> Result<BTreeSet<u64>, InputError> {
        let mut places: BTreeSet<u64> =
            places_an_install_shield_setup_is_looked_for(&self.read_apart)?
                .into_iter()
                .collect();
        let files_were_read_from_the_records = self.evidence.is_enough();
        for at in places.iter().copied().chain(self.records_start_at) {
            if form_marked_at(&self.read_apart, at)?.is_some() {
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
            let mut from_there = Records::starting_at(self.read_apart.clone(), *place, last_record);
            if let Some(record) = from_there.next()? {
                leading_to.push((*place, record.data));
            }
        }
        let mut records = Records::starting_at(self.read_apart.clone(), starts_at, last_record);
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
    ) -> Result<Option<ModuleOutput<'o>>, InputError> {
        while let Some(at) = places.pop_first() {
            let form = setup_starting_at(&self.read_apart, at, self.unmarked_files())?;
            if form.is_some() {
                self.evidence.a_mark_was_seen();
            }
            let is_read_by_the_format = match form {
                Some(form @ SetupForm::Package)
                    if is_opened_by_the_reference_at(&self.read_apart, at)? =>
                {
                    self.where_those_read_whole_end(at, form)?;
                    false
                }
                Some(SetupForm::Package) => true,
                Some(SetupForm::Stream) => true,
                Some(SetupForm::Records) => {
                    self.are_read_with_the_records_at(at, LastRecord::MayEndTheObject, places)?;
                    true
                }
                None => false,
            };
            if is_read_by_the_format {
                return self.read_by_the_format_from(at, context);
            }
        }
        Ok(None)
    }
}

fn beyond_the_reference<T>(
    read: Result<T, InputError>,
    context: &mut ModuleContext,
) -> Result<Option<T>, ModuleError> {
    let read = read.map_err(ModuleError::from);
    contained_beyond_the_reference(FoundBy::DebarAlone, read, context)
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

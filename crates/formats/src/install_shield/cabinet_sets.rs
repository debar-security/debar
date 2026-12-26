use debar_image::{FoundBy, ObjectKind};

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom, everything_in};
use crate::byte_store::{Production, released_unfinished};
use crate::context::{LARGEST_OBJECT_LEFT_UNSCANNED, ModuleContext};
use crate::install_shield::cabinet_files::{Extent, FileEnd, FileRead, FileReader};
use crate::install_shield::cabinet_tables::{
    COMMON_HEADER_BYTES, CabinetTables, Listed, ListedFile,
};
use crate::install_shield::cabinet_volumes::{
    FIRST_VOLUME, FileData, FileStart, TablesRead, Volume, Volumes,
};
use crate::install_shield::gaps::{Gaps, holds_unlike_bytes, scanned_by_debar_alone, what_follows};
use crate::install_shield::kept_cabinets::{Kept, KeptCabinet, KeptCabinets, SecondOfANumber};
use crate::install_shield::records::{EvidenceOfAnInstaller, LastRecord, NamedAs, Records};
use crate::install_shield::setups::{
    FollowedBy, UnmarkedFiles, setup_read_by_the_format, what_a_setup_is_followed_by,
};
use crate::limits::Limit;
use crate::module::{
    ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;

const ONLY_CABINET: u32 = 1;
const SHORTEST_STREAM_TOLD_FROM_NAMES: u64 = 64;

enum Step<'o> {
    Records(Records<'o>),
    Tables,
    Files {
        tables: Box<CabinetTables<'o>>,
        next: u32,
    },
    CabinetsWithNoFileRead {
        next: usize,
    },
    DataNoTableLists {
        next: usize,
    },
    GapsInItsData {
        next: usize,
    },
    Unlisted {
        window: ObjectWindow,
        lies_in: UnlistedIn,
    },
    Unread(Gaps),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnlistedIn {
    ACabinetWithoutTables,
    TheHeadersOfTheCabinetBefore(usize),
    AGapOfTheCabinetBefore(usize),
    BehindTheTablesOfTheCabinetBefore(usize),
}

pub struct CabinetSet<'o> {
    object: Object<'o>,
    header: Option<ObjectWindow>,
    cabinets: KeptCabinets,
    volumes: Volumes<'o>,
    reader: FileReader<'o>,
    stands_alone: bool,
    evidence: EvidenceOfAnInstaller,
    strings_hold_more_than_paths: bool,
    tables_read: Option<TablesRead>,
    gaps_in_the_data: Gaps,
    behind_the_tables: Vec<ObjectWindow>,
    step: Step<'o>,
}

impl<'o> CabinetSet<'o> {
    pub fn of_the_records_in(object: Object<'o>, context: &ModuleContext) -> Self {
        let records = Records::starting_at(object.clone(), 0, LastRecord::MayEndTheObject);
        Self::starting_with(object, context, Step::Records(records))
    }

    pub fn of_one_cabinet(object: Object<'o>, context: &ModuleContext) -> Self {
        let window = everything_in(&object);
        common_header_counts_as_read(window, context);
        let mut set = Self::starting_with(object, context, Step::Tables);
        set.header = Some(window);
        set.stands_alone = true;
        set.keep(ONLY_CABINET, window);
        set
    }

    fn starting_with(object: Object<'o>, context: &ModuleContext, step: Step<'o>) -> Self {
        Self {
            header: None,
            cabinets: KeptCabinets::none_yet(
                context.regenerated_reading(),
                SecondOfANumber::IsKept,
            ),
            volumes: Volumes::of(object.clone()),
            reader: FileReader::of(object.clone()),
            gaps_in_the_data: Gaps::in_the_window(ObjectWindow {
                offset: 0,
                length: 0,
            }),
            behind_the_tables: Vec::new(),
            object,
            stands_alone: false,
            evidence: EvidenceOfAnInstaller::none_yet(),
            strings_hold_more_than_paths: false,
            tables_read: None,
            step,
        }
    }

    fn keep(&mut self, number: u32, window: ObjectWindow) -> Kept {
        self.cabinets.keep(KeptCabinet {
            number,
            window,
            files_were_read_from_it: false,
        })
    }

    fn next_record(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Step::Records(records) = &mut self.step else {
            return Ok(None);
        };
        let Some(record) = records.next()? else {
            let after_them = what_follows(records.next_at(), everything_in(&self.object).end());
            self.cabinets.put_in_order_of_their_numbers();
            self.step = Step::Tables;
            let unmarked = UnmarkedFiles::CountInAnInstaller;
            let followed_by = what_a_setup_is_followed_by(&self.object, after_them, unmarked)?;
            let holds_what_is_no_record =
                self.strings_hold_more_than_paths || followed_by == FollowedBy::SomethingElse;
            if holds_what_is_no_record && self.evidence.is_enough() {
                context.reached_silently(Limit::DamagedStructure);
            }
            return Ok(match followed_by {
                FollowedBy::ASetup { itself, .. } => Some(setup_read_by_the_format(itself)),
                FollowedBy::NothingButPaddingAndCertificates | FollowedBy::SomethingElse => None,
            });
        };
        self.strings_hold_more_than_paths |= record.strings_hold_more_than_a_path;
        self.evidence.note(&record, &self.object)?;
        let kept = match record.named_as {
            NamedAs::TheHeader if self.header.is_none() => {
                common_header_counts_as_read(record.data, context);
                self.header = Some(record.data);
                Kept::Yes
            }
            NamedAs::TheCabinet(number) => self.keep(number, record.data),
            NamedAs::TheHeader | NamedAs::AnyOtherFile => Kept::TurnedAway,
        };
        Ok(match kept {
            Kept::Yes => None,
            Kept::NoRoom => {
                context.reached_silently(Limit::RegeneratedReadingMemory);
                None
            }
            Kept::TurnedAway => {
                (record.data.length > 0).then(|| scanned_by_debar_alone(record.data))
            }
        })
    }

    fn tables_opened(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        let header = self
            .header
            .or_else(|| self.cabinets.first_of_the_number(ONLY_CABINET));
        let tables = match header {
            Some(header) => CabinetTables::listed_in(&self.object, header)?,
            None => None,
        };
        if let (Some(header), Some(_)) = (header, &tables) {
            self.tables_read = Volume::read_from(&self.object, FIRST_VOLUME, header)?
                .map(|volume| volume.tables_as_read());
            if self
                .tables_read
                .is_some_and(|tables| tables.run_past_the_cabinet)
            {
                context.reached_silently(Limit::DamagedStructure);
            }
        }
        self.step = match tables {
            Some(tables) => Step::Files {
                tables: Box::new(tables),
                next: 0,
            },
            None if self.stands_alone => {
                context.reached_silently(Limit::MissingVolume);
                let window = everything_in(&self.object);
                match Volume::read_from(&self.object, FIRST_VOLUME, window)? {
                    Some(volume) => Step::Unlisted {
                        window: volume.data_of_whole_files(),
                        lies_in: UnlistedIn::ACabinetWithoutTables,
                    },
                    None => Step::DataNoTableLists { next: 0 },
                }
            }
            None => {
                if header.is_some() {
                    context.reached_silently(Limit::DamagedStructure);
                }
                Step::CabinetsWithNoFileRead { next: 0 }
            }
        };
        Ok(())
    }

    fn next_file(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Step::Files { tables, next } = &mut self.step else {
            return Ok(None);
        };
        let index = *next;
        *next = index.saturating_add(1);
        let listed = if index < tables.count {
            tables.file(index)?
        } else {
            if let Some(read) = &mut self.tables_read {
                read.were_read_up_to(tables.read_up_to_with_the_last_name()?);
            }
            self.step = Step::CabinetsWithNoFileRead { next: 0 };
            return Ok(None);
        };
        match listed {
            Listed::File(file) => self.file_handed_on(file, context),
            Listed::WithoutDataOfItsOwn => Ok(None),
            Listed::BeyondTheTables => {
                if let Some(read) = &mut self.tables_read {
                    read.were_read_up_to(tables.read_up_to_with_the_last_name()?);
                }
                context.reached_silently(Limit::DamagedStructure);
                self.step = Step::CabinetsWithNoFileRead { next: 0 };
                Ok(None)
            }
        }
    }

    fn file_handed_on(
        &mut self,
        file: ListedFile,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let start = self
            .volumes
            .data_of(file, &mut self.cabinets, context.accounts())?;
        let mut data = match start {
            FileStart::Here(data) => data,
            FileStart::BesideTheCabinets => return Ok(None),
            FileStart::InAMissingVolume => {
                context.reached_silently(Limit::MissingVolume);
                return Ok(None);
            }
        };
        if let Some(tables) = &mut self.tables_read {
            tables.list_data_at(data.starts_at());
        }
        if file.its_sizes_disagree() {
            context.reached_silently(Limit::DamagedStructure);
        }
        let owed = context.content_owed();
        if let Some(window) = data.as_one_window() {
            if window.length < file.length_in_the_cabinet() {
                context.reached_silently(Limit::DamagedStructure);
            }
            return Ok(Some(owed.handed_on_as(part_of_debars_own(
                PartBytes::Window {
                    offset: window.offset,
                    length: window.length,
                },
                None,
            ))));
        }
        let (read, production) = self.decoded(&mut data, Extent::AsListed, context)?;
        Ok(decoded_handed_on(*data, read, production, owed, context))
    }

    fn decoded(
        &mut self,
        data: &mut FileData<'o>,
        extent: Extent,
        context: &mut ModuleContext,
    ) -> Result<(FileRead, Box<dyn Production>), ModuleError> {
        let (reader, volumes, cabinets) = (&mut self.reader, &mut self.volumes, &mut self.cabinets);
        reader.write_at_most(most_written(context));
        let mut production = context.produce()?;
        if !data.file.is_compressed {
            let read = reader.stored(data, volumes, cabinets, production.as_mut())?;
            return Ok((read, production));
        }
        if let Some(read) =
            reader.in_chunks(data, volumes, cabinets, production.as_mut(), extent)?
        {
            return Ok((read, production));
        }
        released_unfinished(production);
        let mut production = context.produce()?;
        data.read_again_from_the_start(context.accounts());
        let read = reader.as_one_stream(data, volumes, cabinets, production.as_mut())?;
        Ok((read, production))
    }

    fn next_with_no_file_read(&mut self, context: &ModuleContext) -> Option<ModuleOutput<'o>> {
        let Step::CabinetsWithNoFileRead { next } = &mut self.step else {
            return None;
        };
        let place = *next;
        *next = place.saturating_add(1);
        let Some(window) = self.cabinets.at(place).filter(|_| !self.stands_alone) else {
            self.step = Step::DataNoTableLists { next: 0 };
            return None;
        };
        if !self.cabinets.no_file_was_read_from(place) {
            common_header_counts_as_read(window, context);
            return None;
        }
        Some(ModuleOutput::Part(part_of_debars_own(
            PartBytes::Window {
                offset: window.offset,
                length: window.length,
            },
            Some(ObjectKind::InstallShieldCabinet),
        )))
    }

    fn next_cabinet_with_unlisted_data(
        &mut self,
        next: usize,
        context: &ModuleContext,
    ) -> Result<(), ModuleError> {
        let header_by_itself = self
            .header
            .filter(|_| next == self.cabinets.count() && !self.stands_alone);
        let Some(window) = self.cabinets.at(next).or(header_by_itself) else {
            self.step = Step::Unread(Gaps::in_the_window(everything_in(&self.object)));
            return Ok(());
        };
        let next = next.saturating_add(1);
        self.step = match Volume::read_from(&self.object, FIRST_VOLUME, window)? {
            Some(volume) => {
                let data = volume.where_data_may_lie(
                    self.tables_read.as_ref(),
                    &self.object,
                    context.accounts(),
                )?;
                self.gaps_in_the_data = Gaps::however_small_in(data.beside_the_tables);
                self.behind_the_tables = match &self.tables_read {
                    Some(read) => volume.where_a_file_may_hide_behind_its_tables(
                        &self.object,
                        read,
                        context.accounts(),
                    )?,
                    None => Vec::new(),
                };
                if holds_unlike_bytes(&self.object, data.behind_the_header)? {
                    Step::Unlisted {
                        window: data.behind_the_header,
                        lies_in: UnlistedIn::TheHeadersOfTheCabinetBefore(next),
                    }
                } else {
                    Step::GapsInItsData { next }
                }
            }
            None => Step::DataNoTableLists { next },
        };
        Ok(())
    }

    fn next_gap_in_the_data(
        &mut self,
        next: usize,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if let Some(window) = self.behind_the_tables.pop() {
            self.step = Step::Unlisted {
                window,
                lies_in: UnlistedIn::BehindTheTablesOfTheCabinetBefore(next),
            };
            return Ok(());
        }
        self.step = if let Some(window) = self.gaps_in_the_data.next(context)? {
            if !holds_unlike_bytes(&self.object, window)? {
                counts_as_read(window, context);
                return Ok(());
            }
            context.reached_silently(Limit::DamagedStructure);
            if window.length <= LARGEST_OBJECT_LEFT_UNSCANNED {
                return Ok(());
            }
            Step::Unlisted {
                window,
                lies_in: UnlistedIn::AGapOfTheCabinetBefore(next),
            }
        } else {
            Step::DataNoTableLists { next }
        };
        Ok(())
    }

    fn next_unlisted(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Step::Unlisted { window, lies_in } = self.step else {
            return Ok(None);
        };
        self.step = match lies_in {
            UnlistedIn::ACabinetWithoutTables => Step::DataNoTableLists {
                next: self.cabinets.count(),
            },
            UnlistedIn::TheHeadersOfTheCabinetBefore(next)
            | UnlistedIn::AGapOfTheCabinetBefore(next)
            | UnlistedIn::BehindTheTablesOfTheCabinetBefore(next) => Step::GapsInItsData { next },
        };
        if window.length == 0 {
            return Ok(None);
        }
        let mut data = FileData::lying_in(self.object.clone(), window, context.accounts());
        if matches!(lies_in, UnlistedIn::BehindTheTablesOfTheCabinetBefore(_)) {
            let owed = context.content_owed();
            let Some((read, production)) = file_hidden_in(
                &mut data,
                &mut self.reader,
                &mut self.volumes,
                &mut self.cabinets,
                context,
            )?
            else {
                owed.was_never_of_this_format(
                    "what lies behind the tables of a cabinet is no file",
                );
                return Ok(None);
            };
            context.reached_silently(Limit::DamagedStructure);
            return Ok(decoded_handed_on(data, read, production, owed, context));
        }
        self.reader.write_at_most(most_written(context));
        let mut production = context.produce()?;
        let owed = context.content_owed();
        let in_chunks = self.reader.in_chunks(
            &mut data,
            &mut self.volumes,
            &mut self.cabinets,
            production.as_mut(),
            Extent::UpToAShortChunk,
        )?;
        if let Some(read) = in_chunks.filter(|read| read.data_used > 0) {
            self.step = Step::Unlisted {
                window: ObjectWindow {
                    offset: window.offset.saturating_add(read.data_used),
                    length: window.length.saturating_sub(read.data_used),
                },
                lies_in,
            };
            if matches!(lies_in, UnlistedIn::TheHeadersOfTheCabinetBefore(_)) {
                context.reached_silently(Limit::DamagedStructure);
            }
            return Ok(decoded_handed_on(data, read, production, owed, context));
        }
        released_unfinished(production);
        if matches!(lies_in, UnlistedIn::TheHeadersOfTheCabinetBefore(_)) {
            owed.was_never_of_this_format("what lies between the headers of a cabinet is no file");
            return Ok(None);
        }
        let mut production = context.produce()?;
        data.read_again_from_the_start(context.accounts());
        let read = self.reader.as_one_stream(
            &mut data,
            &mut self.volumes,
            &mut self.cabinets,
            production.as_mut(),
        )?;
        if lies_in != UnlistedIn::ACabinetWithoutTables && read.end == FileEnd::BeforeItsEnd {
            released_unfinished(production);
            context
                .left_out_under(Limit::DamagedStructure)
                .settles(owed);
            return Ok(Some(scanned_by_debar_alone(window)));
        }
        Ok(decoded_handed_on(data, read, production, owed, context))
    }
}

type HiddenFile = (FileRead, Box<dyn Production>);

fn file_hidden_in<'o>(
    data: &mut FileData<'o>,
    reader: &mut FileReader<'o>,
    volumes: &mut Volumes<'o>,
    cabinets: &mut KeptCabinets,
    context: &mut ModuleContext,
) -> Result<Option<HiddenFile>, ModuleError> {
    let length = data.left();
    reader.write_at_most(most_written(context));
    let mut production = context.produce()?;
    let in_chunks = reader.in_chunks(
        data,
        volumes,
        cabinets,
        production.as_mut(),
        Extent::UpToAShortChunk,
    )?;
    if let Some(read) = in_chunks
        && read.data_used > 0
        && production.length() > LARGEST_OBJECT_LEFT_UNSCANNED
    {
        return Ok(Some((read, production)));
    }
    released_unfinished(production);
    let mut production = context.produce()?;
    data.read_again_from_the_start(context.accounts());
    let read = reader.as_one_stream(data, volumes, cabinets, production.as_mut())?;
    let is_a_file = read.end == FileEnd::PastTheMostWritten
        || read.end == FileEnd::AsItsTablesSay
            && read.data_used == length
            && length >= SHORTEST_STREAM_TOLD_FROM_NAMES;
    if is_a_file && production.length() > LARGEST_OBJECT_LEFT_UNSCANNED {
        return Ok(Some((read, production)));
    }
    released_unfinished(production);
    Ok(None)
}

pub fn a_file_hides_behind_the_tables(
    object: &Object<'_>,
    volume: &Volume,
    tables: &TablesRead,
    context: &mut ModuleContext,
) -> Result<bool, ModuleError> {
    let mut reader = FileReader::of(object.clone());
    let mut volumes = Volumes::of(object.clone());
    let mut cabinets =
        KeptCabinets::none_yet(context.regenerated_reading(), SecondOfANumber::IsKept);
    for window in
        volume.where_a_file_may_hide_behind_its_tables(object, tables, context.accounts())?
    {
        let mut data = FileData::lying_in(object.clone(), window, None);
        let hidden = file_hidden_in(&mut data, &mut reader, &mut volumes, &mut cabinets, context)?;
        if let Some((_, production)) = hidden {
            released_unfinished(production);
            return Ok(true);
        }
    }
    Ok(false)
}

impl<'o> PartSource<'o> for CabinetSet<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let output = match &mut self.step {
                Step::Records(_) => self.next_record(context)?,
                Step::Tables => {
                    self.tables_opened(context)?;
                    None
                }
                Step::Files { .. } => self.next_file(context)?,
                Step::CabinetsWithNoFileRead { .. } => self.next_with_no_file_read(context),
                Step::Unlisted { .. } => self.next_unlisted(context)?,
                Step::DataNoTableLists { next } => {
                    let next = *next;
                    self.next_cabinet_with_unlisted_data(next, context)?;
                    None
                }
                Step::GapsInItsData { next } => {
                    let next = *next;
                    self.next_gap_in_the_data(next, context)?;
                    None
                }
                Step::Unread(gaps) => match gaps.next(context)? {
                    Some(gap) => Some(scanned_by_debar_alone(gap)),
                    None => return Ok(None),
                },
            };
            if output.is_some() {
                return Ok(output);
            }
        }
    }
}

fn counts_as_read(window: ObjectWindow, context: &ModuleContext) {
    if let Some(accounts) = context.accounts() {
        accounts.scanned_window(window);
    }
}

fn common_header_counts_as_read(cabinet: ObjectWindow, context: &ModuleContext) {
    counts_as_read(
        ObjectWindow {
            offset: cabinet.offset,
            length: cabinet.length.min(COMMON_HEADER_BYTES),
        },
        context,
    );
}

fn most_written(context: &ModuleContext) -> u64 {
    context
        .room_to_decode()
        .map_or(u64::MAX, |room| room.saturating_add(1))
}

const fn part_of_debars_own(bytes: PartBytes<'_>, kind: Option<ObjectKind>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind,
            found_by: FoundBy::DebarAlone,
        },
    }
}

fn decoded_handed_on<'o>(
    data: FileData<'o>,
    read: FileRead,
    production: Box<dyn Production>,
    owed: ContentOwed,
    context: &mut ModuleContext,
) -> Option<ModuleOutput<'o>> {
    if read.end == FileEnd::PastTheMostWritten
        && let Err(limit) = context.admit_a_part(production.length())
    {
        released_unfinished(production);
        context.left_out_under(limit).settles(owed);
        return None;
    }
    let ended = if read.end == FileEnd::BeforeItsEnd {
        context.reached_silently(if data.a_volume_is_missing {
            Limit::MissingVolume
        } else {
            Limit::DamagedStructure
        });
        DecodingEnd::BeforeIt
    } else {
        DecodingEnd::WhereTheFormatEndsIt
    };
    let lies = data.into_where_the_first_bytes_lie(read.data_used);
    Some(owed.handed_on_as(part_of_debars_own(
        PartBytes::Decoded {
            kept: production.finished(),
            from: ReadFrom::TheObject(Box::new(lies)),
            ended,
        },
        None,
    )))
}

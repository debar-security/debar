use debar_image::{FoundBy, ObjectKind};

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom, everything_in};
use crate::byte_store::{Production, released_unfinished};
use crate::context::ModuleContext;
use crate::install_shield::cabinet_files::{Extent, FileEnd, FileRead, FileReader};
use crate::install_shield::cabinet_tables::{
    COMMON_HEADER_BYTES, CabinetTables, Listed, ListedFile,
};
use crate::install_shield::cabinet_volumes::{FIRST_VOLUME, FileData, FileStart, Volume, Volumes};
use crate::install_shield::gaps::{
    Gaps, holds_more_than_padding, scanned_by_debar_alone, what_follows,
};
use crate::install_shield::kept_cabinets::{Kept, KeptCabinet, KeptCabinets, SecondOfANumber};
use crate::install_shield::records::{LastRecord, NamedAs, Records};
use crate::install_shield::setups::{
    FollowedBy, setup_read_by_the_format, what_a_setup_is_followed_by,
};
use crate::limits::Limit;
use crate::module::{
    ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;

const ONLY_CABINET: u32 = 1;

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
    AGapOfTheCabinetBefore(usize),
}

pub struct CabinetSet<'o> {
    object: Object<'o>,
    header: Option<ObjectWindow>,
    cabinets: KeptCabinets,
    volumes: Volumes<'o>,
    reader: FileReader<'o>,
    stands_alone: bool,
    gaps_in_the_data: Gaps,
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
            object,
            stands_alone: false,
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
            return Ok(
                match what_a_setup_is_followed_by(&self.object, after_them)? {
                    FollowedBy::ASetup { itself, .. } => Some(setup_read_by_the_format(itself)),
                    FollowedBy::NothingButPaddingAndCertificates => None,
                    FollowedBy::SomethingElse => {
                        context.reached_silently(Limit::DamagedStructure);
                        None
                    }
                },
            );
        };
        if record.strings_hold_more_than_a_path {
            context.reached_silently(Limit::DamagedStructure);
        }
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
            self.step = Step::CabinetsWithNoFileRead { next: 0 };
            return Ok(None);
        };
        match listed {
            Listed::File(file) => self.file_handed_on(file, context),
            Listed::WithoutDataOfItsOwn => Ok(None),
            Listed::BeyondTheTables => {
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

    fn next_cabinet_with_unlisted_data(&mut self, next: usize) -> Result<(), ModuleError> {
        let Some(window) = self.cabinets.at(next) else {
            self.step = Step::Unread(Gaps::in_the_window(everything_in(&self.object)));
            return Ok(());
        };
        let next = next.saturating_add(1);
        self.step = match Volume::read_from(&self.object, FIRST_VOLUME, window)? {
            Some(volume) => {
                self.gaps_in_the_data =
                    Gaps::in_both_windows(volume.everything_beside_its_headers());
                Step::GapsInItsData { next }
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
        self.step = if let Some(window) = self.gaps_in_the_data.next(context)? {
            if !holds_more_than_padding(&self.object, window)? {
                counts_as_read(window, context);
                return Ok(());
            }
            context.reached_silently(Limit::DamagedStructure);
            Step::Unlisted {
                window,
                lies_in: UnlistedIn::AGapOfTheCabinetBefore(next),
            }
        } else {
            if self.gaps_in_the_data.passed_over_a_few_bytes() {
                context.reached_silently(Limit::DamagedStructure);
            }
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
            UnlistedIn::AGapOfTheCabinetBefore(next) => Step::GapsInItsData { next },
        };
        if window.length == 0 {
            return Ok(None);
        }
        let mut data = FileData::lying_in(self.object.clone(), window, context.accounts());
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
            return Ok(decoded_handed_on(data, read, production, owed, context));
        }
        released_unfinished(production);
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
                    self.next_cabinet_with_unlisted_data(next)?;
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

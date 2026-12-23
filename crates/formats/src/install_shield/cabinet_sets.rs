use debar_image::{FoundBy, ObjectKind};

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom, everything_in};
use crate::byte_store::{Production, released_unfinished};
use crate::context::ModuleContext;
use crate::install_shield::cabinet_files::{Extent, FileEnd, FileRead, FileReader};
use crate::install_shield::cabinet_tables::{CabinetTables, Listed, ListedFile};
use crate::install_shield::cabinet_volumes::{FileData, FileStart, Volumes};
use crate::install_shield::gaps::{Gaps, scanned_by_debar_alone};
use crate::install_shield::kept_cabinets::{Kept, KeptCabinet, KeptCabinets, SecondOfANumber};
use crate::install_shield::records::{LastRecord, NamedAs, Records};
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
    Unread,
    Unlisted {
        window: ObjectWindow,
        lies_in: UnlistedIn,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnlistedIn {
    ACabinetWithoutTables,
    AGap,
}

pub struct CabinetSet<'o> {
    object: Object<'o>,
    header: Option<ObjectWindow>,
    cabinets: KeptCabinets,
    volumes: Volumes<'o>,
    reader: FileReader<'o>,
    stands_alone: bool,
    gaps: Gaps,
    step: Step<'o>,
}

impl<'o> CabinetSet<'o> {
    pub fn of_the_records_in(object: Object<'o>, context: &ModuleContext) -> Self {
        let records = Records::starting_at(object.clone(), 0, LastRecord::MayEndTheObject);
        Self::starting_with(object, context, Step::Records(records))
    }

    pub fn of_one_cabinet(object: Object<'o>, context: &ModuleContext) -> Self {
        let window = everything_in(&object);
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
            gaps: Gaps::in_the_window(everything_in(&object)),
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
            self.cabinets.put_in_order_of_their_numbers();
            self.step = Step::Tables;
            return Ok(None);
        };
        let kept = match record.named_as() {
            NamedAs::TheHeader if self.header.is_none() => {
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
                match Volumes::window_of_whole_files(&self.object, everything_in(&self.object))? {
                    Some(window) => Step::Unlisted {
                        window,
                        lies_in: UnlistedIn::ACabinetWithoutTables,
                    },
                    None => Step::Unread,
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
            FileStart::OutsideTheCabinets => return Ok(None),
            FileStart::InAMissingVolume => {
                context.reached_silently(Limit::MissingVolume);
                return Ok(None);
            }
        };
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

    fn next_with_no_file_read(&mut self) -> Option<ModuleOutput<'o>> {
        let Step::CabinetsWithNoFileRead { next } = &mut self.step else {
            return None;
        };
        let place = *next;
        *next = place.saturating_add(1);
        let Some(window) = self.cabinets.at(place).filter(|_| !self.stands_alone) else {
            self.step = Step::Unread;
            return None;
        };
        self.cabinets.no_file_was_read_from(place).then(|| {
            ModuleOutput::Part(part_of_debars_own(
                PartBytes::Window {
                    offset: window.offset,
                    length: window.length,
                },
                Some(ObjectKind::InstallShieldCabinet),
            ))
        })
    }

    fn next_unlisted(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Step::Unlisted { window, lies_in } = self.step else {
            return Ok(None);
        };
        let mut data = FileData::lying_in(self.object.clone(), window, context.accounts());
        self.reader.write_at_most(most_written(context));
        let mut production = context.produce()?;
        let read = self.reader.in_chunks(
            &mut data,
            &mut self.volumes,
            &mut self.cabinets,
            production.as_mut(),
            Extent::UpToAShortChunk,
        )?;
        let owed = context.content_owed();
        if let Some(read) = read.filter(|read| read.data_used > 0) {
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
        self.step = Step::Unread;
        if lies_in == UnlistedIn::AGap || window.length == 0 {
            owed.was_never_of_this_format("the gap holds no chunk where it starts");
            return Ok((window.length > 0).then(|| scanned_by_debar_alone(window)));
        }
        let mut production = context.produce()?;
        data.read_again_from_the_start(context.accounts());
        let read = self.reader.as_one_stream(
            &mut data,
            &mut self.volumes,
            &mut self.cabinets,
            production.as_mut(),
        )?;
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
                Step::CabinetsWithNoFileRead { .. } => self.next_with_no_file_read(),
                Step::Unlisted { .. } => self.next_unlisted(context)?,
                Step::Unread => {
                    let Some(window) = self.gaps.next(context)? else {
                        return Ok(None);
                    };
                    self.step = Step::Unlisted {
                        window,
                        lies_in: UnlistedIn::AGap,
                    };
                    None
                }
            };
            if output.is_some() {
                return Ok(output);
            }
        }
    }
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

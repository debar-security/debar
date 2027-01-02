use debar_image::{FoundBy, ObjectKind};
use debar_platform::input::ObjectBytes as _;

use crate::apple_disk_image::trailer::Trailer;
use crate::byte_store::StoreError;
use crate::charged_list::{ChargedItems, ChargedList};
use crate::context::{ContentBeingScanned, ModuleContext, PartOutcome, PartitionTablesOpened};
use crate::facts::{Fact, LeftByASwitch, PartitionTable};
use crate::file_system_volume::{FileSystemVolume, is_a_disc};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::module::{
    ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::partition_kind::partition_kind;
use crate::partition_tables::bytes_left_over::BytesLeftOver;
use crate::partition_tables::everything_listed::{EverythingListed, TablesToRead};
use crate::partition_tables::sound_disk::{SoundDisk, holds_a_guid_table_that_leads_nowhere};
use crate::partition_tables::walk::{Listed, WalkAsTheReferenceReads};
use crate::tables_read::TablesRead;
use crate::want_of_work::left_out_for_want_of_work;

const UNITS_FOR_A_WINDOW: u64 = 8;

pub struct DiskOpened<'o> {
    disk: Object<'o>,
    walk: Option<WalkAsTheReferenceReads>,
    left_unopened: Vec<ModuleOutput<'o>>,
    tables_unless_sound: Vec<PartitionTable>,
    tables_read: TablesRead,
    memory: BoundedMemory,
    last_handed_on: Option<ObjectWindow>,
    handed_on: ChargedList<ObjectWindow>,
    then: Then,
}

enum Then {
    ReadEverything(TablesToRead, PartitionTablesOpened),
    NameTheTablesUnlessSound,
    HandOnPartitions {
        partitions: ChargedItems<ObjectWindow>,
        left_over: BytesLeftOver,
    },
    HandOnWhatIsLeftOver(BytesLeftOver),
    Finish,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reads {
    OnlyAsTheReferenceDoes,
    NoTableDebarOpens,
    Everything(TablesToRead, PartitionTablesOpened),
}

impl<'o> DiskOpened<'o> {
    pub fn read(
        disk: Object<'o>,
        walk: Option<WalkAsTheReferenceReads>,
        reads: Reads,
        context: &ModuleContext,
    ) -> Self {
        Self {
            disk,
            walk,
            left_unopened: Vec::new(),
            tables_unless_sound: Vec::new(),
            tables_read: context.tables_read().clone(),
            memory: context.regenerated_reading().clone(),
            last_handed_on: None,
            handed_on: ChargedList::within(context.regenerated_reading()),
            then: match reads {
                Reads::OnlyAsTheReferenceDoes => Then::Finish,
                Reads::NoTableDebarOpens => Then::NameTheTablesUnlessSound,
                Reads::Everything(tables, opened) => Then::ReadEverything(tables, opened),
            },
        }
    }

    pub fn naming(
        self,
        volume: Option<FileSystemVolume>,
        tables: Vec<PartitionTable>,
        left_by_a_switch: Vec<LeftByASwitch>,
    ) -> Self {
        let named = volume.map(Fact::UnopenedVolume).map(ModuleOutput::Fact);
        Self {
            left_unopened: left_by_a_switch
                .into_iter()
                .map(ModuleOutput::SwitchedOff)
                .chain(named)
                .collect(),
            tables_unless_sound: tables,
            ..self
        }
    }

    fn name_the_tables(&mut self) {
        let tables = std::mem::take(&mut self.tables_unless_sound);
        self.left_unopened.extend(
            tables
                .into_iter()
                .map(Fact::MarkedPartitionTable)
                .map(ModuleOutput::Fact),
        );
    }

    fn name_the_tables_unless_sound(
        &mut self,
        listed: &[ObjectWindow],
        image: Option<&Trailer>,
        memory: &BoundedMemory,
    ) -> Result<(), ModuleError> {
        if self.tables_unless_sound.is_empty() {
            return Ok(());
        }
        let image = image.filter(|image| image.property_list_within(&self.disk).is_some());
        let starts_a_disk_kept_elsewhere = image.is_some_and(Trailer::leaves_runs_out)
            && listed.is_empty()
            && self.tables_unless_sound == [PartitionTable::Guid]
            && holds_a_guid_table_that_leads_nowhere(&self.disk)?;
        if starts_a_disk_kept_elsewhere {
            self.tables_unless_sound.clear();
            return Ok(());
        }
        let stored_as_it_is = image.map_or(self.disk.length(), |image| {
            image
                .data_fork_within()
                .map_or(0, |data_fork| data_fork.end())
        });
        let Some(disk) = self.disk.window(0, stored_as_it_is) else {
            return Ok(());
        };
        let sound = SoundDisk::read_alike_by_every_reader(&disk, u64::MAX, memory)?;
        let Some(sound) = sound.filter(|sound| sound.lists_no_partition_beside(listed)) else {
            return Ok(());
        };
        if sound.holds_a_partition_none_recognises(&disk)? {
            self.left_unopened
                .push(ModuleOutput::Fact(Fact::ListedPartitionNoneRecognises));
        }
        self.tables_unless_sound.clear();
        Ok(())
    }

    fn next_as_the_reference_reads(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let before = self.last_handed_on.take();
        if matches!(context.last_part(), Some(PartOutcome::Refused(_))) && before.is_some() {
            self.walk = None;
        } else if let Some(before) = before {
            self.tables_read
                .hands_on_as_the_reference_reads(before, &self.memory);
            if !self.handed_on.pushed(before) {
                context.reached_beyond_the_reference(
                    Limit::RegeneratedReadingMemory.of_extra_content(),
                );
            }
        }
        while let Some(walk) = &mut self.walk {
            let Some(listed) = walk.next(&self.disk)? else {
                self.walk = None;
                break;
            };
            let (Listed::BootSector(window) | Listed::Partition(window)) = listed;
            if context.content_being_scanned() == ContentBeingScanned::Extra
                && (window.length == self.disk.length()
                    || self.is_handed_on_already(window, TablesRead::hands_on_already)?)
            {
                continue;
            }
            let kind = match listed {
                Listed::BootSector(_) => None,
                Listed::Partition(window) => Some(self.kind_of(window, context)?),
            };
            self.last_handed_on = Some(window);
            return Ok(Some(handed_on(
                window,
                kind,
                FoundBy::TheReference,
                context,
            )));
        }
        Ok(None)
    }

    fn kind_of(
        &self,
        window: ObjectWindow,
        context: &ModuleContext,
    ) -> Result<ObjectKind, ModuleError> {
        self.disk
            .window(window.offset, window.length)
            .map_or(Ok(ObjectKind::AnyPartition), |partition| {
                partition_kind(&partition, context)
            })
    }

    fn next_beyond_the_reference(
        &mut self,
        context: &mut ModuleContext,
        beyond: &ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            match std::mem::replace(&mut self.then, Then::Finish) {
                Then::ReadEverything(tables, opened) => {
                    self.disk = self.disk.clone().read_again_and_metered_by(beyond.work());
                    let read = self.everything_read((tables, opened), context, beyond);
                    self.name_the_tables();
                    self.then = read?;
                    if let Some(named) = self.left_unopened.pop() {
                        return Ok(Some(named));
                    }
                }
                Then::NameTheTablesUnlessSound => {
                    self.disk = self.disk.clone().read_again_and_metered_by(beyond.work());
                    let judged =
                        self.name_the_tables_unless_sound(&[], None, beyond.regenerated_reading());
                    self.name_the_tables();
                    judged?;
                    return Ok(self.left_unopened.pop());
                }
                Then::HandOnPartitions {
                    mut partitions,
                    left_over,
                } => {
                    let Some(window) = partitions.next() else {
                        self.then = Then::HandOnWhatIsLeftOver(left_over);
                        continue;
                    };
                    self.then = Then::HandOnPartitions {
                        partitions,
                        left_over,
                    };
                    if self.was_handed_on(window)?
                        || self.is_handed_on_already(
                            window,
                            TablesRead::hands_on_already_apart_from_everything_listed,
                        )?
                    {
                        continue;
                    }
                    let kind = Some(self.kind_of(window, context)?);
                    return Ok(Some(handed_on(window, kind, FoundBy::DebarAlone, context)));
                }
                Then::HandOnWhatIsLeftOver(mut left_over) => {
                    let Some(window) = left_over.next(&self.disk)? else {
                        return Ok(None);
                    };
                    self.then = Then::HandOnWhatIsLeftOver(left_over);
                    return Ok(Some(handed_on(window, None, FoundBy::DebarAlone, context)));
                }
                Then::Finish => return Ok(None),
            }
        }
    }

    fn everything_read(
        &mut self,
        (tables, opened): (TablesToRead, PartitionTablesOpened),
        context: &mut ModuleContext,
        beyond: &ModuleContext,
    ) -> Result<Then, ModuleError> {
        let memory = beyond.regenerated_reading();
        let image = Trailer::of(&self.disk)?;
        let mut listed =
            EverythingListed::on(&self.disk, image.as_ref(), (tables, opened), memory)?;
        if listed.is_damaged {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        self.handed_on
            .sort_by_key(|window| (window.offset, window.length));
        self.handed_on
            .join_neighbours(|before, next| before == next);
        let cuts = listed.tables.len().saturating_mul(2);
        let windows = listed
            .partitions
            .len()
            .saturating_add(listed.partitions_read_another_way.len())
            .saturating_add(self.handed_on.len())
            .saturating_add(cuts);
        let halvings = u64::from(windows.checked_ilog2().unwrap_or(0)).saturating_add(1);
        self.disk.work().charge_within_the_budget(
            u64::try_from(windows)
                .unwrap_or(u64::MAX)
                .saturating_mul(halvings)
                .saturating_mul(UNITS_FOR_A_WINDOW),
        )?;
        let mut scanned = ChargedList::within(memory);
        let listed_or_handed_on = || {
            listed
                .partitions
                .as_slice()
                .iter()
                .chain(self.handed_on.as_slice())
        };
        let first_behind_the_start = listed_or_handed_on()
            .map(|window| window.offset)
            .filter(|offset| *offset > 0)
            .min();
        let starts_with_a_disc = is_a_disc(&self.disk)?;
        let holds_others = |window: &ObjectWindow| {
            window.offset == 0
                && !starts_with_a_disc
                && first_behind_the_start.is_some_and(|first| first < window.end())
        };
        for window in listed_or_handed_on().filter(|window| !holds_others(window)) {
            if !scanned.pushed(*window) {
                return Err(no_room_for_the_list());
            }
        }
        if let Some(image) = &image {
            let trailer = ObjectWindow {
                offset: image.starts_at,
                length: self.disk.length().saturating_sub(image.starts_at),
            };
            let has_room = [
                image.data_fork_within(),
                image.property_list_within(&self.disk),
            ]
            .into_iter()
            .flatten()
            .fold(scanned.pushed(trailer), |has_room, window| {
                has_room && listed.tables.pushed(window)
            });
            if !has_room {
                return Err(no_room_for_the_list());
            }
            if let Some(accounts) = context.accounts() {
                accounts.scanned_window(trailer);
            }
        }
        for window in listed.partitions_read_another_way.into_items() {
            if !listed.partitions.pushed(window) {
                return Err(no_room_for_the_list());
            }
        }
        listed
            .partitions
            .sort_by_key(|window| (window.offset, window.length));
        listed
            .partitions
            .join_neighbours(|before, next| before == next);
        if tables == TablesToRead::OnTheWholeDisk && !listed.is_damaged {
            self.name_the_tables_unless_sound(
                listed.partitions.as_slice(),
                image.as_ref(),
                memory,
            )?;
        }
        self.tables_read
            .hands_on_everything_listed(listed.partitions.as_slice(), memory);
        Ok(Then::HandOnPartitions {
            partitions: listed.partitions.into_items(),
            left_over: BytesLeftOver::outside(scanned, listed.tables, ChargedList::within(memory))
                .ok_or_else(no_room_for_the_list)?,
        })
    }

    fn is_handed_on_already(
        &self,
        window: ObjectWindow,
        of: impl Fn(&TablesRead, ObjectWindow) -> bool,
    ) -> Result<bool, ModuleError> {
        self.disk
            .work()
            .charge_within_the_budget(self.tables_read.looks_to_find_a_window())?;
        Ok(of(&self.tables_read, window))
    }

    fn was_handed_on(&self, window: ObjectWindow) -> Result<bool, ModuleError> {
        self.disk
            .work()
            .charge_within_the_budget(UNITS_FOR_A_WINDOW)?;
        Ok(self
            .handed_on
            .as_slice()
            .binary_search_by_key(&(window.offset, window.length), |handed| {
                (handed.offset, handed.length)
            })
            .is_ok())
    }
}

impl<'o> PartSource<'o> for DiskOpened<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(output) = self.next_as_the_reference_reads(context)? {
            return Ok(Some(output));
        }
        if let Some(left_unopened) = self.left_unopened.pop() {
            return Ok(Some(left_unopened));
        }
        if matches!(self.then, Then::Finish) {
            return Ok(None);
        }
        let Some(beyond) = context.beyond_the_reference() else {
            self.then = Then::Finish;
            self.name_the_tables();
            if context.content_the_reference_passes_over_is_scanned() {
                let owed = context.content_owed();
                context
                    .left_out_where_found(FoundBy::DebarAlone, Limit::AddedScanTime)
                    .settles(owed);
            }
            return Ok(self.left_unopened.pop());
        };
        let next = self.next_beyond_the_reference(context, &beyond);
        context.name_what_was_left_out_of(beyond);
        match next {
            Ok(next) => Ok(next),
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                self.then = Then::Finish;
                context.reached_beyond_the_reference(limit.of_extra_content());
                Ok(self.left_unopened.pop())
            }
            Err(error) => {
                self.then = Then::Finish;
                left_out_for_want_of_work(error, context)?;
                Ok(self.left_unopened.pop())
            }
        }
    }
}

const fn no_room_for_the_list() -> ModuleError {
    ModuleError::Store(StoreError::Refused(Limit::RegeneratedReadingMemory))
}

fn handed_on<'o>(
    window: ObjectWindow,
    kind: Option<ObjectKind>,
    found_by: FoundBy,
    context: &ModuleContext,
) -> ModuleOutput<'o> {
    context.content_owed().handed_on_as(Part {
        bytes: PartBytes::Window {
            offset: window.offset,
            length: window.length,
        },
        role: PartRole::Child { kind, found_by },
    })
}

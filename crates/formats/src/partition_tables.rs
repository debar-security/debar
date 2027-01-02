mod apple_map;
mod apple_map_walk;
mod boot_record;
mod boot_record_walk;
mod bytes_left_over;
mod disk_opened;
mod everything_listed;
mod guid_header;
mod guid_table_walk;
mod linux_kernel;
mod marks;
mod sound_disk;
mod tables_marked;
mod walk;

use debar_image::{EngineFeature, ObjectKind};
use debar_platform::input::InputError;

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::ModuleContext;
use crate::facts::{LeftByASwitch, PartitionTable};
use crate::file_system_volume::volume_told_by_its_boot_sector;
use crate::formats::Format;
use crate::module::{
    AfterTheEntry, ContainerEntry, FeatureSwitch, FormatModule, HeaderCheck, ModuleError,
    ModuleOutput, ObjectWindow, OpenedByAMarkAlone, PartSource, Stage, nothing_left_unopened,
};
use crate::object::Object;
use crate::partition_tables::apple_map_walk::AppleMapWalk;
use crate::partition_tables::boot_record::{
    FirstSector, SECTOR_BYTES, first_sector_as_the_reference_checks_it,
};
use crate::partition_tables::boot_record_walk::BootRecordWalk;
use crate::partition_tables::disk_opened::{DiskOpened, Reads};
use crate::partition_tables::everything_listed::{
    TablesToRead, holds_a_guid_header, holds_a_partition_table, tables_left_by_a_switch,
};
use crate::partition_tables::guid_header::is_marked_at;
use crate::partition_tables::guid_table_walk::GuidTableWalk;
pub use crate::partition_tables::marks::holds_the_mark_of_a_partition_table;
pub use crate::partition_tables::sound_disk::SoundDisk;
use crate::partition_tables::sound_disk::{
    is_a_marked_piece_that_leads_nowhere, is_a_piece_that_leads_nowhere,
};
pub use crate::partition_tables::tables_marked::tables_marked_and_not_left_by_a_switch;
use crate::partition_tables::walk::WalkAsTheReferenceReads;
use crate::where_it_ends::WhereItEnds;

pub struct DisksWithPartitionTables {
    kinds: &'static [ObjectKind],
    stage: Stage,
    feature: EngineFeature,
    disks: Disks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disks {
    StartingWithABootRecord,
    WithAGuidTableOfSmallSectors,
    WithAGuidTableOfLargerSectors,
    WithAnAppleMap,
    OfAnyKind,
}

pub static MASTER_BOOT_RECORDS: DisksWithPartitionTables = DisksWithPartitionTables {
    kinds: &[ObjectKind::MasterBootRecord],
    stage: Stage::WhereItsMarkIsFound,
    feature: EngineFeature::ArchiveMbr,
    disks: Disks::StartingWithABootRecord,
};

pub static GUID_PARTITION_TABLES: DisksWithPartitionTables = DisksWithPartitionTables {
    kinds: &[ObjectKind::GuidPartitionTable],
    stage: Stage::BeforeOwnBytes,
    feature: EngineFeature::ArchiveGpt,
    disks: Disks::WithAGuidTableOfSmallSectors,
};

pub static GUID_PARTITION_TABLES_OF_LARGER_SECTORS: DisksWithPartitionTables =
    DisksWithPartitionTables {
        kinds: &[ObjectKind::GuidPartitionTable],
        stage: Stage::WhereItsMarkIsFound,
        feature: EngineFeature::ArchiveGpt,
        disks: Disks::WithAGuidTableOfLargerSectors,
    };

pub static APPLE_PARTITION_MAPS: DisksWithPartitionTables = DisksWithPartitionTables {
    kinds: &[ObjectKind::ApplePartitionMap],
    stage: Stage::BeforeOwnBytes,
    feature: EngineFeature::ArchiveApm,
    disks: Disks::WithAnAppleMap,
};

pub static DISKS_OF_ANY_KIND: DisksWithPartitionTables = DisksWithPartitionTables {
    kinds: &[],
    stage: Stage::AfterOwnBytes,
    feature: EngineFeature::ArchiveMbr,
    disks: Disks::OfAnyKind,
};

pub const FORMAT: Format = Format {
    name: "partition_tables",
    kinds: &[
        ObjectKind::GuidPartitionTable,
        ObjectKind::ApplePartitionMap,
        ObjectKind::MasterBootRecord,
    ],
    found_inside: &[],
    opened_by: &[
        &MASTER_BOOT_RECORDS,
        &GUID_PARTITION_TABLES,
        &GUID_PARTITION_TABLES_OF_LARGER_SECTORS,
        &APPLE_PARTITION_MAPS,
    ],
    ends: WhereItEnds::NotTold {
        because: "a volume or partition is as long as the bytes that hold it",
    },
    marked_away_from_its_first_byte: None,
};

impl Disks {
    fn are_opened_here(
        self,
        disk: &Object<'_>,
        context: &ModuleContext,
    ) -> Result<bool, InputError> {
        Ok(match self {
            Self::OfAnyKind => !context.tables_read().is_everything(),
            Self::WithAGuidTableOfSmallSectors => is_marked_at(disk, SECTOR_BYTES)?,
            Self::WithAGuidTableOfLargerSectors => !is_marked_at(disk, SECTOR_BYTES)?,
            Self::StartingWithABootRecord | Self::WithAnAppleMap => true,
        })
    }

    fn walk_as_the_reference_reads(
        self,
        disk: &Object<'_>,
    ) -> Result<Option<WalkAsTheReferenceReads>, InputError> {
        Ok(match self {
            Self::StartingWithABootRecord => match first_sector_as_the_reference_checks_it(disk)? {
                FirstSector::ListsPartitions(record) => Some(WalkAsTheReferenceReads::BootRecord(
                    BootRecordWalk::of(record),
                )),
                FirstSector::StandsForAGuidTable | FirstSector::IsNoTable => None,
            },
            Self::WithAGuidTableOfSmallSectors | Self::WithAGuidTableOfLargerSectors => {
                GuidTableWalk::of(disk)?.map(WalkAsTheReferenceReads::GuidTables)
            }
            Self::WithAnAppleMap => AppleMapWalk::of(disk)?.map(WalkAsTheReferenceReads::AppleMap),
            Self::OfAnyKind => None,
        })
    }
}

impl FormatModule for DisksWithPartitionTables {
    fn kinds(&self) -> &[ObjectKind] {
        self.kinds
    }

    fn stage(&self) -> Stage {
        self.stage
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        if self.disks == Disks::OfAnyKind {
            AccountsForItself::ByItsParts
        } else {
            AccountsForItself::ByItsPartsAndItsBytesInUse(self)
        }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        (self.disks != Disks::OfAnyKind).then_some(FeatureSwitch {
            feature: self.feature,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        disk: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        if !self.disks.are_opened_here(&disk, context)? {
            return Ok(Box::new(NothingToRead));
        }
        let walk = self.disks.walk_as_the_reference_reads(&disk)?;
        let tables_read = context.tables_read();
        let was_read_in_full = tables_read.is_everything();
        let tables = if tables_read.is_everything_at_the_start() {
            TablesToRead::AtItsEnd
        } else {
            TablesToRead::OnTheWholeDisk
        };
        if was_read_in_full || !context.content_the_reference_passes_over_is_scanned() {
            return Ok(Box::new(DiskOpened::read(
                disk,
                walk,
                Reads::OnlyAsTheReferenceDoes,
                context,
            )));
        }
        let opened = context.content_switches().partition_tables;
        let left_by_a_switch = tables_left_by_a_switch(&disk, tables, opened)?;
        let holds_tables = holds_a_partition_table(&disk, tables, opened)?;
        let volume = volume_told_by_its_boot_sector(&disk)?;
        let mut named = tables_named_unless_sound(&disk, tables, &left_by_a_switch)?;
        if !named.is_empty() && !holds_tables && is_a_piece_that_leads_nowhere(&disk)? {
            named.clear();
        }
        if holds_tables || !left_by_a_switch.is_empty() {
            context.reads_every_table_of_the_object();
        } else if !named.is_empty() {
            context.judges_the_tables_of_the_object();
        }
        Ok(Box::new(
            DiskOpened::read(
                disk,
                walk,
                if holds_tables {
                    Reads::Everything(tables, opened)
                } else if !named.is_empty() {
                    Reads::NoTableDebarOpens
                } else {
                    Reads::OnlyAsTheReferenceDoes
                },
                context,
            )
            .naming(volume, named, left_by_a_switch),
        ))
    }

    fn header_check(
        &self,
        from: &Object<'_>,
        _entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<HeaderCheck, ModuleError> {
        if self.disks != Disks::StartingWithABootRecord {
            return Ok(HeaderCheck::NotNeeded);
        }
        Ok(match first_sector_as_the_reference_checks_it(from)? {
            FirstSector::ListsPartitions(_) | FirstSector::StandsForAGuidTable => {
                HeaderCheck::HoldsToTheEnd
            }
            FirstSector::IsNoTable => HeaderCheck::HoldsNothingOfItsFormat {
                because: "the mark of an MBR whose partitions do not check out",
            },
        })
    }

    fn refined_kind(
        &self,
        object: &Object<'_>,
        typed_as: ObjectKind,
        _entries: &mut dyn FnMut(ContainerEntry) -> AfterTheEntry,
    ) -> Result<Option<ObjectKind>, ModuleError> {
        if typed_as != ObjectKind::MasterBootRecord || self.disks != Disks::StartingWithABootRecord
        {
            return Ok(None);
        }
        Ok(
            (first_sector_as_the_reference_checks_it(object)? == FirstSector::StandsForAGuidTable)
                .then_some(ObjectKind::GuidPartitionTable),
        )
    }
}

impl OpenedByAMarkAlone for DisksWithPartitionTables {
    fn is_marked(&self, object: &Object<'_>) -> Result<bool, InputError> {
        holds_the_mark_of_a_partition_table(object)
    }
}

impl StatesBytesInUse for DisksWithPartitionTables {
    fn bytes_in_use(
        &self,
        disk: &Object<'_>,
        accounts: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        if accounts.are_all_its_bytes_in_use() {
            each(everything_in(disk));
        }
        Ok(BytesInUse::Stated)
    }
}

fn tables_named_unless_sound(
    disk: &Object<'_>,
    tables: TablesToRead,
    left_by_a_switch: &[LeftByASwitch],
) -> Result<Vec<PartitionTable>, InputError> {
    if tables == TablesToRead::OnTheWholeDisk {
        return tables_marked_and_not_left_by_a_switch(disk, left_by_a_switch);
    }
    let ends_with_a_table_of_its_own = !left_by_a_switch
        .contains(&LeftByASwitch::GuidPartitionTable)
        && holds_a_guid_header(disk, tables)?;
    Ok(if ends_with_a_table_of_its_own {
        vec![PartitionTable::Guid]
    } else {
        Vec::new()
    })
}

const TABLES_THAT_GIVE_A_DISK_ITS_KIND: [(ObjectKind, PartitionTable); 3] = [
    (ObjectKind::MasterBootRecord, PartitionTable::BootRecord),
    (ObjectKind::GuidPartitionTable, PartitionTable::Guid),
    (ObjectKind::ApplePartitionMap, PartitionTable::Apple),
];

pub fn is_judged_by_its_module(kind: ObjectKind, disk: &Object<'_>) -> Result<bool, InputError> {
    let marked = tables_marked_and_not_left_by_a_switch(disk, &[])?;
    let its_table_is_marked = TABLES_THAT_GIVE_A_DISK_ITS_KIND
        .iter()
        .any(|(given, table)| *given == kind && marked.contains(table));
    Ok(its_table_is_marked || is_a_marked_piece_that_leads_nowhere(disk)?)
}

struct NothingToRead;

impl<'o> PartSource<'o> for NothingToRead {
    fn next(&mut self, _: &mut ModuleContext) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(None)
    }
}

pub fn holds_an_mbr_partition_table(object: &Object<'_>) -> Result<bool, InputError> {
    let first = first_sector_as_the_reference_checks_it(object)?;
    Ok(matches!(first, FirstSector::ListsPartitions(_)))
}

mod apple_map;
mod apple_map_walk;
mod boot_record;
mod boot_record_walk;
mod bytes_left_over;
mod disk_opened;
mod everything_listed;
mod guid_header;
mod guid_table_walk;
mod walk;

use debar_image::{EngineFeature, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, StatesBytesInUse, everything_in,
};
use crate::context::ModuleContext;
use crate::module::{
    AfterTheEntry, ContainerEntry, FeatureSwitch, FormatModule, HeaderCheck, ModuleError,
    ModuleOutput, ObjectWindow, PartSource, Stage, nothing_left_unopened,
};
use crate::object::Object;
use crate::partition_tables::apple_map::DriverMap;
use crate::partition_tables::apple_map_walk::AppleMapWalk;
use crate::partition_tables::boot_record::{
    FirstSector, SECTOR_BYTES, first_sector_as_the_reference_checks_it, first_sector_is_marked,
};
use crate::partition_tables::boot_record_walk::BootRecordWalk;
use crate::partition_tables::disk_opened::{DiskOpened, Reads};
use crate::partition_tables::everything_listed::{holds_a_partition_table, lists_the_whole_disk};
use crate::partition_tables::guid_header::is_marked_at;
use crate::partition_tables::guid_table_walk::GuidTableWalk;
use crate::partition_tables::walk::WalkAsTheReferenceReads;

pub struct DisksWithPartitionTables {
    kinds: &'static [ObjectKind],
    stage: Stage,
    feature: EngineFeature,
    disks: Disks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disks {
    StartingWithABootRecord,
    StartingWithABootRecordTheReferenceRefuses,
    WithAGuidTableOfSmallSectors,
    WithAGuidTableOfLargerSectors,
    WithAnAppleMap,
    OfAnotherKind,
}

pub static MASTER_BOOT_RECORDS: DisksWithPartitionTables = DisksWithPartitionTables {
    kinds: &[ObjectKind::MasterBootRecord],
    stage: Stage::WhereItsMarkIsFound,
    feature: EngineFeature::ArchiveMbr,
    disks: Disks::StartingWithABootRecord,
};

pub static MASTER_BOOT_RECORDS_THE_REFERENCE_REFUSES: DisksWithPartitionTables =
    DisksWithPartitionTables {
        kinds: &[ObjectKind::MasterBootRecord],
        stage: Stage::AfterOwnBytes,
        feature: EngineFeature::ArchiveMbr,
        disks: Disks::StartingWithABootRecordTheReferenceRefuses,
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

pub static DISKS_OF_ANOTHER_KIND: DisksWithPartitionTables = DisksWithPartitionTables {
    kinds: &[
        ObjectKind::BinaryData,
        ObjectKind::WindowsExecutable,
        ObjectKind::Elf,
        ObjectKind::MachO,
        ObjectKind::MachOUniversal,
        ObjectKind::Pdf,
        ObjectKind::Html,
        ObjectKind::Ole2,
        ObjectKind::RichText,
        ObjectKind::Flash,
        ObjectKind::Zip,
        ObjectKind::PosixTar,
        ObjectKind::OldTar,
        ObjectKind::CpioOld,
        ObjectKind::CpioOdc,
        ObjectKind::CpioNewc,
        ObjectKind::CpioCrc,
        ObjectKind::Gzip,
        ObjectKind::Bzip2,
        ObjectKind::Xz,
        ObjectKind::SevenZip,
        ObjectKind::Rar,
        ObjectKind::MicrosoftCabinet,
        ObjectKind::AppleDiskImage,
        ObjectKind::Graphics,
        ObjectKind::Gif,
        ObjectKind::Png,
        ObjectKind::Jpeg,
        ObjectKind::Tiff,
        ObjectKind::Riff,
        ObjectKind::JavaClass,
        ObjectKind::PostScript,
        ObjectKind::PythonCompiled,
        ObjectKind::AiModel,
        ObjectKind::WindowsShortcut,
    ],
    stage: Stage::AfterOwnBytes,
    feature: EngineFeature::ArchiveMbr,
    disks: Disks::OfAnotherKind,
};

impl Disks {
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
            Self::StartingWithABootRecordTheReferenceRefuses | Self::OfAnotherKind => None,
        })
    }

    fn reads(self, disk: &Object<'_>) -> Result<Reads, InputError> {
        let is_read_here = match self {
            Self::StartingWithABootRecord => {
                !the_reference_refuses_its_boot_record(disk)?
                    && !is_read_before_its_own_bytes(disk)?
            }
            Self::StartingWithABootRecordTheReferenceRefuses => {
                the_reference_refuses_its_boot_record(disk)? && !is_read_before_its_own_bytes(disk)?
            }
            Self::WithAnAppleMap => true,
            Self::WithAGuidTableOfSmallSectors => is_marked_at(disk, SECTOR_BYTES)?,
            Self::WithAGuidTableOfLargerSectors => !is_marked_at(disk, SECTOR_BYTES)?,
            Self::OfAnotherKind => first_sector_is_marked(disk)?,
        };
        Ok(
            if is_read_here && holds_a_partition_table(disk)? && !lists_the_whole_disk(disk)? {
                Reads::Everything
            } else {
                Reads::OnlyAsTheReferenceDoes
            },
        )
    }
}

const fn is_opened_where_its_mark_is_found(kind: ObjectKind) -> bool {
    matches!(
        kind,
        ObjectKind::MasterBootRecord | ObjectKind::GuidPartitionTable
    )
}

fn the_reference_refuses_its_boot_record(disk: &Object<'_>) -> Result<bool, InputError> {
    Ok(first_sector_as_the_reference_checks_it(disk)? == FirstSector::IsNoTable)
}

fn is_read_before_its_own_bytes(disk: &Object<'_>) -> Result<bool, InputError> {
    Ok(is_marked_at(disk, SECTOR_BYTES)? || DriverMap::of(disk)?.is_some())
}

impl FormatModule for DisksWithPartitionTables {
    fn kinds(&self) -> &[ObjectKind] {
        self.kinds
    }

    fn stage(&self) -> Stage {
        self.stage
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        if self.disks == Disks::OfAnotherKind {
            AccountsForItself::ByItsParts
        } else {
            AccountsForItself::ByItsPartsAndItsBytesInUse(self)
        }
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: self.feature,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        disk: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        let everything_is_wanted = context.content_the_reference_passes_over_is_scanned();
        let is_read_here = match self.disks {
            Disks::OfAnotherKind => {
                everything_is_wanted
                    && !is_opened_where_its_mark_is_found(context.current_kind())
                    && first_sector_is_marked(&disk)?
            }
            Disks::StartingWithABootRecordTheReferenceRefuses => {
                everything_is_wanted && the_reference_refuses_its_boot_record(&disk)?
            }
            Disks::WithAGuidTableOfSmallSectors => is_marked_at(&disk, SECTOR_BYTES)?,
            Disks::WithAGuidTableOfLargerSectors => !is_marked_at(&disk, SECTOR_BYTES)?,
            Disks::StartingWithABootRecord | Disks::WithAnAppleMap => true,
        };
        if !is_read_here {
            return Ok(Box::new(NothingToRead));
        }
        let walk = self.disks.walk_as_the_reference_reads(&disk)?;
        let reads = if everything_is_wanted {
            self.disks.reads(&disk)?
        } else {
            Reads::OnlyAsTheReferenceDoes
        };
        Ok(Box::new(DiskOpened::read(disk, walk, reads, context)))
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
            FirstSector::IsNoTable => HeaderCheck::Fails,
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

impl StatesBytesInUse for DisksWithPartitionTables {
    fn bytes_in_use(
        &self,
        disk: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        if disk.length() > 0 && self.disks.reads(disk)? == Reads::Everything {
            each(everything_in(disk));
        }
        Ok(BytesInUse::Stated)
    }
}

struct NothingToRead;

impl<'o> PartSource<'o> for NothingToRead {
    fn next(&mut self, _: &mut ModuleContext) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        Ok(None)
    }
}

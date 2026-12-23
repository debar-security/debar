mod adc;
mod block_table;
mod bytes_in_no_run;
mod coded_text;
mod image_of_runs;
mod list_characters;
mod listed_data;
mod order_of_equal_runs;
mod partition_checksum;
mod property_list;
mod run_decoder;
mod trailer;
mod unpacked_by_the_reference;
mod zlib_run;

use std::collections::VecDeque;

use debar_image::{EngineFeature, FoundBy, MagicTable, ObjectKind};
use debar_platform::input::{InputError, ObjectBytes};

use crate::accounts::{
    Accounts, AccountsForItself, AfterTheWindow, BytesInUse, ContentOwed, DecodingEnd, ReadFrom,
    StatesBytesInUse, everything_in,
};
use crate::apple_disk_image::block_table::{BlockTable, Holding, TableBytes, TableRead};
use crate::apple_disk_image::bytes_in_no_run::{BytesInNoRun, RunsOfTheTables};
use crate::apple_disk_image::coded_text::{CodedText, ReadAs};
use crate::apple_disk_image::image_of_runs::image_of_the_runs;
use crate::apple_disk_image::listed_data::{DataInTheList, ListedData};
use crate::apple_disk_image::partition_checksum::PartitionChecksum;
use crate::apple_disk_image::trailer::{Trailer, lies_within};
use crate::apple_disk_image::unpacked_by_the_reference::{Unpacked, unpacked_by_the_reference};
use crate::byte_store::{StoreError, released_unfinished};
use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::limits::Limit;
use crate::module::{
    FeatureSwitch, FormatModule, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes,
    PartRole, PartSource, Stage, nothing_left_unopened,
};
use crate::object::Object;
use crate::resource_fork::{NextResource, ResourceFork};

pub struct AppleDiskImages;

pub static APPLE_DISK_IMAGES: AppleDiskImages = AppleDiskImages;

const CLAIMED_KINDS: [ObjectKind; 1] = [ObjectKind::AppleDiskImage];
const BLOCK_TABLES: [u8; 4] = *b"blkx";
const BYTES_SHOWING_A_PARTITION: usize = 2048;
const BYTES_DECODED_AT_ONCE: usize = 4096;

impl FormatModule for AppleDiskImages {
    fn kinds(&self) -> &[ObjectKind] {
        &CLAIMED_KINDS
    }

    fn stage(&self) -> Stage {
        Stage::BeforeOwnBytes
    }

    fn accounts_for_itself(&self) -> AccountsForItself<'_> {
        AccountsForItself::ByItsPartsAndItsBytesInUse(self)
    }

    fn feature_switch(&self) -> Option<FeatureSwitch> {
        Some(FeatureSwitch {
            feature: EngineFeature::ArchiveDmg,
            left_unopened_when_off: nothing_left_unopened,
        })
    }

    fn open<'o>(
        &self,
        object: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<Box<dyn PartSource<'o> + 'o>, ModuleError> {
        Ok(Box::new(DiskImage {
            image: object,
            data_fork_starts_at: 0,
            list_starts_at: 0,
            the_walk_of_the_reference_ended: false,
            a_table_was_read: false,
            tables_in_the_list: ChargedList::within(context.regenerated_reading()),
            runs_of_the_tables: RunsOfTheTables::within(context.regenerated_reading()),
            phase: Phase::Opening,
            pending: VecDeque::new(),
        }))
    }
}

impl StatesBytesInUse for AppleDiskImages {
    fn bytes_in_use(
        &self,
        image: &Object<'_>,
        _: &Accounts,
        each: &mut dyn FnMut(ObjectWindow) -> AfterTheWindow,
    ) -> Result<BytesInUse, InputError> {
        let Some(trailer) = Trailer::of(image)? else {
            each(everything_in(image));
            return Ok(BytesInUse::Stated);
        };
        let everything_before_the_trailer = ObjectWindow {
            offset: 0,
            length: trailer.starts_at,
        };
        let data_fork = if trailer.data_fork.length == 0 {
            None
        } else if lies_within(trailer.data_fork, trailer.starts_at) {
            Some(trailer.data_fork)
        } else {
            Some(everything_before_the_trailer)
        };
        for used in [data_fork, trailer.property_list_within(image)]
            .into_iter()
            .flatten()
        {
            if each(used) == AfterTheWindow::Stop {
                break;
            }
        }
        Ok(BytesInUse::Stated)
    }
}

struct DiskImage<'o> {
    image: Object<'o>,
    data_fork_starts_at: u64,
    list_starts_at: u64,
    the_walk_of_the_reference_ended: bool,
    a_table_was_read: bool,
    tables_in_the_list: ChargedList<[u8; 32]>,
    runs_of_the_tables: RunsOfTheTables,
    phase: Phase<'o>,
    pending: VecDeque<ModuleOutput<'o>>,
}

enum Phase<'o> {
    Opening,
    PropertyList {
        list: Object<'o>,
        resource_fork: Option<ObjectWindow>,
    },
    DataInTheList {
        data: Box<DataInTheList<'o>>,
        resource_fork: Option<ObjectWindow>,
    },
    ResourceFork {
        fork: Object<'o>,
        resources: ResourceFork<'o>,
    },
    EveryTableRead,
    BytesInNoRun(BytesInNoRun),
    Finished,
}

impl<'o> PartSource<'o> for DiskImage<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(output) = self.pending.pop_front() {
                return Ok(Some(output));
            }
            if matches!(self.phase, Phase::Finished) {
                return Ok(None);
            }
            self.step(context)?;
        }
    }
}

impl<'o> DiskImage<'o> {
    fn step(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        self.phase = match std::mem::replace(&mut self.phase, Phase::Finished) {
            Phase::Opening => self.opened(context)?,
            Phase::PropertyList {
                list,
                resource_fork,
            } => {
                let data = Box::new(DataInTheList::of(&list)?);
                if data.is_ill_formed() {
                    context.reached_beyond_the_reference(Limit::DamagedStructure);
                    self.runs_of_the_tables.a_table_was_met();
                }
                Phase::DataInTheList {
                    data,
                    resource_fork,
                }
            }
            Phase::DataInTheList {
                mut data,
                resource_fork,
            } => {
                if let Some(listed) = data.next()? {
                    self.data_read(&listed, context)?;
                    Phase::DataInTheList {
                        data,
                        resource_fork,
                    }
                } else {
                    if !self.a_table_was_read {
                        context.reached_beyond_the_reference(Limit::DamagedStructure);
                    }
                    self.resource_fork_opened(resource_fork, context)?
                }
            }
            Phase::ResourceFork {
                fork,
                mut resources,
            } => match resources.next() {
                Ok(NextResource::Found(resource)) => {
                    if resource.kind == BLOCK_TABLES
                        && let Some(table) = fork.window(resource.data.offset, resource.data.length)
                    {
                        self.table_beside_the_list(table, context)?;
                    }
                    Phase::ResourceFork { fork, resources }
                }
                Ok(NextResource::Damaged) => {
                    context.reached_beyond_the_reference(Limit::DamagedStructure);
                    self.runs_of_the_tables.a_table_was_met();
                    Phase::ResourceFork { fork, resources }
                }
                Ok(NextResource::NoMore) => Phase::EveryTableRead,
                Err(error) => {
                    left_out_for_want_of_work(error.into(), context)?;
                    Phase::Finished
                }
            },
            Phase::EveryTableRead => self.bytes_in_no_run(context)?,
            Phase::BytesInNoRun(mut left_over) => match left_over.next() {
                Some(window) => {
                    self.pending.push_back(ModuleOutput::Part(Part {
                        bytes: PartBytes::Window {
                            offset: window.offset,
                            length: window.length,
                        },
                        role: PartRole::Child {
                            kind: None,
                            found_by: FoundBy::DebarAlone,
                        },
                    }));
                    Phase::BytesInNoRun(left_over)
                }
                None => Phase::Finished,
            },
            Phase::Finished => Phase::Finished,
        };
        Ok(())
    }

    fn bytes_in_no_run(&mut self, context: &mut ModuleContext) -> Result<Phase<'o>, ModuleError> {
        let Some(beyond) = context.beyond_the_reference() else {
            return Ok(Phase::Finished);
        };
        let image = self.image.clone().read_again_and_metered_by(beyond.work());
        let memory = context.regenerated_reading().clone();
        match self.runs_of_the_tables.bytes_in_none(&image, &memory) {
            Ok(left_over) => Ok(left_over.map_or(Phase::Finished, Phase::BytesInNoRun)),
            Err(error) => {
                left_out_for_want_of_work(error.into(), context)?;
                Ok(Phase::Finished)
            }
        }
    }

    fn opened(&mut self, context: &mut ModuleContext) -> Result<Phase<'o>, ModuleError> {
        let Some(trailer) = Trailer::of(&self.image)? else {
            return Ok(Phase::Finished);
        };
        if trailer.segments > 1 {
            context.reached_beyond_the_reference(Limit::MissingVolume);
        }
        self.data_fork_starts_at = trailer.data_fork.offset;
        let resource_fork = trailer.resource_fork_within();
        let Some(window) = trailer.property_list_within(&self.image) else {
            if trailer.property_list.length > 0 || trailer.resource_fork.length == 0 {
                context.reached_beyond_the_reference(Limit::DamagedStructure);
            }
            return self.resource_fork_opened(resource_fork, context);
        };
        self.list_starts_at = window.offset;
        self.pending.push_back(ModuleOutput::Part(Part {
            bytes: PartBytes::Window {
                offset: window.offset,
                length: window.length,
            },
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::TheReference,
            },
        }));
        Ok(self
            .image
            .window(window.offset, window.length)
            .map_or(Phase::Finished, |list| Phase::PropertyList {
                list,
                resource_fork,
            }))
    }

    fn resource_fork_opened(
        &self,
        window: Option<ObjectWindow>,
        context: &mut ModuleContext,
    ) -> Result<Phase<'o>, ModuleError> {
        let (Some(window), Some(beyond)) = (window, context.beyond_the_reference()) else {
            return Ok(Phase::EveryTableRead);
        };
        let fork = self
            .image
            .window(window.offset, window.length)
            .map(|fork| fork.read_again_and_metered_by(beyond.work()));
        let Some(fork) = fork else {
            return Ok(Phase::Finished);
        };
        match ResourceFork::of(fork.clone()) {
            Ok(resources) => Ok(Phase::ResourceFork { fork, resources }),
            Err(error) => {
                left_out_for_want_of_work(error.into(), context)?;
                Ok(Phase::Finished)
            }
        }
    }

    fn data_read(
        &mut self,
        listed: &ListedData<'o>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let owed = context.content_owed();
        self.runs_of_the_tables.a_table_was_met();
        let owed = if listed.read_by_the_reference && !self.the_walk_of_the_reference_ended {
            match self.read_as_the_reference_does(listed, owed, context)? {
                Some(owed) => owed,
                None => return Ok(()),
            }
        } else {
            owed
        };
        self.beyond_the_reference(owed, context, |image, owed, context, beyond| {
            image.everything_listed(listed, owed, context, beyond)
        })
    }

    fn read_as_the_reference_does(
        &mut self,
        listed: &ListedData<'o>,
        owed: ContentOwed,
        context: &mut ModuleContext,
    ) -> Result<Option<ContentOwed>, ModuleError> {
        let mut text = CodedText::new(listed.text.clone(), ReadAs::TheReferenceDoes);
        let memory = context.regenerated_reading().clone();
        let read = BlockTable::read(&mut text, &self.image, &memory)?;
        let is_read_alike = text.rest_is_read_alike()? && listed.is_one_text;
        let mut table = match read {
            TableRead::Table(table) if !text.was_refused() => table,
            TableRead::Table(_) | TableRead::NotATable => return Ok(Some(owed)),
            TableRead::NoRoom => {
                context.reached_silently(Limit::RegeneratedReadingMemory);
                return Ok(Some(owed));
            }
        };
        self.a_table_was_read = true;
        let _ = self.tables_in_the_list.pushed(table.digest(&self.image)?);
        table.put_in_the_order_of_sectors(&self.image)?;
        let unpacked =
            match unpacked_by_the_reference(&self.image, self.list_starts_at, &table, context) {
                Err(ModuleError::Store(StoreError::Refused(limit))) => {
                    context.left_out_under(limit).settles(owed);
                    self.the_walk_of_the_reference_ended = limit == Limit::LargestFile;
                    return Ok(None);
                }
                unpacked => unpacked?,
            };
        match unpacked {
            Unpacked::NothingToUnpack => Ok(Some(owed)),
            Unpacked::EndsTheWalk => {
                self.the_walk_of_the_reference_ended = true;
                Ok(Some(owed))
            }
            Unpacked::Partition {
                kept,
                lies,
                checksum,
                is_the_whole_partition,
            } => {
                let part = Part {
                    role: PartRole::Child {
                        kind: Some(partition_kind(kept.as_ref(), context)?),
                        found_by: FoundBy::TheReference,
                    },
                    bytes: PartBytes::Decoded {
                        kept,
                        from: ReadFrom::TheObject(Box::new(lies)),
                        ended: DecodingEnd::WhereTheFormatEndsIt,
                    },
                };
                if is_the_whole_partition && is_read_alike && self.data_fork_starts_at == 0 {
                    self.runs_of_the_tables
                        .a_table_was_read(&table, 0, &checksum, &self.image)?;
                    self.pending.push_back(owed.handed_on_as(part));
                    return Ok(None);
                }
                self.pending.push_back(ModuleOutput::Part(part));
                Ok(Some(owed))
            }
        }
    }

    fn beyond_the_reference(
        &mut self,
        owed: ContentOwed,
        context: &mut ModuleContext,
        read: impl FnOnce(
            &mut Self,
            ContentOwed,
            &mut ModuleContext,
            &mut ModuleContext,
        ) -> Result<(), ModuleError>,
    ) -> Result<(), ModuleError> {
        let Some(mut beyond) = context.beyond_the_reference() else {
            if context.content_the_reference_passes_over_is_scanned() {
                context
                    .left_out_where_found(FoundBy::DebarAlone, Limit::AddedScanTime)
                    .settles(owed);
            }
            return Ok(());
        };
        let read = read(self, owed, context, &mut beyond);
        context.name_what_was_left_out_of(beyond);
        match read {
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                context.reached_beyond_the_reference(limit.of_extra_content());
                Ok(())
            }
            Err(error) => left_out_for_want_of_work(error, context),
            Ok(()) => Ok(()),
        }
    }

    fn everything_listed(
        &mut self,
        listed: &ListedData<'o>,
        owed: ContentOwed,
        context: &mut ModuleContext,
        beyond: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let image = self.image.clone().read_again_and_metered_by(beyond.work());
        let mut text = CodedText::new(
            listed.text.metered_by(beyond.work()),
            ReadAs::EverythingInTheElement,
        );
        match BlockTable::read(&mut text, &image, &beyond.regenerated_reading().clone())? {
            TableRead::Table(table) => {
                let _ = self.tables_in_the_list.pushed(table.digest(&image)?);
                self.image_of(table, owed, context, beyond)
            }
            TableRead::NoRoom => {
                context
                    .left_out_where_found(FoundBy::DebarAlone, Limit::ExtraSize)
                    .settles(owed);
                Ok(())
            }
            TableRead::NotATable => {
                if !listed.read_by_the_reference {
                    self.runs_of_the_tables.it_was_no_table_of_its_own();
                }
                let text = CodedText::new(
                    listed.text.metered_by(beyond.work()),
                    ReadAs::EverythingInTheElement,
                );
                self.resource_decoded(text, &image, owed, context, beyond)
            }
        }
    }

    fn table_beside_the_list(
        &mut self,
        table: Object<'o>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let owed = context.content_owed();
        self.runs_of_the_tables.a_table_was_met();
        self.beyond_the_reference(owed, context, |image, owed, context, beyond| {
            let mut bytes = WindowRead {
                window: table,
                at: 0,
            };
            let source = bytes.window.clone();
            match BlockTable::read(&mut bytes, &source, &beyond.regenerated_reading().clone())? {
                TableRead::Table(table) => {
                    let digest = table.digest(&source)?;
                    let known = image.tables_in_the_list.as_slice();
                    let looked_at = u64::try_from(known.len()).unwrap_or(u64::MAX);
                    source.work().charge_within_the_budget(looked_at)?;
                    if known.contains(&digest) {
                        image.runs_of_the_tables.it_was_no_table_of_its_own();
                        owed.was_never_of_this_format(
                            "a block table the property list holds as well",
                        );
                        return Ok(());
                    }
                    image.image_of(table, owed, context, beyond)
                }
                TableRead::NoRoom => {
                    context
                        .left_out_where_found(FoundBy::DebarAlone, Limit::ExtraSize)
                        .settles(owed);
                    Ok(())
                }
                TableRead::NotATable => {
                    context
                        .left_out_where_found(FoundBy::DebarAlone, Limit::DamagedStructure)
                        .settles(owed);
                    Ok(())
                }
            }
        })
    }

    fn image_of(
        &mut self,
        mut table: BlockTable,
        owed: ContentOwed,
        context: &mut ModuleContext,
        beyond: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        self.a_table_was_read = true;
        let image = self.image.clone().read_again_and_metered_by(beyond.work());
        let runs = table.runs.as_slice();
        if !runs.iter().any(|run| run.holding.holds_data()) {
            owed.was_never_of_this_format("a block table whose runs hold no bytes");
            let mut checksum = PartitionChecksum::of_nothing();
            for run in runs {
                checksum.zeros(run, &image)?;
            }
            self.runs_of_the_tables.a_table_was_read(
                &table,
                self.data_fork_starts_at,
                &checksum,
                &image,
            )?;
            return Ok(());
        }
        if runs.iter().any(|run| run.holding == Holding::Unknown) {
            context.reached_beyond_the_reference(Limit::UndecodedCompression);
        }
        table.put_in_the_order_of_sectors(&image)?;
        let measured = match image_of_the_runs(
            &image,
            &table,
            self.data_fork_starts_at,
            beyond,
            context.accounts(),
        )? {
            Ok(measured) => measured,
            Err(limit) => {
                context
                    .left_out_where_found(FoundBy::DebarAlone, limit)
                    .settles(owed);
                return Ok(());
            }
        };
        if measured.damaged || measured.undecoded {
            context.reached_beyond_the_reference(if measured.damaged {
                Limit::DamagedStructure
            } else {
                Limit::UndecodedCompression
            });
        }
        self.runs_of_the_tables.a_table_was_read(
            &table,
            self.data_fork_starts_at,
            &measured.checksum,
            &image,
        )?;
        let kind = partition_kind(&measured.image, context)?;
        self.pending.push_back(owed.handed_on_as(Part {
            bytes: PartBytes::Regenerable(Box::new(measured.image)),
            role: PartRole::Child {
                kind: (kind != ObjectKind::AnyPartition).then_some(kind),
                found_by: FoundBy::DebarAlone,
            },
        }));
        Ok(())
    }

    fn resource_decoded(
        &mut self,
        mut text: CodedText<'o>,
        image: &Object<'o>,
        owed: ContentOwed,
        context: &mut ModuleContext,
        beyond: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let mut production = beyond.produce()?;
        let mut piece = vec![0u8; BYTES_DECODED_AT_ONCE];
        loop {
            let filled = CodedText::fill(&mut text, &mut piece)?;
            if filled == 0 {
                break;
            }
            image.charge_decoded(filled)?;
            if let Err(error) = production.write(piece.get(..filled).unwrap_or_default()) {
                released_unfinished(production);
                return Err(error.into());
            }
        }
        if production.length() == 0 {
            released_unfinished(production);
            owed.was_never_of_this_format("a resource of an image's property list that is empty");
            return Ok(());
        }
        let _ = context;
        self.pending.push_back(owed.handed_on_as(Part {
            bytes: PartBytes::Decoded {
                kept: production.finished(),
                from: ReadFrom::BytesOtherPartsHold,
                ended: DecodingEnd::WhereTheFormatEndsIt,
            },
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::DebarAlone,
            },
        }));
        Ok(())
    }
}

struct WindowRead<'o> {
    window: Object<'o>,
    at: u64,
}

impl TableBytes for WindowRead<'_> {
    fn fill(&mut self, into: &mut [u8]) -> Result<usize, InputError> {
        let left = usize::try_from(self.window.length().saturating_sub(self.at))
            .unwrap_or(usize::MAX)
            .min(into.len());
        let into = into.get_mut(..left).unwrap_or_default();
        self.window.read_at(self.at, into)?;
        self.at = self.at.saturating_add(into.length());
        Ok(left)
    }
}

impl TableBytes for CodedText<'_> {
    fn fill(&mut self, into: &mut [u8]) -> Result<usize, InputError> {
        CodedText::fill(self, into)
    }
}

pub fn partition_kind(
    partition: &dyn ObjectBytes,
    context: &ModuleContext,
) -> Result<ObjectKind, ModuleError> {
    let mut first = [0u8; BYTES_SHOWING_A_PARTITION];
    let present = usize::try_from(partition.length())
        .unwrap_or(usize::MAX)
        .min(first.len());
    let first = first.get_mut(..present).unwrap_or_default();
    partition.read_at(0, first)?;
    Ok(context
        .type_magic()
        .and_then(|magic| {
            magic
                .first_match(MagicTable::Partitions, first)
                .ok()
                .flatten()
        })
        .unwrap_or(ObjectKind::AnyPartition))
}

fn left_out_for_want_of_work(
    error: ModuleError,
    context: &mut ModuleContext,
) -> Result<(), ModuleError> {
    if !matches!(error, ModuleError::Input(InputError::WorkSpent)) || context.scan_stopped() {
        return Err(error);
    }
    context.reached_beyond_the_reference(Limit::AddedScanTime);
    Ok(())
}

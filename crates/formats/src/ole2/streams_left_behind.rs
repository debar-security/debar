use std::rc::Rc;

use debar_matching::WorkMeter;
use debar_platform::input::InputError;

use crate::held_bytes::BoundedMemory;
use crate::ole2::directory::{EntryIndex, EntryType, raw_entry};
use crate::ole2::folders::PACKAGE_STREAM;
use crate::ole2::header::{AS_THE_REFERENCE_READS, Geometry};
use crate::ole2::sectors::{ChainOf, Sector, Sectors};
use crate::ole2::stream_bytes::{ChainedStream, ClaimedUnits};
use crate::ole2::visited::Visited;
use crate::ole2::walk::{Visit, Walk, WalkEnd};

const END_OF_CHAIN: Sector = Sector(-2);
const FIRST_ENTRY: EntryIndex = EntryIndex(0);

pub enum NotLookedFor {
    PastTheDeepestStorage,
    WithoutMemory,
}

pub struct StreamLeftBehind<'o> {
    pub stream: ChainedStream<'o>,
    pub is_a_package: bool,
}

pub struct StreamsLeftBehind<'o> {
    sectors: Rc<Sectors<'o>>,
    read_otherwise_by_the_reference: Option<Rc<Sectors<'o>>>,
    reached: Visited,
    claimed: ClaimedUnits,
    directory: DirectoryInOrder,
    farthest_link: i32,
    lost_something: bool,
}

impl Drop for StreamsLeftBehind<'_> {
    fn drop(&mut self) {
        self.sectors.a_stream_is_no_longer_read();
    }
}

struct DirectoryInOrder {
    visited: Visited,
    step: u64,
    sector: Option<Sector>,
    slot: i32,
    entries: i32,
    ended: bool,
}

impl<'o> StreamsLeftBehind<'o> {
    pub fn after_the_reference_walk(
        read_by_the_reference: &Sectors<'o>,
        work: &WorkMeter,
        memory: &BoundedMemory,
        most_storage_levels: u32,
    ) -> Result<Result<Self, NotLookedFor>, InputError> {
        let Some(as_the_reference_reads) = read_by_the_reference
            .read_beyond_the_reference(work.clone(), memory)
            .map(Rc::new)
        else {
            return Ok(Err(NotLookedFor::WithoutMemory));
        };
        let Some(charge) = as_the_reference_reads.visited_charge(0) else {
            return Ok(Err(NotLookedFor::WithoutMemory));
        };
        let mut reached = Visited::new(&charge);
        if let Err(why) =
            every_stream_reached_marked(&as_the_reference_reads, most_storage_levels, &mut reached)?
        {
            return Ok(Err(why));
        }
        let by_the_format = read_by_the_reference.geometry().read_by_the_format();
        let reads_alike = by_the_format.sectors_hold == AS_THE_REFERENCE_READS;
        let sectors = if reads_alike {
            Rc::clone(&as_the_reference_reads)
        } else {
            let Some(apart) = read_by_the_reference.read_beyond_the_reference_as(
                Box::new(by_the_format),
                work.clone(),
                memory,
            ) else {
                return Ok(Err(NotLookedFor::WithoutMemory));
            };
            Rc::new(apart)
        };
        Ok(Ok(Self {
            sectors,
            read_otherwise_by_the_reference: (!reads_alike).then_some(as_the_reference_reads),
            reached,
            claimed: ClaimedUnits::new(&charge),
            directory: DirectoryInOrder {
                visited: Visited::new(&charge),
                step: 0,
                sector: None,
                slot: 0,
                entries: 0,
                ended: false,
            },
            farthest_link: 0,
            lost_something: reads_alike && read_by_the_reference.a_stream_ended_early(),
        }))
    }

    pub fn lost_something(&self) -> bool {
        self.lost_something
    }

    pub fn take_reading_refused(&self) -> bool {
        self.sectors.take_reading_refused()
            | self
                .read_otherwise_by_the_reference
                .as_ref()
                .is_some_and(|sectors| sectors.take_reading_refused())
    }

    pub fn next(&mut self) -> Result<Option<StreamLeftBehind<'o>>, InputError> {
        while let Some((sector, slot)) = self.next_entry()? {
            let index = EntryIndex(self.directory.entries);
            self.directory.entries = self.directory.entries.saturating_add(1);
            let Some(raw) = raw_entry(&self.sectors, sector, slot)? else {
                self.lost_something = true;
                continue;
            };
            if raw.is_unused() {
                continue;
            }
            self.lost_something |= !raw.lies_whole_in_the_document();
            let entry = raw.entry(index);
            for link in [entry.left, entry.right, entry.child].into_iter().flatten() {
                self.farthest_link = self.farthest_link.max(link.0);
            }
            match entry.entry_type {
                EntryType::Stream => {}
                EntryType::Storage => continue,
                EntryType::Root if index == FIRST_ENTRY => {
                    self.sectors.set_mini_stream_start(entry.start_sector());
                    continue;
                }
                EntryType::Root | EntryType::Unknown => {
                    self.lost_something |= entry.chain.declared_size > 0;
                    continue;
                }
            }
            let was_reached = !self.reached.first_visit(index.0);
            if was_reached && self.read_otherwise_by_the_reference.is_none() {
                continue;
            }
            let Some(claimed) = ChainedStream::claiming_its_units(
                &self.sectors,
                entry.chain,
                &mut self.claimed,
                self.read_otherwise_by_the_reference.as_deref(),
            )?
            else {
                return Ok(None);
            };
            self.lost_something |= !claimed.holds_every_declared_byte;
            if !(was_reached && claimed.lies_where_the_other_reading_puts_it) {
                return Ok(Some(StreamLeftBehind {
                    stream: claimed.stream,
                    is_a_package: entry.name.as_deref() == Some(PACKAGE_STREAM),
                }));
            }
        }
        self.lost_something |= self.farthest_link >= self.directory.entries;
        Ok(None)
    }

    fn next_entry(&mut self) -> Result<Option<(Sector, i32)>, InputError> {
        if self.directory.ended {
            return Ok(None);
        }
        let in_a_sector = self.sectors.geometry().sectors_hold.directory_entries;
        if let Some(sector) = self.directory.sector
            && self.directory.slot < in_a_sector
        {
            let slot = self.directory.slot;
            self.directory.slot = slot.saturating_add(1);
            return Ok(Some((sector, slot)));
        }
        let sector = self
            .sectors
            .chain_from(ChainOf::Directory, self.directory.step)?;
        if in_a_sector == 0
            || sector.is_end()
            || self.sectors.piece(sector, 0).is_none()
            || !self.directory.visited.first_visit(sector.0)
        {
            self.lost_something |= sector != END_OF_CHAIN || self.directory.step == 0;
            self.directory.ended = true;
            return Ok(None);
        }
        self.directory.step = self.directory.step.saturating_add(1);
        self.directory.sector = Some(sector);
        self.directory.slot = 1;
        Ok(Some((sector, 0)))
    }
}

fn every_stream_reached_marked(
    sectors: &Sectors<'_>,
    most_storage_levels: u32,
    reached: &mut Visited,
) -> Result<Result<(), NotLookedFor>, InputError> {
    let Some(mut walk) = Walk::new(sectors) else {
        return Ok(Err(NotLookedFor::WithoutMemory));
    };
    let mut streams = 0u64;
    while let Some(visit) = walk.next(sectors, streams, most_storage_levels)? {
        match visit {
            Visit::Stream { entry, .. } => {
                streams = streams.saturating_add(1);
                reached.first_visit(place_in_the_directory(sectors.geometry(), entry.index));
            }
            Visit::Root { .. } | Visit::Storage { .. } | Visit::Dropped { .. } => {}
            Visit::Ended(WalkEnd::Loop { .. }) => break,
            Visit::Ended(WalkEnd::TooDeep) => {
                return Ok(Err(NotLookedFor::PastTheDeepestStorage));
            }
            Visit::Ended(WalkEnd::ReadingRefused) => {
                return Ok(Err(NotLookedFor::WithoutMemory));
            }
        }
    }
    Ok(Ok(()))
}

fn place_in_the_directory(geometry: &Geometry, index: EntryIndex) -> i32 {
    let read = geometry.sectors_hold.directory_entries;
    let held = geometry.read_by_the_format().sectors_hold.directory_entries;
    let sector = index.0.checked_div(read).unwrap_or(0);
    let slot = index.0.checked_rem(read).unwrap_or(0);
    sector.saturating_mul(held).saturating_add(slot)
}

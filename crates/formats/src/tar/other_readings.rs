use debar_platform::input::{InputError, ObjectBytes};

use crate::module::ObjectWindow;
use crate::object::Object;
use crate::tar::extended_records::{StatedByRecords, StatedSize, stated_by_the_records_in};
use crate::tar::header::{
    BLOCK_BYTES, BLOCK_LENGTH, Block, EntryType, blocks_for, checksum_holds, declared_size,
    entry_type, holds_a_sparse_file, holds_extended_records, is_a_hard_link,
    is_for_every_file_after_it, size_the_format_declares,
};

const UNITS_FOR_A_BLOCK: u64 = 96;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    HeadersAlone,
    OwnSizes,
    DataAfterHardLinks,
    NoDataAfterLinks,
    SizesForEveryFile,
}

const OTHER_READINGS: [Reading; 4] = [
    Reading::OwnSizes,
    Reading::DataAfterHardLinks,
    Reading::NoDataAfterLinks,
    Reading::SizesForEveryFile,
];

pub struct OtherReadings {
    by_the_headers_alone: Place,
    others: [Place; OTHER_READINGS.len()],
}

#[derive(Debug, Clone, Copy)]
struct Place {
    reading: Reading,
    at: u64,
    own_size: StatedSize,
    size_for_every_file: StatedSize,
    apart_by_a_stated_size: bool,
    ended: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    End,
    CutShort,
    NotAHeader,
    Metadata {
        size: u64,
        for_every_file: bool,
        records: Option<StatedByRecords>,
    },
    Link {
        size: u64,
        hard: bool,
    },
    File {
        size: u64,
        size_the_walk_reads: u64,
        sparse: bool,
    },
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Passed {
    file_of: Option<u64>,
    contradicted: bool,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FoundAtAHeader {
    files: [Option<ObjectWindow>; OTHER_READINGS.len()],
    pub sizes_contradict: bool,
    pub a_sparse_file: bool,
}

impl FoundAtAHeader {
    pub fn files(&self) -> impl Iterator<Item = ObjectWindow> {
        self.files.into_iter().flatten()
    }

    fn add(&mut self, file: ObjectWindow) {
        if file.length == 0 || self.files.contains(&Some(file)) {
            return;
        }
        if let Some(free) = self.files.iter_mut().find(|held| held.is_none()) {
            *free = Some(file);
        }
    }
}

pub fn may_be_read_in_another_way(block: &Block) -> bool {
    match entry_type(block) {
        EntryType::NotFollowed => size_the_format_declares(block).is_some_and(|size| size > 0),
        EntryType::DataSkipped => size_the_format_declares(block) == Some(0),
        EntryType::Member => false,
    }
}

impl OtherReadings {
    pub fn from_the_header_at(at: u64) -> Self {
        Self {
            by_the_headers_alone: Place::of(Reading::HeadersAlone, at),
            others: OTHER_READINGS.map(|reading| Place::of(reading, at)),
        }
    }

    pub fn next_header(
        &mut self,
        archive: &Object<'_>,
    ) -> Result<Option<FoundAtAHeader>, InputError> {
        let Some(at) = self
            .others
            .iter()
            .filter(|place| !place.ended)
            .map(|place| place.at)
            .min()
        else {
            return Ok(None);
        };
        while !self.by_the_headers_alone.ended && self.by_the_headers_alone.at < at {
            let entry = Entry::at(archive, self.by_the_headers_alone.at)?;
            self.by_the_headers_alone.pass(entry);
        }
        let entry = Entry::at(archive, at)?;
        let by_the_headers = self
            .by_the_headers_alone
            .is_at(at)
            .then(|| self.by_the_headers_alone.pass(entry));
        let mut found = FoundAtAHeader {
            a_sparse_file: entry.is_of_a_sparse_file(),
            ..FoundAtAHeader::default()
        };
        let data_at = at.saturating_add(BLOCK_LENGTH);
        let present = archive.length().saturating_sub(data_at);
        for place in self.others.iter_mut().filter(|place| place.is_at(at)) {
            place.apart_by_a_stated_size &= by_the_headers.is_none();
            let Passed {
                file_of,
                contradicted,
            } = place.pass(entry);
            found.sizes_contradict |= contradicted;
            let Some(size) =
                file_of.filter(|_| by_the_headers.is_none_or(|by| by.file_of != file_of))
            else {
                continue;
            };
            found.sizes_contradict |= place.apart_by_a_stated_size && size > present;
            found.add(ObjectWindow {
                offset: data_at,
                length: size.min(present),
            });
        }
        Ok(Some(found))
    }
}

impl Entry {
    fn at(archive: &Object<'_>, at: u64) -> Result<Self, InputError> {
        archive.work().charge_within_the_budget(UNITS_FOR_A_BLOCK)?;
        let left = archive.length().saturating_sub(at);
        if left == 0 {
            return Ok(Self::End);
        }
        if left < BLOCK_LENGTH {
            return Ok(Self::CutShort);
        }
        let mut block: Block = [0; BLOCK_BYTES];
        archive.read_at(at, &mut block)?;
        if block.iter().all(|byte| *byte == 0) {
            return Ok(Self::End);
        }
        if !checksum_holds(&block) {
            return Ok(Self::NotAHeader);
        }
        let size = size_the_format_declares(&block).unwrap_or(0);
        Ok(match entry_type(&block) {
            EntryType::NotFollowed => Self::Link {
                size,
                hard: is_a_hard_link(&block),
            },
            EntryType::Member => Self::File {
                size,
                size_the_walk_reads: declared_size(&block).unwrap_or(0),
                sparse: holds_a_sparse_file(&block),
            },
            EntryType::DataSkipped => Self::Metadata {
                size,
                for_every_file: is_for_every_file_after_it(&block),
                records: holds_extended_records(&block)
                    .then(|| {
                        let offset = at.saturating_add(BLOCK_LENGTH);
                        let present = archive.length().saturating_sub(offset);
                        let length = size.min(present);
                        stated_by_the_records_in(archive, ObjectWindow { offset, length })
                    })
                    .transpose()?,
            },
        })
    }

    const fn is_of_a_sparse_file(self) -> bool {
        match self {
            Self::File { sparse, .. } => sparse,
            Self::Metadata {
                records: Some(records),
                ..
            } => records.of_a_sparse_file,
            Self::Metadata { records: None, .. }
            | Self::End
            | Self::CutShort
            | Self::NotAHeader
            | Self::Link { .. } => false,
        }
    }
}

impl Place {
    const fn of(reading: Reading, at: u64) -> Self {
        Self {
            reading,
            at,
            own_size: StatedSize::None,
            size_for_every_file: StatedSize::None,
            apart_by_a_stated_size: false,
            ended: false,
        }
    }

    const fn is_at(&self, at: u64) -> bool {
        !self.ended && self.at == at
    }

    fn pass(&mut self, entry: Entry) -> Passed {
        self.at = self.at.saturating_add(BLOCK_LENGTH);
        let apart = self.apart_by_a_stated_size;
        match entry {
            Entry::End | Entry::CutShort => {
                self.ended = true;
                Passed {
                    file_of: None,
                    contradicted: apart && entry == Entry::CutShort,
                }
            }
            Entry::NotAHeader => Passed {
                file_of: None,
                contradicted: apart,
            },
            Entry::Metadata {
                size,
                for_every_file,
                records,
            } => {
                self.pass_metadata_of(size);
                let Some(records) = records else {
                    return Passed::default();
                };
                if for_every_file {
                    self.size_for_every_file = records.size.or(self.size_for_every_file);
                } else {
                    self.own_size = self.own_size.with(records.size);
                }
                Passed {
                    file_of: None,
                    contradicted: apart && !records.every_byte_is_of_a_record,
                }
            }
            Entry::Link { size, hard } => self.pass_a_link(size, hard),
            Entry::File {
                size,
                size_the_walk_reads,
                ..
            } => {
                if self.reading == Reading::HeadersAlone {
                    self.pass_data_of(size_the_walk_reads);
                    return Passed {
                        file_of: Some(size_the_walk_reads),
                        contradicted: false,
                    };
                }
                let size_is_its_own = self.own_size != StatedSize::None;
                let (stated, unreadable) = self.size_stated_for_this_entry();
                let differs = stated.is_some_and(|stated| stated != size);
                self.apart_by_a_stated_size |= differs;
                let contradicted = unreadable || differs && !size_is_its_own;
                let size = stated.unwrap_or(size);
                self.pass_data_of(size);
                Passed {
                    file_of: Some(size),
                    contradicted,
                }
            }
        }
    }

    fn pass_a_link(&mut self, size: u64, hard: bool) -> Passed {
        let (stated, contradicted) = self.size_stated_for_this_entry();
        let (size, holds_a_file) = match self.reading {
            Reading::DataAfterHardLinks if hard => (stated.unwrap_or(size), true),
            Reading::NoDataAfterLinks if hard => (stated.unwrap_or(0), false),
            Reading::NoDataAfterLinks => (stated.unwrap_or(size), false),
            Reading::HeadersAlone
            | Reading::OwnSizes
            | Reading::DataAfterHardLinks
            | Reading::SizesForEveryFile => (0, false),
        };
        self.pass_data_of(size);
        Passed {
            file_of: holds_a_file.then_some(size),
            contradicted: contradicted && self.reading != Reading::HeadersAlone,
        }
    }

    fn size_stated_for_this_entry(&mut self) -> (Option<u64>, bool) {
        let own = std::mem::replace(&mut self.own_size, StatedSize::None);
        let stated = if self.reading == Reading::SizesForEveryFile {
            own.or(self.size_for_every_file)
        } else {
            own
        };
        match stated {
            StatedSize::None => (None, false),
            StatedSize::Of(size) => (Some(size), false),
            StatedSize::Unreadable => (None, true),
        }
    }

    fn pass_metadata_of(&mut self, size: u64) {
        let the_walk_passes_a_block_over = self.reading == Reading::HeadersAlone && size == 0;
        self.pass_data_of(if the_walk_passes_a_block_over {
            BLOCK_LENGTH
        } else {
            size
        });
    }

    fn pass_data_of(&mut self, size: u64) {
        self.at = self.at.saturating_add(blocks_for(size));
    }
}

#[cfg(test)]
mod tests {
    use debar_matching::WorkMeter;

    use super::*;

    #[test]
    fn reading_an_archive_in_another_way_is_charged_for_each_block_it_reads_as_a_header() {
        const BLOCKS: usize = 1_000;
        const LEAST_UNITS_FOR_A_BLOCK: u64 = 48;
        let work = WorkMeter::unlimited();
        let archive = Object::held(vec![b'x'; BLOCKS.saturating_mul(BLOCK_BYTES)], work.clone());
        let mut readings = OtherReadings::from_the_header_at(0);
        while readings.next_header(&archive).unwrap().is_some() {}
        let blocks = u64::try_from(BLOCKS).unwrap();
        assert!(
            work.spent() >= blocks.saturating_mul(LEAST_UNITS_FOR_A_BLOCK),
            "{}",
            work.spent()
        );
    }
}

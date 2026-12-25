use debar_platform::input::{InputError, ObjectBytes};

use crate::egg::as_the_format_states_it::{self as stated, Bytes, Holder, Stated};
use crate::egg::as_the_reference_reads_it::{self as listed, ListedFile, Step};
use crate::egg::blocks_of_a_file::BlockTotals;
use crate::egg::records::FileHead;
use crate::module::ObjectWindow;
use crate::object::Object;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceReading {
    pub starts_at: listed::Place,
    pub ends_at: u64,
    pub sees_files: bool,
}

pub fn reading_of(archive: &Object<'_>) -> Result<Option<ReferenceReading>, InputError> {
    let Some(starts_at) = listed::first_place(archive)? else {
        return Ok(None);
    };
    let mut place = starts_at;
    loop {
        let (step, next) = listed::step_at(archive, place)?;
        place = next;
        match step {
            Step::File(_) | Step::Block(_) | Step::Comment(_) => {}
            Step::GivenUp => return Ok(None),
            Step::TheEnd => {
                return Ok(Some(ReferenceReading {
                    starts_at,
                    ends_at: place.at,
                    sees_files: place.at <= archive.length(),
                }));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReferenceFile {
    pub file: ListedFile,
    pub blocks_at: listed::Place,
    pub blocks: BlockTotals,
    pub next_file_at: listed::Place,
    pub in_a_solid_archive: bool,
}

pub fn next_file_of_the_reference(
    archive: &Object<'_>,
    from: listed::Place,
) -> Result<Option<ReferenceFile>, InputError> {
    let mut place = from;
    let (file, blocks_at) = loop {
        let (step, next) = listed::step_at(archive, place)?;
        place = next;
        match step {
            Step::File(file) => break (file, place),
            Step::Block(_) | Step::Comment(_) => {}
            Step::TheEnd | Step::GivenUp => return Ok(None),
        }
    };
    let mut blocks = BlockTotals::default();
    loop {
        let (step, next) = listed::step_at(archive, place)?;
        match step {
            Step::Block(block) => blocks.add(&block),
            Step::Comment(_) => {}
            Step::File(_) | Step::TheEnd | Step::GivenUp => break,
        }
        place = next;
    }
    Ok(Some(ReferenceFile {
        file,
        blocks_at,
        blocks,
        next_file_at: place,
        in_a_solid_archive: from.solid,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatedFile {
    pub head: Option<FileHead>,
    pub starts_at: u64,
    pub encrypted: bool,
    pub blocks_at: stated::Place,
    pub blocks: BlockTotals,
    pub first_block_starts_at: u64,
    pub solid_files_at: Option<stated::Place>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Beside {
    Comment {
        stored: ObjectWindow,
        encrypted: bool,
        of: Holder,
        bytes: Bytes,
    },
    SeveralVolumes,
    SolidFilesWithoutTheirBytes,
    Unreadable,
}

pub struct FormatFiles {
    place: Option<stated::Place>,
    gathered: Option<StatedFile>,
    solid_files_at: Option<stated::Place>,
    solid_files_await_their_bytes: bool,
}

pub enum Found {
    File(StatedFile),
    Beside(Beside),
    Nothing,
}

impl FormatFiles {
    pub const fn from_the_start() -> Self {
        Self {
            place: Some(stated::Place::THE_START),
            gathered: None,
            solid_files_at: None,
            solid_files_await_their_bytes: false,
        }
    }

    pub fn next(&mut self, archive: &Object<'_>) -> Result<Found, InputError> {
        while let Some(place) = self.place {
            let Some(step) = stated::step_at(archive, place)? else {
                self.place = None;
                break;
            };
            match step.stated {
                Stated::File(head) => {
                    if let Some(file) = self.file_gathered() {
                        return Ok(file);
                    }
                    self.solid_files_at = step
                        .next
                        .solid
                        .then(|| self.solid_files_at.unwrap_or(place));
                    self.gathered = Some(StatedFile {
                        head: Some(head),
                        starts_at: head.record_at,
                        encrypted: false,
                        blocks_at: step.next,
                        blocks: BlockTotals::default(),
                        first_block_starts_at: 0,
                        solid_files_at: self.solid_files_at,
                    });
                }
                Stated::Block { block, .. } => {
                    let file = self.gathered.get_or_insert(StatedFile {
                        head: None,
                        starts_at: block.data_at,
                        encrypted: false,
                        blocks_at: place,
                        blocks: BlockTotals::default(),
                        first_block_starts_at: block.data_at,
                        solid_files_at: step.next.solid.then_some(place),
                    });
                    if file.blocks.count == 0 {
                        file.blocks_at = place;
                        file.first_block_starts_at = block.data_at;
                    }
                    file.blocks.add(&block);
                }
                Stated::TheFileIsEncrypted => {
                    if let Some(file) = &mut self.gathered {
                        file.encrypted = true;
                    }
                }
                Stated::TheEnd => {
                    if let Some(found) = self.file_gathered() {
                        return Ok(found);
                    }
                    if let Some(found) = self.solid_files_left_without_their_bytes() {
                        return Ok(found);
                    }
                }
                Stated::Comment {
                    stored,
                    encrypted,
                    of,
                    bytes,
                } => {
                    self.place = Some(step.next);
                    return Ok(Found::Beside(Beside::Comment {
                        stored,
                        encrypted,
                        of,
                        bytes,
                    }));
                }
                Stated::SeveralVolumes => {
                    self.place = Some(step.next);
                    return Ok(Found::Beside(Beside::SeveralVolumes));
                }
                Stated::Unreadable(_) => {
                    if self
                        .gathered
                        .as_ref()
                        .is_some_and(|file| file.blocks.count > 0)
                        && let Some(file) = self.file_gathered()
                    {
                        return Ok(file);
                    }
                    self.place = Some(step.next);
                    return Ok(Found::Beside(Beside::Unreadable));
                }
            }
            self.place = Some(step.next);
        }
        Ok(self.file_gathered().unwrap_or(Found::Nothing))
    }

    fn file_gathered(&mut self) -> Option<Found> {
        let file = self.gathered.take()?;
        if file.blocks.count > 0 {
            self.solid_files_at = None;
            self.solid_files_await_their_bytes = false;
        } else if file.solid_files_at.is_some() {
            self.solid_files_await_their_bytes |= file.head.is_some_and(|head| head.length > 0);
        }
        Some(Found::File(file))
    }

    fn solid_files_left_without_their_bytes(&mut self) -> Option<Found> {
        self.solid_files_at = None;
        std::mem::take(&mut self.solid_files_await_their_bytes)
            .then_some(Found::Beside(Beside::SolidFilesWithoutTheirBytes))
    }
}

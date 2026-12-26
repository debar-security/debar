mod attributes;
mod decompression;
mod forks;
mod trees;

use debar_image::FoundBy;
use debar_platform::input::ObjectBytes as _;

use crate::accounts::{DecodingEnd, ReadFrom};
use crate::big_endian::{big_endian_u16, big_endian_u32};
use crate::charged_list::ChargedList;
use crate::context::ModuleContext;
use crate::hfs_plus::as_the_reference_reads::attributes::FirstLeafOfTheAttributes;
use crate::hfs_plus::as_the_reference_reads::decompression::{Decompressed, Decompression};
use crate::hfs_plus::as_the_reference_reads::forks::{ForkRead, fork_as_the_reference_reads_it};
use crate::hfs_plus::as_the_reference_reads::trees::{RecordFound, RecordsOfALeaf, Tree, TreeFile};
use crate::hfs_plus::catalog_record::{
    FILE, FILE_RECORD_BYTES, FileRecord, HandedOn, PIECES_OF_A_FILE, PieceOfAFile,
    PlaceInTheCatalog, digest_of_an_attribute,
};
use crate::hfs_plus::fork_in_place::ForkInPlace;
use crate::hfs_plus::volume::Volume;
use crate::limits::Limit;
use crate::memory_held::MemoryHeld;
use crate::module::{ModuleError, ModuleOutput, Part, PartBytes, PartRole};
use crate::object::Object;

const LARGEST_BLOCK: u32 = 1 << 20;
const MOST_LEAVES: u32 = 1000;
const UNITS_FOR_A_RECORD: u64 = 8;

pub struct ReferenceWalk<'o> {
    object: Object<'o>,
    volume: Volume,
    catalog: Tree,
    attributes: FirstLeafOfTheAttributes,
    leaves_left: u32,
    next_leaf: u32,
    leaf: Option<Leaf>,
    file: Option<File>,
    a_file_was_decompressed: bool,
    held: MemoryHeld,
}

struct Leaf {
    number: u32,
    node: Vec<u8>,
    records: RecordsOfALeaf,
}

struct File {
    record: FileRecord,
    leaf: u32,
    index: usize,
    pieces: std::slice::Iter<'static, PieceOfAFile>,
}

enum Step {
    Goes,
    Ends,
}

impl<'o> ReferenceWalk<'o> {
    pub fn of(
        object: &Object<'o>,
        volume: &Volume,
        context: &mut ModuleContext,
    ) -> Result<Option<Self>, ModuleError> {
        if volume.block_size > LARGEST_BLOCK
            || Tree::of(object, volume, TreeFile::Extents)?.is_none()
        {
            return Ok(None);
        }
        let Some(catalog) = Tree::of(object, volume, TreeFile::Catalog)? else {
            return Ok(None);
        };
        let attributes = Tree::of(object, volume, TreeFile::Attributes)?;
        if !catalog.is_a_catalog_of(volume) {
            return Ok(None);
        }
        let memory = context.regenerated_reading();
        let attributes = FirstLeafOfTheAttributes::of(object, volume, attributes, memory)?;
        let mut held = MemoryHeld::within(memory);
        if !held.is_now(attributes.bytes_held()) {
            context.reached_silently(Limit::RegeneratedReadingMemory);
            return Ok(None);
        }
        Ok(Some(Self {
            attributes,
            held,
            object: object.clone(),
            volume: *volume,
            leaves_left: catalog.nodes.min(MOST_LEAVES).saturating_add(1),
            next_leaf: catalog.first_leaf,
            catalog,
            leaf: None,
            file: None,
            a_file_was_decompressed: false,
        }))
    }

    pub fn next(
        &mut self,
        context: &mut ModuleContext,
        handed_on: &mut ChargedList<HandedOn>,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            let step = if let Some(mut file) = self.file.take() {
                if let Some(piece) = file.pieces.next().copied() {
                    let handed = self.piece_of(&file, piece, context, handed_on)?;
                    match handed {
                        Piece::HandedOn(part) => {
                            self.file = Some(file);
                            return Ok(Some(ModuleOutput::Part(part)));
                        }
                        Piece::Nothing => {
                            self.file = Some(file);
                            Step::Goes
                        }
                        Piece::EndsTheWalk => Step::Ends,
                    }
                } else {
                    Step::Goes
                }
            } else if let Some(leaf) = self.leaf.take() {
                self.next_record(leaf)?
            } else {
                self.leaf_opened(context)?
            };
            match step {
                Step::Goes => {}
                Step::Ends => return Ok(None),
            }
        }
    }

    fn leaf_opened(&mut self, context: &mut ModuleContext) -> Result<Step, ModuleError> {
        if self.next_leaf == 0 || self.leaves_left == 0 {
            return Ok(Step::Ends);
        }
        self.leaves_left = self.leaves_left.saturating_sub(1);
        let number = self.next_leaf;
        let Some(node) = self.catalog.node(&self.object, &self.volume, number)? else {
            return Ok(Step::Ends);
        };
        let Some(records) = RecordsOfALeaf::of(&node) else {
            return Ok(Step::Ends);
        };
        let held = self.attributes.bytes_held().saturating_add(node.capacity());
        if !self.held.is_now(held) {
            context.reached_silently(Limit::RegeneratedReadingMemory);
            return Ok(Step::Ends);
        }
        self.leaf = Some(Leaf {
            number,
            node,
            records,
        });
        Ok(Step::Goes)
    }

    fn next_record(&mut self, mut leaf: Leaf) -> Result<Step, ModuleError> {
        self.object
            .work()
            .charge_within_the_budget(UNITS_FOR_A_RECORD)?;
        let at = match leaf.records.next(&leaf.node) {
            RecordFound::At(at) => at,
            RecordFound::EndsTheWalk => return Ok(Step::Ends),
            RecordFound::NoMore => {
                self.next_leaf = big_endian_u32(&leaf.node, 0);
                return Ok(if self.next_leaf == leaf.number {
                    Step::Ends
                } else {
                    Step::Goes
                });
            }
        };
        let top = leaf.records.offsets_start_at;
        let key = big_endian_u16(&leaf.node, at);
        let key = usize::from(key.wrapping_add(key % 2));
        let body = at.saturating_add(key).saturating_add(2);
        if body.saturating_add(2) >= top {
            return Ok(Step::Ends);
        }
        if big_endian_u16(&leaf.node, body) == FILE {
            if body.saturating_add(FILE_RECORD_BYTES) >= top {
                return Ok(Step::Ends);
            }
            let record = FileRecord::at(&leaf.node, body);
            if record.is_a_regular_file {
                self.file = Some(File {
                    record,
                    leaf: leaf.number,
                    index: leaf.records.number_of_the_last(),
                    pieces: PIECES_OF_A_FILE.iter(),
                });
            }
        }
        self.leaf = Some(leaf);
        Ok(Step::Goes)
    }

    fn piece_of(
        &mut self,
        file: &File,
        piece: PieceOfAFile,
        context: &mut ModuleContext,
        handed_on: &mut ChargedList<HandedOn>,
    ) -> Result<Piece<'o>, ModuleError> {
        let place = PlaceInTheCatalog::of(file.leaf, file.index, piece);
        let fork = match piece {
            PieceOfAFile::Decompressed => {
                return self.decompressed(file, place, context, handed_on);
            }
            PieceOfAFile::DataFork => file.record.data,
            PieceOfAFile::ResourceFork => file.record.resource,
        };
        if fork.length == 0 || fork.blocks == 0 {
            return Ok(Piece::Nothing);
        }
        if context.admit_a_declared_size(Some(fork.length)).is_err() {
            return Ok(Piece::EndsTheWalk);
        }
        let memory = context.regenerated_reading().clone();
        let read = fork_as_the_reference_reads_it(&self.object, &self.volume, &fork, &memory)?;
        let ForkRead::Fork(read) = read else {
            return Ok(Piece::EndsTheWalk);
        };
        if read.length() == 0 {
            return Ok(Piece::Nothing);
        }
        if read.length() == fork.length {
            let _ = handed_on.pushed(HandedOn {
                place,
                reads: read.digest(&self.object.work())?,
            });
        }
        Ok(Piece::HandedOn(Self::part_of(*read, context)))
    }

    fn part_of(read: ForkInPlace<'o>, context: &ModuleContext) -> Part<'o> {
        Part {
            bytes: PartBytes::Regenerable(Box::new(read.accounted_for_in(context.accounts()))),
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::TheReference,
            },
        }
    }

    fn decompressed(
        &mut self,
        file: &File,
        place: PlaceInTheCatalog,
        context: &mut ModuleContext,
        handed_on: &mut ChargedList<HandedOn>,
    ) -> Result<Piece<'o>, ModuleError> {
        let Some(value) = self.attributes.value_of(file.record.number) else {
            return Ok(Piece::Nothing);
        };
        let mut decompression = Decompression {
            object: &self.object,
            volume: &self.volume,
            a_file_was_decompressed: &mut self.a_file_was_decompressed,
        };
        let (kept, is_as_declared) =
            match decompression.of(&value, &file.record.resource, context)? {
                Decompressed::Content {
                    kept,
                    is_as_declared,
                } => (kept, is_as_declared),
                Decompressed::Nothing => return Ok(Piece::Nothing),
                Decompressed::EndsTheWalk => return Ok(Piece::EndsTheWalk),
            };
        if kept.length() > 0 && context.admit_a_declared_size(Some(kept.length())).is_err() {
            return Ok(Piece::EndsTheWalk);
        }
        if is_as_declared {
            let _ = handed_on.pushed(HandedOn {
                place,
                reads: digest_of_an_attribute(&value, &self.object)?,
            });
        }
        if kept.length() == 0 {
            return Ok(Piece::Nothing);
        }
        Ok(Piece::HandedOn(Part {
            bytes: PartBytes::Decoded {
                kept,
                from: ReadFrom::BytesOtherPartsHold,
                ended: DecodingEnd::WhereTheFormatEndsIt,
            },
            role: PartRole::Child {
                kind: None,
                found_by: FoundBy::TheReference,
            },
        }))
    }
}

enum Piece<'o> {
    HandedOn(Part<'o>),
    Nothing,
    EndsTheWalk,
}

use debar_image::FoundBy;
use debar_platform::input::{InputError, ObjectBytes as _};

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom};
use crate::big_endian::big_endian_u16;
use crate::charged_list::{ChargedItems, ChargedList};
use crate::context::ModuleContext;
use crate::held_bytes::BoundedMemory;
use crate::hfs_plus::attributes::{Attribute, Attributes, next_attribute};
use crate::hfs_plus::behind_padding::next_behind_padding;
use crate::hfs_plus::catalog_record::{
    DigestOfWhatWasRead, FILE, FILE_RECORD_BYTES, FOLDER, FileRecord, HandedOn, PIECES_OF_A_FILE,
    PieceOfAFile, PlaceInTheCatalog, THREADS, digest_of_an_attribute,
};
use crate::hfs_plus::checked::what_keeps_it_from_holding_up;
use crate::hfs_plus::compressed_content::{
    ContentRead, MarkOfAStoredChunk, chunks_listed_as_unpacked, compressed_content,
};
use crate::hfs_plus::compression_header::{CompressionHeader, HEADER_BYTES};
use crate::hfs_plus::fork_in_place::ForkInPlace;
use crate::hfs_plus::forks::{ForkFound, Forks, KindOfFork};
use crate::hfs_plus::journal::waits_to_be_replayed;
use crate::hfs_plus::own_files::{OWN_FILES, OwnFile, THE_CATALOG_FILE, THE_STARTUP_FILE};
use crate::hfs_plus::set_aside::{
    BytesLookedAt, BytesOfNothing, BytesSetAside, a_header_describes_another_volume,
};
use crate::hfs_plus::tree::{Leaves, Tree, WasRead};
use crate::hfs_plus::volume::{Fork, Volume};
use crate::limits::Limit;
use crate::module::{ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole};
use crate::object::Object;

const LARGEST_COMPRESSION_ATTRIBUTE: u64 = 65536;
const KEY_WITHOUT_A_NAME: usize = 6;
const UNITS_FOR_A_LOOK: u64 = 4;

pub struct EverythingInTheVolume<'o> {
    object: Object<'o>,
    forks: Forks<'o>,
    attributes: Attributes<'o>,
    handed_on: ChargedList<HandedOn>,
    waiting: Vec<ModuleOutput<'o>>,
    looked_at: BytesLookedAt,
    holds_bytes_of_nothing: bool,
    memory: BoundedMemory,
    phase: Phase<'o>,
}

enum Phase<'o> {
    SetAside(BytesSetAside),
    OwnFiles {
        left: std::slice::Iter<'static, OwnFile>,
        unused: Option<UnusedInAnOwnFile<'o>>,
    },
    TheStartupFile,
    Catalog {
        leaves: Leaves<'o>,
        of_the_fork: WasRead,
        file: Option<File>,
    },
    Attributes(Leaves<'o>),
    WhetherItHoldsUp,
    Finished,
}

const NO_BYTES: ObjectWindow = ObjectWindow {
    offset: 0,
    length: 0,
};

struct UnusedInAnOwnFile<'o> {
    fork: ForkInPlace<'o>,
    windows: ChargedItems<ObjectWindow>,
    window: ObjectWindow,
    left: ObjectWindow,
    behind_its_zeros: Option<ObjectWindow>,
}

impl UnusedInAnOwnFile<'_> {
    fn next(&mut self) -> Result<Option<ObjectWindow>, InputError> {
        loop {
            if let Some(content) = self.behind_its_zeros.take() {
                return Ok(Some(content));
            }
            if self.left.length == 0 {
                let Some(window) = self.windows.next() else {
                    return Ok(None);
                };
                self.window = window;
                self.left = window;
            }
            let is_the_first = self.left.offset == self.window.offset;
            let Some(piece) = next_behind_padding(&self.fork, &mut self.left)? else {
                continue;
            };
            if !is_the_first {
                return Ok(Some(piece));
            }
            self.behind_its_zeros = (piece.offset != self.window.offset).then(|| ObjectWindow {
                offset: piece.offset,
                length: self.window.end().saturating_sub(piece.offset),
            });
            return Ok(Some(self.window));
        }
    }
}

struct File {
    record: FileRecord,
    leaf: u32,
    index: usize,
    pieces: std::slice::Iter<'static, PieceOfAFile>,
}

struct ForkWanted {
    fork: Fork,
    number: u32,
    kind: KindOfFork,
    known_at: Option<PlaceInTheCatalog>,
}

impl<'o> EverythingInTheVolume<'o> {
    pub fn of(
        object: &Object<'o>,
        volume: &Volume,
        mut handed_on: ChargedList<HandedOn>,
        context: &mut ModuleContext,
        beyond: &ModuleContext,
    ) -> Result<Self, ModuleError> {
        let object = object.clone().read_again_and_metered_by(beyond.work());
        let memory = beyond.regenerated_reading().clone();
        if object.length() < volume.length() {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        if a_header_describes_another_volume(&object, volume)? {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        if waits_to_be_replayed(&object, volume)? {
            context.reached_beyond_the_reference(Limit::NotBuilt);
        }
        let mut forks = Forks::of(&object, volume, &memory);
        named_if_not_read(forks.further_extents_read()?, context);
        let (attributes, read) = Attributes::read(&object, volume, &mut forks, &memory)?;
        named_if_not_read(read, context);
        handed_on.sort_by_key(|handed_on| handed_on.place);
        Ok(Self {
            phase: Phase::SetAside(BytesSetAside::of(&object, volume)?),
            object,
            forks,
            attributes,
            handed_on,
            waiting: Vec::new(),
            looked_at: BytesLookedAt::none(),
            holds_bytes_of_nothing: false,
            memory,
        })
    }

    pub fn next(
        &mut self,
        volume: &Volume,
        context: &mut ModuleContext,
        beyond: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(waiting) = self.waiting.pop() {
                return Ok(Some(waiting));
            }
            let handed = match std::mem::replace(&mut self.phase, Phase::Finished) {
                Phase::SetAside(mut set_aside) => {
                    if let Some(found) = set_aside.next(&self.object)? {
                        self.phase = Phase::SetAside(set_aside);
                        self.holds_bytes_of_nothing |= !found.a_file_may_hold_them;
                        self.wait_for(found.bytes, context);
                        self.waiting.pop()
                    } else {
                        self.phase = Phase::OwnFiles {
                            left: OWN_FILES.iter(),
                            unused: None,
                        };
                        None
                    }
                }
                Phase::OwnFiles {
                    mut left,
                    unused: None,
                } => {
                    if let Some(file) = left.next() {
                        let unused = self.unused_in(*file, volume, context)?;
                        self.phase = Phase::OwnFiles {
                            left,
                            unused: Some(unused),
                        };
                    } else {
                        self.phase = Phase::TheStartupFile;
                    }
                    None
                }
                Phase::OwnFiles {
                    left,
                    unused: Some(mut unused),
                } => {
                    let window = unused.next()?;
                    let handed = match window {
                        Some(window) => self.unused_handed_on(&unused.fork, window, context)?,
                        None => None,
                    };
                    self.phase = Phase::OwnFiles {
                        left,
                        unused: window.is_some().then_some(unused),
                    };
                    handed
                }
                Phase::TheStartupFile => {
                    self.phase = self.catalog_opened(volume, context)?;
                    self.fork_handed_on(
                        &ForkWanted {
                            fork: volume.startup,
                            number: THE_STARTUP_FILE,
                            kind: KindOfFork::Data,
                            known_at: None,
                        },
                        context,
                        beyond,
                    )?
                }
                Phase::Catalog {
                    leaves,
                    of_the_fork,
                    file,
                } => self.next_in_the_catalog((leaves, of_the_fork), file, context, beyond)?,
                Phase::Attributes(mut leaves) => {
                    if let Some(attribute) = next_attribute(&self.object, &mut leaves)? {
                        self.phase = Phase::Attributes(leaves);
                        self.attribute(attribute, context, beyond)?
                    } else {
                        if leaves.were_read() == WasRead::NoRoom {
                            named_if_not_read(WasRead::NoRoom, context);
                        }
                        self.phase = Phase::WhetherItHoldsUp;
                        None
                    }
                }
                Phase::WhetherItHoldsUp => {
                    let of_its_structure = what_keeps_it_from_holding_up(
                        &self.object,
                        volume,
                        &self.forks,
                        &self.memory,
                    )?;
                    let of_its_other_bytes = self.holds_bytes_of_nothing.then_some(Limit::NotBuilt);
                    if let Some(why) = of_its_structure.or(of_its_other_bytes) {
                        context.reached_beyond_the_reference(why);
                    }
                    return Ok(None);
                }
                Phase::Finished => return Ok(None),
            };
            if handed.is_some() {
                return Ok(handed);
            }
        }
    }

    fn next_in_the_catalog(
        &mut self,
        (mut leaves, of_the_fork): (Leaves<'o>, WasRead),
        file: Option<File>,
        context: &mut ModuleContext,
        beyond: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if let Some(mut file) = file {
            let piece = file.pieces.next().copied();
            let handed = match piece {
                Some(piece) => self.piece_of(&file, piece, context, beyond)?,
                None => None,
            };
            self.phase = Phase::Catalog {
                leaves,
                of_the_fork,
                file: piece.is_some().then_some(file),
            };
            return Ok(handed);
        }
        self.phase = if let Some((file,)) = next_file(&mut leaves)? {
            Phase::Catalog {
                leaves,
                of_the_fork,
                file,
            }
        } else {
            let read = of_the_fork.or(leaves.were_read());
            named_if_not_read(read, context);
            if read != WasRead::NoRoom && !self.attributes.every_compression_is_of_a_file() {
                context.reached_beyond_the_reference(Limit::DamagedStructure);
            }
            self.attributes
                .leaves(&self.memory)?
                .map_or(Phase::WhetherItHoldsUp, Phase::Attributes)
        };
        Ok(None)
    }

    fn unused_in(
        &mut self,
        file: OwnFile,
        volume: &Volume,
        context: &mut ModuleContext,
    ) -> Result<UnusedInAnOwnFile<'o>, ModuleError> {
        let surveyed = file.surveyed(volume, &self.forks, &self.memory)?;
        named_if_not_read(surveyed.read, context);
        self.behind_an_end(surveyed.behind_its_end, context)?;
        Ok(UnusedInAnOwnFile {
            fork: surveyed.fork,
            windows: surveyed.unused.into_items(),
            window: NO_BYTES,
            left: NO_BYTES,
            behind_its_zeros: None,
        })
    }

    fn unused_handed_on(
        &self,
        fork: &ForkInPlace<'o>,
        window: ObjectWindow,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(part) = fork.part(window, &self.memory)? else {
            context.reached_beyond_the_reference(Limit::ExtraSize);
            return Ok(None);
        };
        let bytes = part.accounted_for_in(context.accounts());
        Ok(Some(context.content_owed().handed_on_as(
            found_by_debar_alone(PartBytes::Regenerable(Box::new(bytes))),
        )))
    }

    fn behind_an_end(
        &mut self,
        window: ObjectWindow,
        context: &ModuleContext,
    ) -> Result<(), InputError> {
        let found = self.looked_at.found_in(&self.object, window)?;
        self.holds_bytes_of_nothing |= found != BytesOfNothing::Zeros;
        self.wait_for(found, context);
        Ok(())
    }

    fn wait_for(&mut self, found: BytesOfNothing, context: &ModuleContext) {
        let BytesOfNothing::Kept(kept) = found else {
            return;
        };
        for window in kept.behind_its_zeros.into_iter().chain([kept.whole]) {
            self.waiting.push(window_handed_on(window, context));
        }
    }

    fn catalog_opened(
        &self,
        volume: &Volume,
        context: &mut ModuleContext,
    ) -> Result<Phase<'o>, ModuleError> {
        let found = self
            .forks
            .fork(&volume.catalog, THE_CATALOG_FILE, KindOfFork::Data)?;
        let of_the_fork = found.read;
        if let Some(tree) = Tree::of(found.bytes.into_an_object())? {
            return Ok(Phase::Catalog {
                leaves: tree.leaves(&self.memory),
                of_the_fork,
                file: None,
            });
        }
        named_if_not_read(of_the_fork.or(WasRead::Damaged), context);
        Ok(self
            .attributes
            .leaves(&self.memory)?
            .map_or(Phase::WhetherItHoldsUp, Phase::Attributes))
    }

    fn piece_of(
        &mut self,
        file: &File,
        piece: PieceOfAFile,
        context: &mut ModuleContext,
        beyond: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let place = PlaceInTheCatalog::of(file.leaf, file.index, piece);
        let (fork, kind) = match piece {
            PieceOfAFile::Decompressed => return self.decompressed(file, place, context, beyond),
            PieceOfAFile::DataFork => (file.record.data, KindOfFork::Data),
            PieceOfAFile::ResourceFork => (file.record.resource, KindOfFork::Resource),
        };
        self.fork_handed_on(
            &ForkWanted {
                fork,
                number: file.record.number,
                kind,
                known_at: Some(place),
            },
            context,
            beyond,
        )
    }

    fn fork_handed_on(
        &mut self,
        wanted: &ForkWanted,
        context: &mut ModuleContext,
        beyond: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if wanted.fork.length == 0 {
            return Ok(None);
        }
        let owed = context.content_owed();
        let found = self.forks.fork(&wanted.fork, wanted.number, wanted.kind)?;
        self.behind_an_end(found.behind_its_end, context)?;
        named_if_not_read(found.read, context);
        if let Some(place) = wanted.known_at
            && self.was_handed_on(place, found.bytes.digest(&self.object.work())?)?
        {
            owed.was_never_of_this_format("a fork handed on as the reference scanner reads it");
            return Ok(None);
        }
        if found.bytes.length() == 0 {
            context
                .left_out_where_found(
                    FoundBy::DebarAlone,
                    found.read.named().unwrap_or(Limit::DamagedStructure),
                )
                .settles(owed);
            return Ok(None);
        }
        if let Err(limit) = beyond.admit_a_declared_size(Some(found.bytes.length())) {
            context
                .left_out_where_found(FoundBy::DebarAlone, limit)
                .settles(owed);
            return Ok(None);
        }
        let bytes = found.bytes.accounted_for_in(context.accounts());
        Ok(Some(owed.handed_on_as(found_by_debar_alone(
            PartBytes::Regenerable(Box::new(bytes)),
        ))))
    }

    fn decompressed(
        &mut self,
        file: &File,
        place: PlaceInTheCatalog,
        context: &mut ModuleContext,
        beyond: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Some(value) = self.attributes.compression_of(file.record.number) else {
            if file.record.is_said_to_be_compressed {
                let read = if self.attributes.every_compression_is_held() {
                    WasRead::Damaged
                } else {
                    WasRead::NoRoom
                };
                named_if_not_read(read, context);
            }
            return Ok(None);
        };
        let owed = context.content_owed();
        if value.length() > LARGEST_COMPRESSION_ATTRIBUTE {
            return Ok(left_out(owed, Limit::DamagedStructure, context));
        }
        let mut bytes = vec![0u8; usize::try_from(value.length()).unwrap_or(0)];
        value.read_at(0, &mut bytes)?;
        if self.was_handed_on(place, digest_of_an_attribute(&bytes, &self.object)?)? {
            owed.was_never_of_this_format("content handed on as the reference scanner unpacks it");
            let resource = self.resource_fork_of(file)?;
            named_if_not_read(
                resource.read.or(chunks_listed_as_unpacked(
                    CompressionHeader::of(&bytes),
                    &resource.bytes.into_an_object(),
                    beyond,
                )?),
                context,
            );
            return Ok(None);
        }
        let Some(header) = CompressionHeader::of(&bytes) else {
            return Ok(left_out(owed, Limit::DamagedStructure, context));
        };
        let behind_the_header = value.onward_from(u64::try_from(HEADER_BYTES).unwrap_or(0));
        let resource = self.resource_fork_of(file)?;
        let resource_read = resource.read;
        let resource = resource.bytes.into_an_object();
        let read = compressed_content(
            &header,
            behind_the_header.clone(),
            resource.clone(),
            MarkOfAStoredChunk::IsAMark,
            context.accounts(),
            beyond,
        )?;
        if let ContentRead::Content { content, .. } = &read
            && content.is_stored_behind_marks()
            && let ContentRead::Content { content, .. } = compressed_content(
                &header,
                behind_the_header,
                resource,
                MarkOfAStoredChunk::IsContent,
                context.accounts(),
                beyond,
            )?
        {
            let owed = context.content_owed();
            self.waiting
                .push(owed.handed_on_as(found_by_debar_alone(PartBytes::Regenerable(content))));
        }
        Ok(match read {
            ContentRead::Content { content, read } => {
                named_if_not_read(resource_read.or(read), context);
                Some(owed.handed_on_as(found_by_debar_alone(PartBytes::Regenerable(content))))
            }
            ContentRead::Empty => {
                owed.was_never_of_this_format("a compressed file that is empty");
                None
            }
            ContentRead::Damaged(read) => left_out(
                owed,
                resource_read
                    .or(read)
                    .named()
                    .unwrap_or(Limit::DamagedStructure),
                context,
            ),
            ContentRead::UnknownMethod => left_out(owed, Limit::UndecodedCompression, context),
            ContentRead::LeftOut(limit) => left_out(owed, limit, context),
        })
    }

    fn resource_fork_of(&self, file: &File) -> Result<ForkFound<'o>, InputError> {
        self.forks.fork(
            &file.record.resource,
            file.record.number,
            KindOfFork::Resource,
        )
    }

    fn attribute(
        &mut self,
        attribute: Attribute,
        context: &mut ModuleContext,
        beyond: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        match attribute {
            Attribute::InTheRecord(value) => {
                let Some(value) = self.attributes.window(value) else {
                    return Ok(None);
                };
                let owed = context.content_owed();
                let mut production = beyond.produce()?;
                let mut bytes = vec![0u8; usize::try_from(value.length()).unwrap_or(0)];
                value.read_at(0, &mut bytes)?;
                production.write(&bytes)?;
                Ok(Some(owed.handed_on_as(found_by_debar_alone(
                    PartBytes::Decoded {
                        kept: production.finished(),
                        from: ReadFrom::BytesOtherPartsHold,
                        ended: DecodingEnd::WhereTheFormatEndsIt,
                    },
                ))))
            }
            Attribute::InAFork { number, fork, name } => self.fork_handed_on(
                &ForkWanted {
                    fork,
                    number,
                    kind: KindOfFork::Attribute(name),
                    known_at: None,
                },
                context,
                beyond,
            ),
        }
    }

    fn was_handed_on(
        &self,
        place: PlaceInTheCatalog,
        reads: DigestOfWhatWasRead,
    ) -> Result<bool, InputError> {
        let handed_on = self.handed_on.as_slice();
        let halvings = u64::from(handed_on.len().checked_ilog2().unwrap_or(0));
        self.object
            .work()
            .charge_within_the_budget(halvings.saturating_add(UNITS_FOR_A_LOOK))?;
        let at = handed_on.partition_point(|handed_on| handed_on.place < place);
        Ok(handed_on
            .get(at)
            .is_some_and(|handed_on| *handed_on == HandedOn { place, reads }))
    }
}

fn next_file(leaves: &mut Leaves<'_>) -> Result<Option<(Option<File>,)>, InputError> {
    let Some(place) = leaves.next()? else {
        return Ok(None);
    };
    let record = leaves.node.get(place.at..place.ends_at).unwrap_or_default();
    let key = usize::from(big_endian_u16(record, 0));
    let body = key.saturating_add(2).next_multiple_of(2);
    let kind = big_endian_u16(record, body);
    if kind != FILE {
        let is_a_thread = THREADS.contains(&kind) && key == KEY_WITHOUT_A_NAME;
        if kind != FOLDER && !is_a_thread {
            leaves.a_record_is_damaged();
        }
        return Ok(Some((None,)));
    }
    if body.saturating_add(FILE_RECORD_BYTES) > record.len() {
        leaves.a_record_is_damaged();
        return Ok(Some((None,)));
    }
    Ok(Some((Some(File {
        record: FileRecord::at(record, body),
        leaf: leaves.number,
        index: place.index,
        pieces: PIECES_OF_A_FILE.iter(),
    }),)))
}

fn found_by_debar_alone(bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::DebarAlone,
        },
    }
}

pub fn window_handed_on<'o>(window: ObjectWindow, context: &ModuleContext) -> ModuleOutput<'o> {
    context
        .content_owed()
        .handed_on_as(found_by_debar_alone(PartBytes::Window {
            offset: window.offset,
            length: window.length,
        }))
}

fn left_out<'o>(
    owed: ContentOwed,
    limit: Limit,
    context: &mut ModuleContext,
) -> Option<ModuleOutput<'o>> {
    context
        .left_out_where_found(FoundBy::DebarAlone, limit)
        .settles(owed);
    None
}

fn named_if_not_read(read: WasRead, context: &mut ModuleContext) {
    if let Some(limit) = read.named() {
        context.reached_beyond_the_reference(limit);
    }
}

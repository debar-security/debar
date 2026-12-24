use std::collections::VecDeque;

use debar_image::FoundBy;

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom};
use crate::alz::member_decoding::{MemberDecoded, Reading, StreamEnd, decoded};
use crate::alz::member_search::name_takes_in_a_member;
use crate::alz::records::{BZIP2, DEFLATE, Member, STORED, belongs_to_several_volumes, name_of};
use crate::alz::walk::{Bytes, Place, Reference, Stated, Step, step_at};
use crate::beyond_the_reference::{contained_beyond_the_reference, read_beyond_the_reference};
use crate::context::{ModuleContext, UnprovedExtraContent};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;
use crate::window_digest::crc_of;

const LARGEST_MEMBER_LEFT_UNSCANNED: u64 = 5;

pub struct Members<'o> {
    archive: Object<'o>,
    stage: Stage,
    room: RoomAtTheStart,
    tested: u64,
    position: u64,
    extracted: u64,
    bytes_extracted: u64,
    awaiting_content: Option<Awaiting>,
    pending: VecDeque<ModuleOutput<'o>>,
}

#[derive(Debug, Clone, Copy)]
struct Awaiting {
    member: Member,
    reference: Reference,
    bytes: Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    NotOpened,
    Testing { place: Place, extractable: u64 },
    Extracting(Place),
    Done,
}

#[derive(Debug, Default, Clone, Copy)]
struct RoomAtTheStart {
    files: Option<u64>,
    bytes: Option<u64>,
}

impl<'o> Members<'o> {
    pub const fn of(archive: Object<'o>) -> Self {
        Self {
            archive,
            stage: Stage::NotOpened,
            room: RoomAtTheStart {
                files: None,
                bytes: None,
            },
            tested: 0,
            position: 0,
            extracted: 0,
            bytes_extracted: 0,
            awaiting_content: None,
            pending: VecDeque::new(),
        }
    }
}

impl<'o> PartSource<'o> for Members<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        loop {
            if let Some(output) = self.pending.pop_front() {
                return Ok(Some(output));
            }
            if let Some(awaiting) = self.awaiting_content.take() {
                self.content(&awaiting, context)?;
                continue;
            }
            match self.stage {
                Stage::NotOpened => self.open(context)?,
                Stage::Testing { place, extractable } => self.test_ahead(place, extractable)?,
                Stage::Extracting(place) => self.next_member(place, context)?,
                Stage::Done => return Ok(None),
            }
        }
    }
}

impl Members<'_> {
    fn open(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        self.room = RoomAtTheStart {
            files: context.files_left(),
            bytes: context.scan_bytes_left(),
        };
        if belongs_to_several_volumes(&self.archive)? {
            context.reached_silently(Limit::MissingVolume);
        }
        self.stage = Stage::Testing {
            place: Place::THE_START,
            extractable: 0,
        };
        Ok(())
    }

    fn test_ahead(&mut self, place: Place, extractable: u64) -> Result<(), ModuleError> {
        let step = if self.room.files.is_some_and(|files| extractable > files) {
            None
        } else {
            step_at(&self.archive, place)?
        };
        let Some(Step {
            stated:
                Stated::Member {
                    member,
                    reference: Reference::StillReads,
                    ..
                },
            next,
        }) = step
        else {
            self.tested = self.position;
            self.position = 0;
            self.stage = Stage::Extracting(Place::THE_START);
            return Ok(());
        };
        self.position = self.position.saturating_add(1);
        self.test(&member)?;
        self.stage = Stage::Testing {
            place: next,
            extractable: extractable
                .saturating_add(u64::from(member.is_extracted_by_the_reference())),
        };
        Ok(())
    }

    fn test(&mut self, member: &Member) -> Result<(), ModuleError> {
        if member.is_directory {
            return Ok(());
        }
        let name = name_of(&self.archive, member)?;
        if memchr::memchr(0, &name).is_some() {
            return Ok(());
        }
        self.pending.push_back(ModuleOutput::Entry(ContainerEntry {
            name: Some(String::from_utf8_lossy(&name).into_owned().into_bytes()),
            compressed_size: member.packed,
            real_size: member.unpacked,
            encrypted: member.is_encrypted,
            position: self.position,
        }));
        Ok(())
    }

    fn next_member(
        &mut self,
        place: Place,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let archive = read_beyond_the_reference(&self.archive, context);
        let step = step_at(&archive, place).map_err(ModuleError::Input);
        let Some(Some(Step { stated, next })) = contained_beyond_the_reference(step, context)?
        else {
            self.stage = Stage::Done;
            return Ok(());
        };
        self.stage = Stage::Extracting(next);
        match stated {
            Stated::NoEnd => context.reached_beyond_the_reference(Limit::DamagedStructure),
            Stated::Unreadable(window) => {
                if window.length > 0 {
                    context.reached_beyond_the_reference(Limit::DamagedStructure);
                }
            }
            Stated::Member {
                member,
                reference,
                bytes,
            } => {
                if reference == Reference::StillReads {
                    self.position = self.position.saturating_add(1);
                    if self.position > self.tested {
                        self.test(&member)?;
                    }
                }
                self.awaiting_content = Some(Awaiting {
                    member,
                    reference,
                    bytes,
                });
            }
        }
        Ok(())
    }

    fn content(
        &mut self,
        awaiting: &Awaiting,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let Awaiting {
            member,
            reference,
            bytes,
        } = awaiting;
        let archive = read_beyond_the_reference(&self.archive, context);
        let takes_in_a_member =
            name_takes_in_a_member(&archive, member).map_err(ModuleError::Input);
        if contained_beyond_the_reference(takes_in_a_member, context)? == Some(true) {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        if *bytes == Bytes::InsideAMemberCutShort {
            context
                .left_out_where_found(FoundBy::DebarAlone, Limit::DamagedStructure)
                .settles(context.content_owed());
            return Ok(());
        }
        if *reference == Reference::HasStopped || !member.is_extracted_by_the_reference() {
            return self.as_the_format_states(member, 0, context);
        }
        if member.packed == 0 {
            if member.unpacked > 0 {
                context.reached_silently(Limit::DamagedStructure);
            }
            return Ok(());
        }
        let is_always_extracted =
            member.method == STORED && member.packed <= LARGEST_MEMBER_LEFT_UNSCANNED;
        if !is_always_extracted && self.room.files.is_some_and(|files| self.extracted >= files) {
            context.reached(Limit::MostFiles);
            context
                .left_out_under(Limit::MostFiles)
                .settles(context.content_owed());
            self.stage = Stage::Done;
            return Ok(());
        }
        if member.is_cut_short_in(&self.archive) {
            return self.as_the_format_states(member, 0, context);
        }
        let room = Room {
            of_a_file: context.largest_file().unwrap_or(u64::MAX),
            of_the_scan: self
                .room
                .bytes
                .unwrap_or(u64::MAX)
                .saturating_sub(self.bytes_extracted),
        };
        if member.method == STORED {
            self.stored(member, room, is_always_extracted, context)
        } else {
            self.unpacked(member, room, context)
        }
    }

    fn stored(
        &mut self,
        member: &Member,
        room: Room,
        is_always_extracted: bool,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let owed = context.content_owed();
        let data = member.data_in(&self.archive);
        let length = if is_always_extracted {
            data.length
        } else {
            room.name_what_it_cuts(data.length, context);
            data.length.min(room.of_a_member())
        };
        if length == 0 {
            context.left_out_under(room.narrower()).settles(owed);
            return Ok(());
        }
        self.count(length);
        if length == data.length
            && (member.unpacked != data.length || crc_of(&self.archive, data)? != member.crc)
        {
            context.reached_silently(Limit::DamagedStructure);
        }
        self.pending.push_back(owed.handed_on_as(child(
            FoundBy::TheReference,
            window(ObjectWindow { length, ..data }),
        )));
        Ok(())
    }

    fn unpacked(
        &mut self,
        member: &Member,
        room: Room,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if room.of_a_member() == 0 {
            let owed = context.content_owed();
            room.name_what_it_cuts(
                member
                    .unpacked
                    .max(LARGEST_MEMBER_LEFT_UNSCANNED.saturating_add(1)),
                context,
            );
            context.left_out_under(room.narrower()).settles(owed);
            return Ok(());
        }
        let read = decoded(
            &self.archive,
            member,
            Reading::AsTheReferenceReads,
            room.of_a_member(),
            context,
        )?;
        if let Some(limit) = read.refused {
            let owed = context.content_owed();
            context.reached(limit);
            context.left_out_under(limit).settles(owed);
            self.count(read.length);
            return Ok(());
        }
        self.count(read.length);
        if read.end == StreamEnd::BeyondTheRoom {
            room.name_what_it_cuts(read.wanted, context);
        }
        let (given, is_proved, end) = (read.length, read.is_proved, read.end);
        if given > 0 {
            let owed = context.content_owed();
            let ended = match end {
                StreamEnd::Broken => DecodingEnd::WhereTheFormatEndsIt,
                StreamEnd::Whole | StreamEnd::BeyondTheRoom => read.ended(),
            };
            self.pending
                .extend(handed_on(read, FoundBy::TheReference, ended, owed));
        } else if is_proved {
            let owed = context.content_owed();
            holds_no_bytes(read, owed, context);
        }
        match end {
            StreamEnd::BeyondTheRoom => Ok(()),
            StreamEnd::Whole if is_proved => Ok(()),
            StreamEnd::Whole => {
                context.reached_silently(Limit::DamagedStructure);
                if given == 0 {
                    let owed = context.content_owed();
                    context
                        .left_out_under(Limit::DamagedStructure)
                        .settles(owed);
                }
                Ok(())
            }
            StreamEnd::Broken => self.as_the_format_states(member, given, context),
        }
    }

    const fn count(&mut self, length: u64) {
        if length > LARGEST_MEMBER_LEFT_UNSCANNED {
            self.extracted = self.extracted.saturating_add(1);
            self.bytes_extracted = self.bytes_extracted.saturating_add(length);
        }
    }

    fn as_the_format_states(
        &mut self,
        member: &Member,
        already_given: u64,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if member.packed == 0 {
            if member.unpacked > 0 {
                context.reached_beyond_the_reference(Limit::DamagedStructure);
            }
            return Ok(());
        }
        let owed = context.content_owed();
        if member.is_encrypted {
            context.left_out_under(Limit::Encrypted).settles(owed);
            return Ok(());
        }
        if member.is_cut_short_in(&self.archive) && !is_scanned_unproved(context) {
            context
                .left_out_where_found(FoundBy::DebarAlone, Limit::DamagedStructure)
                .settles(owed);
            return Ok(());
        }
        let room = context.largest_file().unwrap_or(u64::MAX);
        let archive = read_beyond_the_reference(&self.archive, context);
        let limit = match member.method {
            STORED => {
                let data = member.data_in(&archive);
                let is_proved = data.length == member.packed
                    && member.unpacked == member.packed
                    && match contained_beyond_the_reference(
                        crc_of(&archive, data).map_err(ModuleError::Input),
                        context,
                    )? {
                        Some(crc) => crc == member.crc,
                        None => false,
                    };
                if !is_proved {
                    context.reached_beyond_the_reference(Limit::DamagedStructure);
                }
                if data.length > 0 && (is_proved || is_scanned_unproved(context)) {
                    self.pending
                        .push_back(owed.handed_on_as(child(FoundBy::DebarAlone, window(data))));
                    return Ok(());
                }
                Limit::DamagedStructure
            }
            DEFLATE | BZIP2 if member.unpacked > room => Limit::LargestFile,
            DEFLATE | BZIP2 => {
                let read = decoded(
                    &archive,
                    member,
                    Reading::AsTheFormatStates,
                    member.unpacked.max(already_given).min(room),
                    context,
                );
                match contained_beyond_the_reference(read, context)? {
                    None => Limit::ExtraContentFailed,
                    Some(MemberDecoded {
                        refused: Some(limit),
                        ..
                    }) => limit.of_extra_content(),
                    Some(read) => {
                        if !read.is_proved {
                            context.reached_beyond_the_reference(Limit::DamagedStructure);
                        }
                        if read.is_proved && read.length == 0 {
                            holds_no_bytes(read, owed, context);
                            return Ok(());
                        }
                        if read.kept.is_some()
                            && (read.is_proved
                                || (read.length > already_given && is_scanned_unproved(context)))
                        {
                            let ended = read.ended();
                            self.pending
                                .extend(handed_on(read, FoundBy::DebarAlone, ended, owed));
                            return Ok(());
                        }
                        Limit::DamagedStructure
                    }
                }
            }
            _ => Limit::UndecodedCompression,
        };
        context
            .left_out_where_found(FoundBy::DebarAlone, limit)
            .settles(owed);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct Room {
    of_a_file: u64,
    of_the_scan: u64,
}

impl Room {
    fn of_a_member(self) -> u64 {
        let room = self.of_a_file.min(self.of_the_scan);
        if room <= LARGEST_MEMBER_LEFT_UNSCANNED {
            0
        } else {
            room
        }
    }

    const fn narrower(self) -> Limit {
        if self.of_a_file <= self.of_the_scan {
            Limit::LargestFile
        } else {
            Limit::LargestScan
        }
    }

    fn name_what_it_cuts(self, length: u64, context: &mut ModuleContext) {
        if length > self.of_a_file {
            context.reached(Limit::LargestFile);
        }
        if length > self.of_the_scan {
            context.reached(Limit::LargestScan);
        }
    }
}

fn is_scanned_unproved(context: &ModuleContext) -> bool {
    context.unproved_extra_content() == UnprovedExtraContent::Scanned
}

fn holds_no_bytes(read: MemberDecoded, owed: ContentOwed, context: &ModuleContext) {
    if let Some(accounts) = context.accounts() {
        accounts.scanned(read.lies);
    }
    owed.was_never_of_this_format("a file of no bytes");
}

fn handed_on<'o>(
    read: MemberDecoded,
    found_by: FoundBy,
    ended: DecodingEnd,
    owed: ContentOwed,
) -> Option<ModuleOutput<'o>> {
    let kept = read.kept?;
    Some(owed.handed_on_as(child(
        found_by,
        PartBytes::Decoded {
            kept,
            from: ReadFrom::TheObject(Box::new(read.lies)),
            ended,
        },
    )))
}

const fn window<'o>(window: ObjectWindow) -> PartBytes<'o> {
    PartBytes::Window {
        offset: window.offset,
        length: window.length,
    }
}

const fn child(found_by: FoundBy, bytes: PartBytes<'_>) -> Part<'_> {
    Part {
        bytes,
        role: PartRole::Child {
            kind: None,
            found_by,
        },
    }
}

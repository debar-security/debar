use std::collections::VecDeque;

use debar_image::FoundBy;

use crate::accounts::{ContentOwed, DecodingEnd};
use crate::beyond_the_reference::{contained_beyond_the_reference, read_beyond_the_reference};
use crate::byte_store::StoreError;
use crate::context::{ModuleContext, PartOutcome, UnprovedExtraContent};
use crate::lha::after_the_walk::{SearchedArchive, after_the_walk};
use crate::lha::bit_input::PastTheEnd;
use crate::lha::extraction::{Ended, Extraction, Unpacked, crc_of, unpacked};
use crate::lha::headers::{DIRECTORY, Header, Read, header_the_reference_reads_at};
use crate::lha::methods::{Method, Packed};
use crate::lha::texts_beside_a_member::{beside_the_base_name, unread_in};
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;

pub struct Members<'o> {
    archive: Object<'o>,
    next: Next,
    position: u64,
    tested: Option<Tested>,
    beside_a_member: Option<Header>,
    pending: VecDeque<ModuleOutput<'o>>,
    awaiting_the_references_part: bool,
    searched: SearchedArchive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    OfTheReference { at: u64 },
    AfterTheReference { at: u64 },
    BeyondTheReference { at: u64 },
    Nothing,
}

struct Tested {
    member: Header,
    owed: ContentOwed,
}

impl<'o> Members<'o> {
    pub fn of(archive: Object<'o>) -> Self {
        Self {
            searched: SearchedArchive::new(),
            archive,
            next: Next::OfTheReference { at: 0 },
            position: 0,
            tested: None,
            beside_a_member: None,
            pending: VecDeque::new(),
            awaiting_the_references_part: false,
        }
    }
}

impl<'o> PartSource<'o> for Members<'o> {
    fn next(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        if std::mem::take(&mut self.awaiting_the_references_part)
            && matches!(context.last_part(), Some(PartOutcome::Refused(_)))
        {
            self.stop();
        }
        loop {
            if let Some(output) = self.pending.pop_front() {
                return Ok(Some(output));
            }
            if let Some(tested) = self.tested.take() {
                if let Some(part) = self.after_the_test(tested, context)? {
                    self.awaiting_the_references_part = true;
                    return Ok(Some(part));
                }
                continue;
            }
            if let Some(member) = self.beside_a_member.take() {
                self.one_more_text_beside(member, context)?;
                continue;
            }
            match self.next {
                Next::Nothing => return Ok(None),
                Next::OfTheReference { at } => self.next_of_the_reference(at, context)?,
                Next::AfterTheReference { at } => {
                    self.next_beyond_the_reference(at, FoundBy::TheReference, context)?;
                }
                Next::BeyondTheReference { at } => {
                    self.next_beyond_the_reference(at, FoundBy::DebarAlone, context)?;
                }
            }
        }
    }
}

impl<'o> Members<'o> {
    fn stop(&mut self) {
        self.next = Next::Nothing;
        self.beside_a_member = None;
        self.pending.clear();
    }

    fn next_of_the_reference(
        &mut self,
        at: u64,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if context.admit(0).is_err() {
            self.stop();
            return Ok(());
        }
        let member = match header_the_reference_reads_at(&self.archive, at)? {
            Read::Header(member) => member,
            Read::EndOfTheArchive | Read::Broken => {
                self.next = Next::AfterTheReference { at };
                return Ok(());
            }
        };
        self.next = Next::OfTheReference {
            at: member.ends_at(),
        };
        if !member.reads_one_way {
            context.reached_silently(Limit::DamagedStructure);
        }
        if member.method == DIRECTORY {
            return self.directory(member, context);
        }
        self.pending.push_back(ModuleOutput::Entry(ContainerEntry {
            name: Some(member.name.clone()),
            compressed_size: member.packed_size,
            real_size: member.size,
            encrypted: false,
            position: self.position,
            stated_check: None,
        }));
        self.position = self.position.saturating_add(1);
        self.tested = Some(Tested {
            member,
            owed: context.content_owed(),
        });
        Ok(())
    }

    fn next_beyond_the_reference(
        &mut self,
        at: u64,
        walk_ended_for: FoundBy,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        self.next = Next::Nothing;
        let archive = read_beyond_the_reference(&self.archive, context);
        let read = after_the_walk(&archive, at, &mut self.searched).map_err(ModuleError::Input);
        let Some(after) = contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?
        else {
            return Ok(());
        };
        if after.unread.is_some() {
            context.reached_silently_where_found(walk_ended_for, Limit::DamagedStructure);
        }
        let Some(member) = after.next else {
            return Ok(());
        };
        self.next = Next::BeyondTheReference {
            at: member.ends_at(),
        };
        if !member.reads_one_way {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        if member.method == DIRECTORY {
            return self.directory(member, context);
        }
        let owed = context.content_owed();
        self.member_beyond_the_reference(member, owed, None, context)
    }

    fn directory(
        &mut self,
        member: Header,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let data = member.data_in(&self.archive);
        if data.length > 0 {
            let owed = context.content_owed();
            self.pending
                .push_back(owed.handed_on_as(child(FoundBy::DebarAlone, stored(data))));
        }
        if member.packed_size > 0 {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        self.texts_beside(member, context)
    }

    fn texts_beside(&mut self, member: Header, context: &ModuleContext) -> Result<(), ModuleError> {
        for text in beside_the_base_name(&self.archive, &member)?
            .into_iter()
            .flatten()
        {
            let owed = context.content_owed();
            self.pending
                .push_back(owed.handed_on_as(child(FoundBy::DebarAlone, stored(text))));
        }
        self.beside_a_member = Some(member);
        Ok(())
    }

    fn one_more_text_beside(
        &mut self,
        mut member: Header,
        context: &ModuleContext,
    ) -> Result<(), ModuleError> {
        while let Some(extension) = member.extensions.next_in(&self.archive)? {
            if let Some(text) = unread_in(&self.archive, &member, &extension)? {
                let owed = context.content_owed();
                self.pending
                    .push_back(owed.handed_on_as(child(FoundBy::DebarAlone, stored(text))));
                self.beside_a_member = Some(member);
                break;
            }
        }
        Ok(())
    }

    fn after_the_test(
        &mut self,
        tested: Tested,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Tested { member, owed } = tested;
        if let Err(limit) = context.admit(member.size) {
            context.left_out_under(limit).settles(owed);
            self.texts_beside(member, context)?;
            return Ok(None);
        }
        let method = Method::of(&member);
        match method {
            Method::Stored => {
                let data = member.data_in(&self.archive);
                if data.length >= member.size && member.size > 0 {
                    let window = ObjectWindow {
                        offset: data.offset,
                        length: member.size,
                    };
                    if crc_of(&self.archive, window)? != member.crc {
                        context.reached_silently(Limit::DamagedStructure);
                    }
                    let part = child(FoundBy::TheReference, stored(window));
                    self.texts_beside(member, context)?;
                    return Ok(Some(owed.handed_on_as(part)));
                }
            }
            Method::Packed(packed) if method.is_unpacked_by_the_reference() => {
                return self.member_the_reference_unpacks(member, packed, owed, context);
            }
            Method::Packed(_) | Method::Unknown => {}
        }
        self.member_beyond_the_reference(member, owed, None, context)?;
        Ok(None)
    }

    fn member_the_reference_unpacks(
        &mut self,
        member: Header,
        packed: Packed,
        owed: ContentOwed,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let extraction = unpacked(
            &self.archive,
            &member,
            packed,
            PastTheEnd::Nothing,
            FoundBy::TheReference,
            context,
        );
        let file = match extraction {
            Ok(Extraction::Unpacked(file)) => file,
            Ok(Extraction::LeftOutUnder(limit)) => {
                context.left_out_under(limit).settles(owed);
                self.texts_beside(member, context)?;
                return Ok(None);
            }
            Err(ModuleError::Store(StoreError::Refused(limit))) => {
                context.reached(limit);
                context.left_out_under(limit).settles(owed);
                self.stop();
                return Ok(None);
            }
            Err(failure) => return Err(failure),
        };
        match file.ended {
            Ended::WhereTheInputEnds | Ended::AtDamage => {
                self.member_beyond_the_reference(member, owed, Some(file), context)?;
                return Ok(None);
            }
            Ended::WholeButUnproved => self.packed_by_lhark_or_damaged(&member, context)?,
            Ended::WholeAndProved => {}
        }
        let part = settled(file, FoundBy::TheReference, owed, context);
        self.texts_beside(member, context)?;
        Ok(part)
    }

    fn packed_by_lhark_or_damaged(
        &mut self,
        member: &Header,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        if let Some(packed) = Packed::as_lhark_packs(member) {
            let archive = read_beyond_the_reference(&self.archive, context);
            let read = read_again(
                &archive,
                member,
                packed,
                PastTheEnd::OneByteOfZeros,
                context,
            );
            if let Some(Extraction::Unpacked(file)) =
                contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?
                && file.ended == Ended::WholeAndProved
            {
                let owed = context.content_owed();
                self.pending
                    .extend(settled(file, FoundBy::DebarAlone, owed, context));
                return Ok(());
            }
        }
        context.reached_silently(Limit::DamagedStructure);
        Ok(())
    }

    fn member_beyond_the_reference(
        &mut self,
        member: Header,
        owed: ContentOwed,
        as_the_reference_reads_it: Option<Unpacked>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let part =
            self.part_beyond_the_reference(&member, owed, as_the_reference_reads_it, context)?;
        self.pending.extend(part);
        self.texts_beside(member, context)
    }

    fn part_beyond_the_reference(
        &self,
        member: &Header,
        owed: ContentOwed,
        as_the_reference_reads_it: Option<Unpacked>,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let left_out = |limit: Limit, owed: ContentOwed, context: &mut ModuleContext| {
            context
                .left_out_where_found(FoundBy::DebarAlone, limit)
                .settles(owed);
        };
        if context
            .largest_file()
            .is_some_and(|largest| member.size > largest)
        {
            left_out(Limit::LargestFile, owed, context);
            return Ok(None);
        }
        let archive = read_beyond_the_reference(&self.archive, context);
        let read =
            content_beyond_the_reference(&archive, member, as_the_reference_reads_it, context);
        let file = match contained_beyond_the_reference(FoundBy::DebarAlone, read, context)? {
            Some(Beyond::Content(file)) => file,
            Some(Beyond::LeftOutUnder(limit)) => {
                left_out(limit, owed, context);
                return Ok(None);
            }
            None => {
                left_out(Limit::ExtraContentFailed, owed, context);
                return Ok(None);
            }
        };
        if !file.is_proved() {
            let named = context.left_out_where_found(FoundBy::DebarAlone, Limit::DamagedStructure);
            if file.length() == 0
                || context.unproved_extra_content() != UnprovedExtraContent::Scanned
            {
                named.settles(owed);
                return Ok(None);
            }
        }
        Ok(match file {
            Content::Stored { window, .. } if window.length == 0 => {
                holds_no_bytes(owed);
                None
            }
            Content::Stored { window, .. } => {
                Some(owed.handed_on_as(child(FoundBy::DebarAlone, stored(window))))
            }
            Content::Packed(file) => settled(file, FoundBy::DebarAlone, owed, context),
        })
    }
}

enum Beyond {
    Content(Content),
    LeftOutUnder(Limit),
}

enum Content {
    Stored { window: ObjectWindow, proved: bool },
    Packed(Unpacked),
}

impl Content {
    fn is_proved(&self) -> bool {
        match self {
            Self::Stored { proved, .. } => *proved,
            Self::Packed(file) => file.ended == Ended::WholeAndProved,
        }
    }

    fn length(&self) -> u64 {
        match self {
            Self::Stored { window, .. } => window.length,
            Self::Packed(file) => file.length(),
        }
    }
}

fn content_beyond_the_reference(
    archive: &Object<'_>,
    member: &Header,
    as_the_reference_reads_it: Option<Unpacked>,
    context: &ModuleContext,
) -> Result<Beyond, ModuleError> {
    let packed = match Method::of(member) {
        Method::Unknown => return Ok(Beyond::LeftOutUnder(Limit::UndecodedCompression)),
        Method::Stored => {
            let data = member.data_in(archive);
            let window = ObjectWindow {
                offset: data.offset,
                length: data.length.min(member.size),
            };
            let proved = window.length == member.size && crc_of(archive, window)? == member.crc;
            return Ok(Beyond::Content(Content::Stored { window, proved }));
        }
        Method::Packed(packed) => packed,
    };
    let zeros_may_be_missing = as_the_reference_reads_it
        .as_ref()
        .is_none_or(|file| file.ended == Ended::WhereTheInputEnds);
    let readings = [
        zeros_may_be_missing.then_some(packed),
        Packed::as_lhark_packs(member),
    ];
    let mut read = as_the_reference_reads_it;
    for packed in readings.into_iter().flatten() {
        match read_again(archive, member, packed, packed.past_the_end(), context)? {
            Extraction::Unpacked(file) if file.ended == Ended::WholeAndProved => {
                return Ok(Beyond::Content(Content::Packed(file)));
            }
            Extraction::Unpacked(file) => read = read.or(Some(file)),
            Extraction::LeftOutUnder(limit) => {
                return Ok(Beyond::LeftOutUnder(context.limit_of_extra_content(limit)));
            }
        }
    }
    Ok(
        read.map_or(Beyond::LeftOutUnder(Limit::DamagedStructure), |file| {
            Beyond::Content(Content::Packed(file))
        }),
    )
}

fn read_again(
    archive: &Object<'_>,
    member: &Header,
    packed: Packed,
    past_the_end: PastTheEnd,
    context: &ModuleContext,
) -> Result<Extraction, ModuleError> {
    unpacked(
        archive,
        member,
        packed,
        past_the_end,
        FoundBy::DebarAlone,
        context,
    )
}

fn settled<'o>(
    file: Unpacked,
    found_by: FoundBy,
    owed: ContentOwed,
    context: &ModuleContext,
) -> Option<ModuleOutput<'o>> {
    if file.length() == 0 {
        context
            .decoded_run(0)
            .was_decoded_from(file.lies(context), DecodingEnd::WhereTheFormatEndsIt);
        holds_no_bytes(owed);
        return None;
    }
    Some(owed.handed_on_as(child(found_by, file.into_bytes(context))))
}

fn holds_no_bytes(owed: ContentOwed) {
    owed.was_never_of_this_format("a member of no bytes");
}

const fn stored<'o>(window: ObjectWindow) -> PartBytes<'o> {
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

use std::collections::VecDeque;
use std::rc::Rc;

use debar_image::FoundBy;
use debar_platform::input::ObjectBytes;

use crate::accounts::{ContentOwed, DecodingEnd, ReadFrom, WhereItLies};
use crate::arj::as_the_format_states_it::{
    Expected, Place, Stands, a_header_may_stand_from, step_at,
};
use crate::arj::decoding::Ended;
use crate::arj::digest::crc_of;
use crate::arj::extraction::{Extraction, Method, extracted};
use crate::arj::headers::{Member, Read, Stated, read_as_the_reference_reads_it};
use crate::beyond_the_reference::{contained_beyond_the_reference, read_beyond_the_reference};
use crate::byte_store::StoreError;
use crate::context::{ModuleContext, PartOutcome, UnprovedExtraContent};
use crate::kept_window::KeptWindow;
use crate::limits::Limit;
use crate::module::{
    ContainerEntry, ModuleError, ModuleOutput, ObjectWindow, Part, PartBytes, PartRole, PartSource,
};
use crate::object::Object;

const TAG_OF_PACKED_EXTENDED_ATTRIBUTES: u8 = b'E';

pub struct Members<'o> {
    archive: Object<'o>,
    opened: bool,
    reference_at: Option<u64>,
    format_at: Option<Place>,
    position: u64,
    tested: Option<Tested>,
    pending: VecDeque<ModuleOutput<'o>>,
    awaiting_the_references_part: bool,
    reference_is_in_data_left_out: bool,
}

struct Tested {
    member: Member,
    owed: ContentOwed,
}

impl<'o> Members<'o> {
    pub fn of(archive: Object<'o>) -> Self {
        Self {
            archive,
            opened: false,
            reference_at: None,
            format_at: None,
            position: 0,
            tested: None,
            pending: VecDeque::new(),
            awaiting_the_references_part: false,
            reference_is_in_data_left_out: false,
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
            if !self.opened {
                self.open(context)?;
                continue;
            }
            match (self.reference_at, self.format_at) {
                (None, None) => return Ok(None),
                (Some(reference), Some(format)) if format.at < reference => {
                    self.next_beyond_the_reference(format, context)?;
                }
                (None, Some(format)) => self.next_beyond_the_reference(format, context)?,
                (Some(reference), format) => {
                    self.next_of_the_reference(reference, format, context)?;
                }
            }
        }
    }
}

impl<'o> Members<'o> {
    fn open(&mut self, context: &mut ModuleContext) -> Result<(), ModuleError> {
        self.opened = true;
        match read_as_the_reference_reads_it(&self.archive, 0)? {
            Read::Header(main) => self.reference_at = Some(main.data_at),
            Read::EndOfTheArchive { ends_at } => {
                if !self.nothing_stands_behind(ends_at, context)? {
                    context.reached_silently(Limit::DamagedStructure);
                }
            }
            Read::Broken { .. } => context.reached_silently(Limit::DamagedStructure),
        }
        self.stated_member_at(Place::THE_START, context)?;
        Ok(())
    }

    fn nothing_stands_behind(
        &self,
        an_end: u64,
        context: &mut ModuleContext,
    ) -> Result<bool, ModuleError> {
        if context.work_beyond_the_reference().is_none() {
            return Ok(false);
        }
        let archive = read_beyond_the_reference(&self.archive, context);
        let read = a_header_may_stand_from(&archive, an_end).map_err(ModuleError::Input);
        let may_stand = contained_beyond_the_reference(FoundBy::DebarAlone, read, context)?;
        Ok(may_stand == Some(false))
    }

    fn stop(&mut self) {
        self.reference_at = None;
        self.format_at = None;
        self.pending.clear();
    }

    fn stated_member_at(
        &mut self,
        place: Place,
        context: &mut ModuleContext,
    ) -> Result<Option<Stated>, ModuleError> {
        self.format_at = None;
        let archive = read_beyond_the_reference(&self.archive, context);
        let read = step_at(&archive, place).map_err(ModuleError::Input);
        let Some(step) = contained_beyond_the_reference(FoundBy::DebarAlone, read, context)? else {
            return Ok(None);
        };
        self.format_at = step.next;
        let (stated, is_a_member) = match step.stands {
            Stands::TheEnd { .. } => return Ok(None),
            Stands::Damage => {
                context.reached_beyond_the_reference(Limit::DamagedStructure);
                return Ok(None);
            }
            Stands::AnArchive(stated) => (stated, false),
            Stands::AMember(stated) => (stated, true),
        };
        if stated.check_holds {
            self.texts_beside_the_members(&stated, context)?;
        }
        if !stated.check_holds || self.format_at.is_none() {
            context.reached_beyond_the_reference(Limit::DamagedStructure);
        }
        Ok(is_a_member.then_some(stated))
    }

    fn texts_beside_the_members(
        &mut self,
        stated: &Stated,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        for window in [stated.comment, stated.extended].into_iter().flatten() {
            let owed = context.content_owed();
            self.pending
                .push_back(owed.handed_on_as(child(FoundBy::DebarAlone, stored(window))));
        }
        if let Some(extended) = stated.extended {
            let mut tag = [0u8; 1];
            self.archive
                .read_at(extended.offset.saturating_add(2), &mut tag)?;
            if tag == [TAG_OF_PACKED_EXTENDED_ATTRIBUTES] {
                context.reached_beyond_the_reference(Limit::UndecodedCompression);
            }
        }
        Ok(())
    }

    fn next_of_the_reference(
        &mut self,
        at: u64,
        format_at: Option<Place>,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let stated = match format_at {
            Some(place) if place.at == at && place.expected == Expected::AMember => {
                self.stated_member_at(place, context)?
            }
            _ => None,
        };
        self.reference_at = None;
        let in_data_left_out = std::mem::take(&mut self.reference_is_in_data_left_out);
        let member = match read_as_the_reference_reads_it(&self.archive, at)? {
            Read::Header(member) => Some(member),
            Read::EndOfTheArchive { .. } => None,
            Read::Broken { .. } => {
                if !in_data_left_out {
                    context.reached_silently(Limit::DamagedStructure);
                }
                None
            }
        };
        if let Some(stated) = stated
            && member
                .as_ref()
                .is_none_or(|member| member.data_at != stated.member.data_at)
        {
            self.stated_member(stated, context)?;
        }
        if let Some(member) = member {
            self.position = self.position.saturating_add(1);
            self.pending.push_back(ModuleOutput::Entry(ContainerEntry {
                name: Some(member.name.clone()),
                compressed_size: member.packed_size,
                real_size: member.size,
                encrypted: member.garbled(),
                position: self.position,
                stated_check: None,
            }));
            self.tested = Some(Tested {
                member,
                owed: context.content_owed(),
            });
        }
        Ok(())
    }

    fn next_beyond_the_reference(
        &mut self,
        place: Place,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        match self.stated_member_at(place, context)? {
            Some(stated) => self.stated_member(stated, context),
            None => Ok(()),
        }
    }

    fn after_the_test(
        &mut self,
        tested: Tested,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let Tested { member, owed } = tested;
        self.reference_at = Some(member.data_at);
        let admitted = context.admit(member.size.max(member.packed_size));
        if member.garbled() {
            context.left_out_under(Limit::Encrypted).settles(owed);
            if admitted.is_ok() {
                self.reference_at = Some(member.ends_at());
            }
            return Ok(None);
        }
        if let Err(limit) = admitted {
            context.left_out_under(limit).settles(owed);
            self.reference_is_in_data_left_out = true;
            if limit != Limit::LargestFile {
                self.format_at = None;
            }
            return Ok(None);
        }
        if member.lies_in_several_volumes() {
            context.reached_silently(Limit::MissingVolume);
        }
        match Method::of(&member) {
            Method::Unknown => {
                self.reference_is_in_data_left_out = true;
                context
                    .left_out_under(Limit::UndecodedCompression)
                    .settles(owed);
                Ok(None)
            }
            Method::Stored => Ok(self.stored_member(&member, owed, context)),
            method @ (Method::Huffman | Method::Fastest) => {
                self.decoded_member(&member, method, owed, context)
            }
        }
    }

    fn stored_member(
        &mut self,
        member: &Member,
        owed: ContentOwed,
        context: &mut ModuleContext,
    ) -> Option<ModuleOutput<'o>> {
        let window = present_of(&self.archive, member);
        self.reference_at = Some(window.end());
        if window.length < member.packed_size || member.size != member.packed_size {
            context.reached_silently(Limit::DamagedStructure);
        }
        if window.length == 0 {
            holds_no_bytes(owed);
            return None;
        }
        Some(owed.handed_on_as(child(FoundBy::TheReference, stored(window))))
    }

    fn decoded_member(
        &mut self,
        member: &Member,
        method: Method,
        owed: ContentOwed,
        context: &mut ModuleContext,
    ) -> Result<Option<ModuleOutput<'o>>, ModuleError> {
        let extracted = match extracted(
            &self.archive,
            member,
            method,
            FoundBy::TheReference,
            context,
        ) {
            Ok(Extraction::Done(extracted)) => extracted,
            Ok(Extraction::LeftOutUnder(limit))
            | Err(ModuleError::Store(StoreError::Refused(limit))) => {
                context.reached(limit);
                context.left_out_under(limit).settles(owed);
                self.stop();
                return Ok(None);
            }
            Err(failure) => return Err(failure),
        };
        let read = ObjectWindow {
            offset: member.data_at,
            length: extracted.decoding.packed_bytes_taken,
        };
        self.reference_at = Some(read.end());
        if !extracted.holds_the_listed_file {
            context.reached_silently(Limit::DamagedStructure);
        }
        let mut lies = WhereItLies::noted_in(context.accounts());
        lies.read_on_from(read);
        if extracted.kept.length() == 0 {
            context
                .decoded_run(0)
                .was_decoded_from(lies, DecodingEnd::WhereTheFormatEndsIt);
            holds_no_bytes(owed);
            return Ok(None);
        }
        if extracted.holds_the_listed_file
            && let Some(listed) = the_listed_file_alone(&extracted.kept, member)
        {
            self.pending.push_back(ModuleOutput::Part(child(
                FoundBy::DebarAlone,
                PartBytes::Decoded {
                    kept: listed,
                    from: ReadFrom::BytesOtherPartsHold,
                    ended: DecodingEnd::WhereTheFormatEndsIt,
                },
            )));
        }
        Ok(Some(owed.handed_on_as(child(
            FoundBy::TheReference,
            PartBytes::Decoded {
                kept: extracted.kept,
                from: ReadFrom::TheObject(Box::new(lies)),
                ended: end_of(extracted.decoding.ended),
            },
        ))))
    }

    fn stated_member(
        &mut self,
        stated: Stated,
        context: &mut ModuleContext,
    ) -> Result<(), ModuleError> {
        let Stated {
            member,
            check_holds,
            ..
        } = stated;
        let owed = context.content_owed();
        if !check_holds {
            context
                .left_out_where_found(FoundBy::DebarAlone, Limit::DamagedStructure)
                .settles(owed);
            return Ok(());
        }
        if member.garbled() {
            context
                .left_out_where_found(FoundBy::DebarAlone, Limit::EncryptedExtraContent)
                .settles(owed);
            return Ok(());
        }
        if member.lies_in_several_volumes() {
            context.reached_beyond_the_reference(Limit::MissingVolume);
        }
        if member.size == 0 && member.packed_size == 0 {
            holds_no_bytes(owed);
            return Ok(());
        }
        if context
            .largest_file()
            .is_some_and(|largest| member.size > largest)
        {
            context
                .left_out_where_found(FoundBy::DebarAlone, Limit::LargestFile)
                .settles(owed);
            return Ok(());
        }
        let archive = read_beyond_the_reference(&self.archive, context);
        let read = part_beyond_the_reference(&archive, &member, context);
        let left_out = match contained_beyond_the_reference(FoundBy::DebarAlone, read, context)? {
            Some(Beyond::Proved(bytes)) => {
                self.pending
                    .push_back(owed.handed_on_as(child(FoundBy::DebarAlone, bytes)));
                return Ok(());
            }
            Some(Beyond::Unproved(bytes)) => {
                let named =
                    context.left_out_where_found(FoundBy::DebarAlone, Limit::DamagedStructure);
                if bytes.length() > 0
                    && context.unproved_extra_content() == UnprovedExtraContent::Scanned
                {
                    self.pending
                        .push_back(owed.handed_on_as(child(FoundBy::DebarAlone, bytes)));
                } else {
                    named.settles(owed);
                }
                return Ok(());
            }
            Some(Beyond::LeftOutUnder(limit)) => limit,
            None => Limit::ExtraContentFailed,
        };
        context
            .left_out_where_found(FoundBy::DebarAlone, left_out)
            .settles(owed);
        Ok(())
    }
}

enum Beyond<'o> {
    Proved(PartBytes<'o>),
    Unproved(PartBytes<'o>),
    LeftOutUnder(Limit),
}

fn part_beyond_the_reference<'o>(
    archive: &Object<'_>,
    member: &Member,
    context: &ModuleContext,
) -> Result<Beyond<'o>, ModuleError> {
    let method = match Method::of(member) {
        Method::Unknown => return Ok(Beyond::LeftOutUnder(Limit::UndecodedCompression)),
        Method::Stored => {
            let window = present_of(archive, member);
            let proved = window.length == member.size && crc_of(archive, window)? == member.crc;
            return Ok(if proved {
                Beyond::Proved(stored(window))
            } else {
                Beyond::Unproved(stored(window))
            });
        }
        method @ (Method::Huffman | Method::Fastest) => method,
    };
    let extracted = match extracted(archive, member, method, FoundBy::DebarAlone, context)? {
        Extraction::Done(extracted) => extracted,
        Extraction::LeftOutUnder(limit) => {
            return Ok(Beyond::LeftOutUnder(limit.of_extra_content()));
        }
    };
    let mut lies = WhereItLies::noted_in(context.accounts());
    lies.read_on_from(ObjectWindow {
        offset: member.data_at,
        length: extracted.decoding.packed_bytes_taken,
    });
    let proved = extracted.holds_the_listed_file;
    let kept = the_listed_file_alone(&extracted.kept, member)
        .filter(|_| proved)
        .unwrap_or(extracted.kept);
    let bytes = PartBytes::Decoded {
        kept,
        from: ReadFrom::TheObject(Box::new(lies)),
        ended: end_of(extracted.decoding.ended),
    };
    Ok(if proved {
        Beyond::Proved(bytes)
    } else {
        Beyond::Unproved(bytes)
    })
}

fn the_listed_file_alone(
    kept: &Rc<dyn ObjectBytes>,
    member: &Member,
) -> Option<Rc<dyn ObjectBytes>> {
    if kept.length() <= member.size || member.size == 0 {
        return None;
    }
    let listed: Rc<dyn ObjectBytes> = Rc::new(KeptWindow::of(kept, 0, member.size)?);
    Some(listed)
}

fn present_of(archive: &Object<'_>, member: &Member) -> ObjectWindow {
    ObjectWindow {
        offset: member.data_at,
        length: archive
            .length()
            .saturating_sub(member.data_at)
            .min(member.packed_size),
    }
}

fn holds_no_bytes(owed: ContentOwed) {
    owed.was_never_of_this_format("a member of no bytes");
}

const fn end_of(ended: Ended) -> DecodingEnd {
    match ended {
        Ended::WhereDeclared => DecodingEnd::WhereTheFormatEndsIt,
        Ended::Broken => DecodingEnd::BeforeIt,
    }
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

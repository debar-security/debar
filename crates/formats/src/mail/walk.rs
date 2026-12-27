use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::{ChargedItems, ChargedList};
use crate::context::{LinksInMail, NamesOfMailParts};
use crate::encoded_lines::line_decoding::Decoding;
use crate::encoded_lines::lines::{Reading, charge_work_on, without_line_ends};
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::mail::boundaries::{delimits, starts_a_part};
use crate::mail::headers::{MediaType, PartHeaders, TransferEncoding};
use crate::mail::marker_lines::{
    is_a_binhex_notice, name_in_a_yenc_line, names_an_encoding, starts_yenc_data,
};
use crate::mail::message::{
    MailboxSeparators, Markers, Message, charge_the_names_compared, is_folded_into, read_a_header,
    read_inner_message,
};
use crate::mail::named_parts::{NamesHeld, PartName};
use crate::mail::notable_lines::{Notable, NotableLines};
use crate::mail::output::{HeldText, Output, Planned, TextSegment, YencStart};
use crate::mail::room_for_headers::RoomForHeaders;
use crate::mail::stored::{
    Mark, Span, StoredLine, StoredLines, Storing, UuencodedBlocks, is_c_space,
};
use crate::mail::typed_bounces::{LineTyping, typed_bounces};
use crate::object::Object;
use crate::text_search::contains;

const MOST_PARTS_KEPT: usize = 1024;
const NAME_OF_A_BOUNCE: PartName = PartName::Fixed(b"bounce");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Done,
    AttachmentsNotSaved,
    Failed,
    TooDeep,
    TooManyFiles,
    Unexpected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subtype {
    Plain,
    Enriched,
    Html,
    RichText,
    Mixed,
    Alternative,
    Digest,
    Signed,
    Parallel,
    Related,
    Report,
    AppleDouble,
    Encrypted,
    Knowbot,
    Unknown,
}

fn subtype_of(name: &[u8]) -> Subtype {
    const NAMES: [(&[u8], Subtype); 20] = [
        (b"plain", Subtype::Plain),
        (b"enriched", Subtype::Enriched),
        (b"html", Subtype::Html),
        (b"richtext", Subtype::RichText),
        (b"mixed", Subtype::Mixed),
        (b"alternative", Subtype::Alternative),
        (b"digest", Subtype::Digest),
        (b"signed", Subtype::Signed),
        (b"parallel", Subtype::Parallel),
        (b"related", Subtype::Related),
        (b"report", Subtype::Report),
        (b"appledouble", Subtype::AppleDouble),
        (b"fax-message", Subtype::Mixed),
        (b"encrypted", Subtype::Encrypted),
        (b"x-bfile", Subtype::Related),
        (b"knowbot", Subtype::Knowbot),
        (b"knowbot-metadata", Subtype::Knowbot),
        (b"knowbot-code", Subtype::Knowbot),
        (b"knowbot-state", Subtype::Knowbot),
        (b"", Subtype::Unknown),
    ];
    NAMES
        .iter()
        .take(NAMES.len().saturating_sub(1))
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map_or(Subtype::Unknown, |(_, subtype)| *subtype)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportRule {
    MatchedAtOnce,
    ByWhatTheExportLeaves,
}

#[derive(Debug, Default)]
struct FoundMarkers {
    encoding_line: Option<Mark>,
    binhex_line: Option<u64>,
    yenc_data: Option<YencStart>,
    yenc_name: Option<Vec<u8>>,
}

impl FoundMarkers {
    const fn any(&self) -> bool {
        self.encoding_line.is_some() || self.binhex_line.is_some() || self.yenc_data.is_some()
    }
}

struct Section<'t> {
    main_alive: bool,
    status: Status,
    kept: Vec<Option<Part>>,
    kept_too_many: bool,
    inherited: Option<&'t mut Vec<TextSegment>>,
    own_text: &'t mut Option<Vec<TextSegment>>,
    level: u32,
}

pub struct Plan {
    pub at_once: ChargedItems<Output>,
    pub names: Option<ChargedItems<PartName>>,
    pub folder: ChargedItems<Planned>,
    pub folder_scanned: bool,
    pub limit: Option<Limit>,
    pub limits_reached_silently: Vec<Limit>,
    pub texts_with_links: ChargedItems<Output>,
}

struct Part {
    message: Message,
    _room: RoomForHeaders,
    yenc_used: bool,
}

impl Part {
    const fn new(message: Message, room: RoomForHeaders) -> Self {
        Self {
            message,
            _room: room,
            yenc_used: false,
        }
    }

    fn headers(&mut self) -> &mut PartHeaders {
        &mut self.message.headers
    }
}

pub struct Walker<'r, 'o> {
    object: &'r Object<'o>,
    line_typing: Option<LineTyping<'r>>,
    most_files: Option<u64>,
    deepest_level: u32,
    links: LinksInMail,
    files: u64,
    at_once: ChargedList<Output>,
    names: NamesHeld,
    folder: ChargedList<Planned>,
    limits_reached: Vec<Limit>,
    texts_with_links: ChargedList<Output>,
    memory: BoundedMemory,
    notable: NotableLines,
}

impl<'r, 'o> Walker<'r, 'o> {
    pub fn new(
        object: &'r Object<'o>,
        line_typing: Option<LineTyping<'r>>,
        most_files: Option<u64>,
        deepest_level: u32,
        links: LinksInMail,
        names: NamesOfMailParts,
        memory: &BoundedMemory,
    ) -> Self {
        Self {
            object,
            line_typing,
            most_files,
            deepest_level,
            links,
            files: 0,
            at_once: ChargedList::within(memory),
            names: NamesHeld::within(memory, names),
            folder: ChargedList::within(memory),
            limits_reached: Vec::new(),
            texts_with_links: ChargedList::within(memory),
            memory: memory.clone(),
            notable: NotableLines::none_read_yet(),
        }
    }

    pub fn note_the_lines_of(&mut self, lines: &mut StoredLines<'_>) -> Result<(), InputError> {
        self.notable = NotableLines::none_read_yet();
        lines.note_every_line_in(&mut self.notable)
    }

    fn reached(&mut self, limit: Limit) {
        if !self.limits_reached.contains(&limit) {
            self.limits_reached.push(limit);
        }
    }

    fn held_text(&mut self, segments: Vec<TextSegment>) -> Option<HeldText> {
        if !HeldText::fits(&self.memory, &segments) {
            self.names_give_way();
        }
        let held = HeldText::within(&self.memory, segments);
        if held.is_none() {
            self.reached(Limit::RegeneratedReadingMemory);
        }
        held
    }

    fn names_give_way(&mut self) -> bool {
        let gave_way = self.names.give_way();
        if gave_way {
            self.reached(Limit::RegeneratedReadingMemory);
        }
        gave_way
    }

    fn planned_at_once(&mut self, output: Output) -> bool {
        if !self.at_once.room_for_one_more() {
            self.names_give_way();
        }
        let planned = self.at_once.pushed(output);
        if !planned {
            self.reached(Limit::RegeneratedReadingMemory);
        }
        planned
    }

    fn planned_in_the_folder(&mut self, planned: Planned) {
        if !self.folder.room_for_one_more() {
            self.names_give_way();
        }
        if !self.folder.pushed(planned) {
            self.reached(Limit::RegeneratedReadingMemory);
        }
    }

    fn note_the_limits_of(&mut self, message: &Message) {
        for limit in &message.headers.limits_reached {
            self.reached(*limit);
        }
    }

    fn note_the_limits_of_the_lines(&mut self, lines: &StoredLines<'_>) {
        if lines.ended_at_the_line_fold_limit() {
            self.reached(Limit::EmailLineFolds);
        }
    }

    pub fn walk(
        mut self,
        message: Message,
        uuencoded: Option<UuencodedBlocks>,
    ) -> Result<Plan, InputError> {
        self.note_the_limits_of(&message);
        if let Some(blocks) = uuencoded {
            self.planned_in_the_folder(Planned::UuencodedBlocks(blocks));
        }
        let has_body = self.has_lines(message.body)?;
        let status = if has_body {
            self.body(Part::new(message, self.room_for_headers()), None, 0)?
        } else {
            Status::Done
        };
        Ok(self.planned(status))
    }

    pub fn walk_mailbox(
        mut self,
        separators: &mut MailboxSeparators<'_>,
    ) -> Result<Plan, InputError> {
        let end = self.object.length();
        let mut from = 0u64;
        let status;
        loop {
            let next_separator = separators.next_separator()?;
            let to = next_separator.map_or(end, |separator| separator.start);
            let span = Span {
                from: Mark {
                    position: from,
                    storing: Storing::reading_a_mailbox_message(),
                },
                to,
            };
            let mut lines = StoredLines::new(self.object, span, Reading::First);
            self.note_the_lines_of(&mut lines)?;
            self.note_the_limits_of_the_lines(&lines);
            if let Some(blocks) = lines.take_uuencoded_blocks() {
                self.planned_in_the_folder(Planned::UuencodedBlocks(blocks));
            }
            let outcome = self.mailbox_message(span)?;
            let Some(separator) = next_separator else {
                status = outcome.unwrap_or(Status::Done);
                break;
            };
            from = match outcome {
                None | Some(Status::Failed) => separator.end,
                Some(_) => separator.start,
            };
        }
        Ok(self.planned(status))
    }

    fn mailbox_message(&mut self, span: Span) -> Result<Option<Status>, InputError> {
        let mut room = self.room_for_headers();
        let whole = Part::new(
            Message {
                headers: PartHeaders::default(),
                body: Some(span),
                markers: Markers::FromEveryLine,
            },
            self.room_for_headers(),
        );
        let outer_has_markers = self.markers(&whole)?.any();
        let Some(inner) =
            read_inner_message(self.object, span, outer_has_markers, &mut |headers| {
                self.kept_within(&mut room, headers);
            })?
        else {
            return Ok(None);
        };
        self.note_the_limits_of(&inner);
        if !self.has_lines(inner.body)? {
            return Ok(Some(Status::Done));
        }
        self.body(Part::new(inner, room), None, 0).map(Some)
    }

    fn planned(mut self, status: Status) -> Plan {
        let (folder_scanned, limit) = match status {
            Status::Done | Status::AttachmentsNotSaved | Status::Unexpected => (true, None),
            Status::Failed => (false, None),
            Status::TooDeep => (false, Some(Limit::DeepestLevel)),
            Status::TooManyFiles => (false, Some(Limit::MostFiles)),
        };
        self.limits_reached
            .retain(|reached| Some(*reached) != limit);
        Plan {
            at_once: self.at_once.into_items(),
            names: self.names.in_order(),
            folder: self.folder.into_items(),
            folder_scanned,
            limit,
            limits_reached_silently: self.limits_reached,
            texts_with_links: self.texts_with_links.into_items(),
        }
    }

    fn has_lines(&self, body: Option<Span>) -> Result<bool, InputError> {
        let Some(body) = body else {
            return Ok(false);
        };
        Ok(StoredLines::new(self.object, body, Reading::Again)
            .next_line()?
            .is_some())
    }

    fn body(
        &mut self,
        mut main: Part,
        mut inherited: Option<&mut Vec<TextSegment>>,
        level: u32,
    ) -> Result<Status, InputError> {
        if level > self.deepest_level {
            self.reached(Limit::DeepestLevel);
            return Ok(Status::TooDeep);
        }
        if self
            .most_files
            .is_some_and(|most| most > 0 && self.files >= most)
        {
            self.reached(Limit::MostFiles);
            return Ok(Status::TooManyFiles);
        }
        let mut status = Status::Done;
        let mut own_text: Option<Vec<TextSegment>> = None;
        let text_given = inherited.is_some();
        if !self.has_lines(main.message.body)? {
            return self.tail(main, status);
        }
        let subtype = subtype_of(&main.message.headers.subtype);
        let mut media = main.message.headers.media_type;
        let read_as_text = (media == MediaType::Text && subtype == Subtype::Plain)
            || (media == MediaType::Message
                && main
                    .message
                    .headers
                    .subtype
                    .eq_ignore_ascii_case(b"rfc822-headers"));
        if read_as_text {
            media = MediaType::Unstated;
            main.headers().subtype = Vec::new();
        }
        match media {
            MediaType::Unstated => {
                let segment = self.text_of(&main)?;
                active_text(&mut inherited, &mut own_text, segment);
                self.check_links_in(&mut main)?;
            }
            MediaType::Text => self.check_links_in(&mut main)?,
            MediaType::Multipart => {
                match self.multipart(&mut main, inherited, &mut own_text, text_given, level)? {
                    Some(status) => return Ok(status),
                    None => return self.tail(main, status),
                }
            }
            MediaType::Message => return self.inner_message(&main, level),
            MediaType::Application | MediaType::Extension => {
                if self.export(&mut main, ExportRule::ByWhatTheExportLeaves)? {
                    self.files = self.files.saturating_add(1);
                    main.message.body = None;
                    main.message.headers = PartHeaders::default();
                }
            }
            MediaType::Audio | MediaType::Image | MediaType::Video => {}
        }
        if !text_given && let Some(text) = &own_text {
            self.typed_bounces(text)?;
        }
        status = self.tail(main, status)?;
        Ok(status)
    }

    fn tail(&mut self, mut main: Part, status: Status) -> Result<Status, InputError> {
        let markers = self.markers(&main)?;
        let save_it = if main.message.headers.media_type == MediaType::Message {
            markers.encoding_line.is_some()
        } else if let (Some(encoding_line), Some(body)) = (markers.encoding_line, main.message.body)
        {
            self.planned_in_the_folder(
                Output::Bounce {
                    lines: Span {
                        from: encoding_line,
                        to: body.to,
                    },
                }
                .into(),
            );
            self.files = self.files.saturating_add(1);
            false
        } else {
            true
        };
        if save_it {
            self.save_text_part(&mut main)?;
        }
        Ok(status)
    }

    fn typed_bounces(&mut self, text: &[TextSegment]) -> Result<(), InputError> {
        let mut found = typed_bounces(self.object, text, self.line_typing.as_ref(), &self.memory)?;
        if found.cut && self.names_give_way() {
            drop(found);
            found = typed_bounces(self.object, text, self.line_typing.as_ref(), &self.memory)?;
        }
        if found.cut {
            self.reached(Limit::RegeneratedReadingMemory);
        }
        let mut bounces = found.bounces.peekable();
        if bounces.peek().is_none() {
            return Ok(());
        }
        let Some(held) = self.held_text(text.to_vec()) else {
            return Ok(());
        };
        for bounce in bounces {
            let planned = self.planned_at_once(Output::TypedBounce {
                text: held.clone(),
                from: bounce.from,
                until: bounce.until,
                lines: bounce.lines,
            });
            if planned && !self.names.held(NAME_OF_A_BOUNCE) {
                self.reached(Limit::RegeneratedReadingMemory);
            }
            self.files = self.files.saturating_add(1);
        }
        Ok(())
    }

    fn save_text_part(&mut self, part: &mut Part) -> Result<(), InputError> {
        part.headers().add_parameter(b"filename=textportion");
        if self.export(part, ExportRule::ByWhatTheExportLeaves)? {
            self.files = self.files.saturating_add(1);
        }
        Ok(())
    }

    fn inner_message(&mut self, main: &Part, level: u32) -> Result<Status, InputError> {
        let subtype = &main.message.headers.subtype;
        if subtype.eq_ignore_ascii_case(b"rfc822")
            || subtype.eq_ignore_ascii_case(b"delivery-status")
        {
            let Some(body) = main.message.body else {
                return Ok(Status::Failed);
            };
            let outer_has_markers = self.markers(main)?.any();
            let mut room = self.room_for_headers();
            let Some(inner) =
                read_inner_message(self.object, body, outer_has_markers, &mut |headers| {
                    self.kept_within(&mut room, headers);
                })?
            else {
                return Ok(Status::Failed);
            };
            self.note_the_limits_of(&inner);
            if inner.body.is_none() {
                return Ok(Status::Failed);
            }
            return self.body(Part::new(inner, room), None, level.saturating_add(1));
        }
        if subtype.eq_ignore_ascii_case(b"disposition-notification") {
            return Ok(Status::Done);
        }
        Ok(Status::Failed)
    }

    fn multipart(
        &mut self,
        main: &mut Part,
        inherited: Option<&mut Vec<TextSegment>>,
        own_text: &mut Option<Vec<TextSegment>>,
        text_given: bool,
        level: u32,
    ) -> Result<Option<Status>, InputError> {
        let Some(boundary) = main.message.headers.boundary() else {
            return Ok(None);
        };
        let boundary = without_line_ends(boundary).to_vec();
        if main.message.headers.subtype.is_empty() {
            main.headers().subtype = b"alternative".to_vec();
        }
        let Some(body) = main.message.body else {
            return Ok(None);
        };
        let markers = self.markers(main)?;
        let mut lines = StoredLines::new(self.object, body, Reading::Again);
        if !self.found_the_first_part(main, &markers, &boundary, &mut lines)? {
            return Ok(None);
        }
        let subtype = subtype_of(&main.message.headers.subtype);
        let mut section = Section {
            main_alive: true,
            status: Status::Done,
            kept: Vec::new(),
            kept_too_many: false,
            inherited,
            own_text,
            level,
        };
        let mut in_headers = true;
        loop {
            let first = loop {
                match lines.next_line()? {
                    None => break None,
                    Some(line) if line.text().is_empty() => {}
                    Some(line) => break Some(line),
                }
            };
            let Some(first) = first else {
                if !section.main_alive || markers.binhex_line.is_some() {
                    section.kept.push(Some(Part::new(
                        Message {
                            headers: PartHeaders::default(),
                            body: None,
                            markers: Markers::FromEveryLine,
                        },
                        self.room_for_headers(),
                    )));
                }
                break;
            };
            let part = self.read_part(&mut lines, first, &boundary, &mut in_headers, body.to)?;
            self.note_the_limits_of(&part.message);
            self.part_as_read(main, &mut section, subtype, part)?;
        }
        self.note_the_limits_of_the_lines(&lines);
        if section.kept_too_many || section.kept.len() >= MOST_PARTS_KEPT {
            self.reached(Limit::EmailMimeParts);
            return Ok(None);
        }
        let has_text = section.inherited.is_some() || section.own_text.is_some();
        if section.kept.is_empty() && !has_text {
            return Ok(Some(match section.status {
                Status::TooDeep => Status::TooDeep,
                _ => Status::AttachmentsNotSaved,
            }));
        }
        self.kept_parts(main, &mut section, subtype)?;
        if !text_given
            && let Some(segments) = section.own_text.take()
            && let Some(segments) = self.held_text(segments)
        {
            self.planned_in_the_folder(Output::TextPart { segments }.into());
            self.files = self.files.saturating_add(1);
        }
        Ok(Some(section.status))
    }

    fn found_the_first_part(
        &mut self,
        main: &mut Part,
        markers: &FoundMarkers,
        boundary: &[u8],
        lines: &mut StoredLines<'_>,
    ) -> Result<bool, InputError> {
        while let Some(line) = lines.next_line()? {
            if line.text.is_none() {
                continue;
            }
            if starts_a_part(self.object, line.text(), boundary)? {
                return Ok(true);
            }
            if markers.binhex_line == Some(line.mark.position) {
                self.binhex_export(main)?;
            } else if let Some(next) = lines.peek()?
                && markers
                    .encoding_line
                    .is_some_and(|mark| mark.position == next.mark.position)
                && main.message.headers.encoding() == TransferEncoding::AsWritten
            {
                return Ok(true);
            }
            lines.pass_over_lines_without(Notable::DelimitersAndMarkers, &self.notable);
        }
        Ok(false)
    }

    fn part_as_read(
        &mut self,
        main: &mut Part,
        section: &mut Section<'_>,
        subtype: Subtype,
        part: Part,
    ) -> Result<(), InputError> {
        match subtype {
            Subtype::Mixed
            | Subtype::Alternative
            | Subtype::Report
            | Subtype::Digest
            | Subtype::AppleDouble
            | Subtype::Knowbot
            | Subtype::Unknown => {
                let before = section.status;
                let text = active_list(&mut section.inherited, section.own_text);
                self.one_part(
                    main,
                    &mut section.main_alive,
                    part,
                    &mut section.status,
                    text,
                    section.level,
                )?;
                if section.status == Status::AttachmentsNotSaved && before == Status::Done {
                    section.status = Status::Done;
                }
            }
            Subtype::Related | Subtype::Encrypted | Subtype::Signed | Subtype::Parallel => {
                if section.kept.len() < MOST_PARTS_KEPT {
                    section.kept.push(Some(part));
                } else {
                    section.kept_too_many = true;
                }
            }
            Subtype::Plain | Subtype::Enriched | Subtype::Html | Subtype::RichText => {}
        }
        Ok(())
    }

    fn kept_parts(
        &mut self,
        main: &mut Part,
        section: &mut Section<'_>,
        subtype: Subtype,
    ) -> Result<(), InputError> {
        match subtype {
            Subtype::Related
            | Subtype::Digest
            | Subtype::Alternative
            | Subtype::Report
            | Subtype::Encrypted
            | Subtype::Mixed
            | Subtype::AppleDouble
            | Subtype::Knowbot
            | Subtype::Unknown => {
                if subtype == Subtype::Related {
                    self.related_root(section)?;
                }
                self.remaining_parts(main, section)?;
            }
            Subtype::Signed | Subtype::Parallel => {
                if !section.kept.is_empty() {
                    let index = text_part(&section.kept).unwrap_or(0);
                    if let Some(part) = section.kept.get_mut(index).and_then(Option::take) {
                        let text = active_list(&mut section.inherited, section.own_text);
                        section.status = self.body(part, text, section.level.saturating_add(1))?;
                    }
                }
            }
            Subtype::Plain | Subtype::Enriched | Subtype::Html | Subtype::RichText => {
                section.status = Status::Unexpected;
            }
        }
        Ok(())
    }

    fn related_root(&mut self, section: &mut Section<'_>) -> Result<(), InputError> {
        let text_part_found = text_part(&section.kept);
        if let Some(Some(part)) = text_part_found.and_then(|index| section.kept.get(index))
            && self.has_lines(part.message.body)?
        {
            let segment = self.text_of(part)?;
            active_text(&mut section.inherited, section.own_text, segment);
        }
        let chosen = text_part_found.or_else(|| {
            section.kept.iter().position(|part| {
                part.as_ref()
                    .is_some_and(|part| part.message.headers.media_type == MediaType::Multipart)
            })
        });
        let Some(index) = chosen else {
            return Ok(());
        };
        if let Some(part) = section.kept.get(index).and_then(Option::as_ref) {
            let part = self.read_once_more(part);
            self.note_the_limits_of(&part.message);
            let text = active_list(&mut section.inherited, section.own_text);
            section.status = self.body(part, text, section.level.saturating_add(1))?;
            if section.status == Status::Done
                && let Some(slot) = section.kept.get_mut(index)
            {
                *slot = None;
            }
        }
        Ok(())
    }

    fn remaining_parts(
        &mut self,
        main: &mut Part,
        section: &mut Section<'_>,
    ) -> Result<(), InputError> {
        if section.inherited.is_some() || section.own_text.is_some() {
            section.main_alive = false;
        }
        let mut kept = std::mem::take(&mut section.kept);
        for slot in &mut kept {
            if let Some(part) = slot.take() {
                let text = active_list(&mut section.inherited, section.own_text);
                self.one_part(
                    main,
                    &mut section.main_alive,
                    part,
                    &mut section.status,
                    text,
                    section.level.saturating_add(1),
                )?;
            }
            if section.status == Status::TooDeep {
                break;
            }
            if section.status == Status::AttachmentsNotSaved {
                section.status = Status::Done;
            }
        }
        Ok(())
    }

    fn room_for_headers(&self) -> RoomForHeaders {
        RoomForHeaders::within(&self.memory)
    }

    fn has_room_to_keep(&mut self, headers: &PartHeaders, room: &mut RoomForHeaders) -> bool {
        room.keeps(headers)
            || (self.names.would_give_back(room.missing())
                && self.names_give_way()
                && room.keeps(headers))
    }

    fn kept_within(&mut self, room: &mut RoomForHeaders, headers: &mut PartHeaders) {
        if self.has_room_to_keep(headers, room) {
            return;
        }
        *headers = headers.shortened_for_want_of_room();
        let _held_or_as_short_as_can_be = room.keeps(headers);
    }

    fn read_once_more(&mut self, part: &Part) -> Part {
        let mut room = self.room_for_headers();
        let read = &part.message.headers;
        let headers = if self.has_room_to_keep(read, &mut room) {
            read.clone()
        } else {
            let short = read.shortened_for_want_of_room();
            let _held_or_as_short_as_can_be = room.keeps(&short);
            short
        };
        Part {
            message: Message {
                headers,
                body: part.message.body,
                markers: part.message.markers,
            },
            _room: room,
            yenc_used: part.yenc_used,
        }
    }

    fn read_part(
        &mut self,
        lines: &mut StoredLines<'_>,
        first: StoredLine,
        boundary: &[u8],
        in_headers: &mut bool,
        end: u64,
    ) -> Result<Part, InputError> {
        let mut part = PartHeaders::default();
        let mut room = self.room_for_headers();
        let mut body_from: Option<Mark> = None;
        let mut body_to = end;
        let mut current = Some(first);
        while let Some(line) = current.take() {
            if *in_headers {
                self.part_header_line(lines, line, (&mut part, &mut room), in_headers)?;
                self.kept_within(&mut room, &mut part);
            } else if let Some(text) = line.text.as_deref()
                && let Some(delimits) = delimits(self.object, text, boundary)?
            {
                *in_headers = delimits.starts_a_part();
                body_to = line.mark.position;
                break;
            } else {
                body_from.get_or_insert(line.mark);
                lines.pass_over_lines_without(Notable::Delimiters, &self.notable);
            }
            current = lines.next_line()?;
        }
        charge_the_names_compared(self.object, &mut part)?;
        Ok(Part::new(
            Message {
                headers: part,
                body: body_from.map(|from| Span { from, to: body_to }),
                markers: Markers::FromEveryLine,
            },
            room,
        ))
    }

    fn part_header_line(
        &mut self,
        lines: &mut StoredLines<'_>,
        line: StoredLine,
        (part, room): (&mut PartHeaders, &mut RoomForHeaders),
        in_headers: &mut bool,
    ) -> Result<(), InputError> {
        let Some(text) = line.text.as_deref() else {
            if let Some(next) = lines.peek()?.and_then(|next| next.text.as_deref()) {
                if part.encoding() == TransferEncoding::AsWritten
                    && part.media_type == MediaType::Application
                    && contains(next, b"base64")
                {
                    part.add_transfer_encoding(b"base64");
                    return Ok(());
                }
                if next.starts_with(b"Content") || next.starts_with(b"filename=") {
                    return Ok(());
                }
            }
            *in_headers = false;
            return Ok(());
        };
        if text.first().is_some_and(|first| is_c_space(*first)) {
            part.add_parameter(text);
            if part.media_type == MediaType::Unstated {
                part.media_type = MediaType::Application;
            }
            return Ok(());
        }
        let mut full = crate::mail::header_text::without_comments_or_as_is(text);
        let mut cut_short = false;
        let mut current = line;
        while is_folded_into(current.text(), lines.peek()?) {
            let Some(next) = lines.next_line()? else {
                break;
            };
            if next.text().len() == 1 {
                *in_headers = false;
                break;
            }
            let length = full.len().saturating_add(next.text().len());
            cut_short = cut_short || !room.holds_while_read(length);
            if !cut_short {
                full.extend_from_slice(next.text());
            }
            current = next;
        }
        if cut_short {
            part.cut_short_for_want_of_room();
        }
        read_a_header(self.object, part, &full)?;
        Ok(())
    }

    fn one_part(
        &mut self,
        main: &mut Part,
        main_alive: &mut bool,
        mut part: Part,
        status: &mut Status,
        text: Option<&mut Vec<TextSegment>>,
        level: u32,
    ) -> Result<(), InputError> {
        if *status != Status::Done {
            return Ok(());
        }
        let mut adds_to_text = false;
        match part.message.headers.media_type {
            MediaType::Application
            | MediaType::Audio
            | MediaType::Image
            | MediaType::Video
            | MediaType::Extension => {}
            MediaType::Unstated => {
                let part_markers = self.markers(&part)?;
                if *main_alive {
                    if part_markers.binhex_line.is_some() {
                        self.binhex_export(main)?;
                    }
                    *main_alive = false;
                } else if part_markers.binhex_line.is_some() {
                    self.binhex_export(&mut part)?;
                    part.message.body = None;
                    part.message.headers = PartHeaders::default();
                }
                adds_to_text = true;
            }
            MediaType::Text => {
                let disposition = part.message.headers.disposition().to_vec();
                if !disposition.eq_ignore_ascii_case(b"attachment") {
                    if !disposition.is_empty() && !disposition.eq_ignore_ascii_case(b"inline") {
                        return Ok(());
                    }
                    *main_alive = false;
                    let plain = subtype_of(&part.message.headers.subtype) == Subtype::Plain;
                    if plain && part.message.headers.encoding() == TransferEncoding::AsWritten {
                        adds_to_text = !part.message.headers.has_filename();
                    } else {
                        self.check_links_in(&mut part)?;
                        part.headers().add_parameter(b"filename=mixedtextportion");
                    }
                }
            }
            MediaType::Message => {
                let unencoded = matches!(
                    part.message.headers.encoding(),
                    TransferEncoding::AsWritten
                        | TransferEncoding::EightBit
                        | TransferEncoding::Binary
                );
                if unencoded && self.markers(&part)?.encoding_line.is_none() {
                    return Ok(());
                }
                self.save_text_part(&mut part)?;
                return Ok(());
            }
            MediaType::Multipart => {
                *status = self.body(part, text, level.saturating_add(1))?;
                return Ok(());
            }
        }
        if self.export(&mut part, ExportRule::MatchedAtOnce)? && !adds_to_text {
            self.files = self.files.saturating_add(1);
        }
        Ok(())
    }

    fn binhex_export(&mut self, message: &mut Part) -> Result<(), InputError> {
        if message.message.headers.encoding() == TransferEncoding::AsWritten {
            message.headers().add_transfer_encoding(b"x-binhex");
        }
        if self.export(message, ExportRule::ByWhatTheExportLeaves)? {
            self.files = self.files.saturating_add(1);
        }
        Ok(())
    }

    fn check_links_in(&mut self, part: &mut Part) -> Result<(), InputError> {
        let Some(body) = part.message.body else {
            return Ok(());
        };
        if !self.has_lines(Some(body))? {
            return Ok(());
        }
        let markers = self.markers(part)?;
        let mut yenc = (!part.yenc_used).then_some(markers.yenc_data).flatten();
        let exports = export_encodings(&mut part.message.headers, &mut yenc);
        charge_the_names_compared(self.object, &mut part.message.headers)?;
        if yenc.is_none() && markers.yenc_data.is_some() {
            part.yenc_used = true;
        }
        if self.links == LinksInMail::Checked
            && exports.completed
            && let Some((_, decoding, from)) = exports.outputs.last()
        {
            let text = Output::Lines {
                lines: Span {
                    from: from.unwrap_or(body.from),
                    to: body.to,
                },
                decoding: *decoding,
            };
            if !self.texts_with_links.room_for_one_more() {
                self.names_give_way();
            }
            if !self.texts_with_links.pushed(text) {
                self.reached(Limit::RegeneratedReadingMemory);
            }
        }
        Ok(())
    }

    fn export(&mut self, part: &mut Part, rule: ExportRule) -> Result<bool, InputError> {
        let Some(body) = part.message.body else {
            return Ok(false);
        };
        if !self.has_lines(Some(body))? {
            return Ok(false);
        }
        let markers = self.markers(part)?;
        let mut yenc = (!part.yenc_used).then_some(markers.yenc_data).flatten();
        let exports = export_encodings(&mut part.message.headers, &mut yenc);
        charge_the_names_compared(self.object, &mut part.message.headers)?;
        if yenc.is_none() && markers.yenc_data.is_some() {
            part.yenc_used = true;
        }
        let count = exports.outputs.len();
        for (index, (encoding, decoding, from)) in exports.outputs.into_iter().enumerate() {
            let output = Output::Lines {
                lines: Span {
                    from: from.unwrap_or(body.from),
                    to: body.to,
                },
                decoding,
            };
            let last = index.saturating_add(1) == count && exports.completed;
            let at_once = last
                && match rule {
                    ExportRule::MatchedAtOnce => true,
                    ExportRule::ByWhatTheExportLeaves => {
                        exports.through_the_loop
                            && count == 1
                            && encoding != TransferEncoding::AsWritten
                    }
                };
            if !at_once {
                self.planned_in_the_folder(output.into());
            } else if self.planned_at_once(output) && self.names.are_wanted() {
                let named_by_its_yenc_line = from.is_some() && !exports.named_by_the_headers_alone;
                let stated = if named_by_its_yenc_line {
                    markers.yenc_name.as_deref()
                } else {
                    part.message.headers.filename()
                };
                charge_work_on(self.object, stated.map_or(0, <[u8]>::len))?;
                let is_held = if !named_by_its_yenc_line && part.message.headers.are_cut_short() {
                    self.names.held(PartName::NotHeld)
                } else {
                    self.names.held_as_stated(stated)
                };
                if !is_held {
                    self.reached(Limit::RegeneratedReadingMemory);
                }
            }
        }
        Ok(exports.completed)
    }

    fn text_of(&mut self, part: &Part) -> Result<Option<TextSegment>, InputError> {
        let Some(body) = part.message.body else {
            return Ok(None);
        };
        if part.message.headers.encoding() == TransferEncoding::AsWritten {
            return Ok(Some(TextSegment::AsWritten { lines: body }));
        }
        let markers = self.markers(part)?;
        let yenc = (!part.yenc_used).then_some(markers.yenc_data).flatten();
        Ok(Some(TextSegment::Decoded {
            lines: body,
            encodings: part.message.headers.encodings.clone(),
            yenc_from: yenc,
        }))
    }

    fn markers(&mut self, part: &Part) -> Result<FoundMarkers, InputError> {
        let mut found = FoundMarkers::default();
        let Some(body) = part.message.body else {
            return Ok(found);
        };
        let skip_first = match part.message.markers {
            Markers::None => return Ok(found),
            Markers::AfterTheFirstLine => true,
            Markers::FromEveryLine => false,
        };
        let mut lines = StoredLines::new(self.object, body, Reading::Again);
        if skip_first {
            lines.next_line()?;
        }
        let mut awaiting_yenc_data = false;
        while let Some(line) = lines.next_line()? {
            if awaiting_yenc_data {
                found.yenc_data = Some(YencStart::At(line.mark));
                awaiting_yenc_data = false;
            }
            let Some(text) = line.text.as_deref() else {
                continue;
            };
            if found.encoding_line.is_none() && names_an_encoding(text) && !contains(text, b"7bit")
            {
                found.encoding_line = Some(line.mark);
            } else if found.binhex_line.is_none() && is_a_binhex_notice(self.object, text)? {
                found.binhex_line = Some(line.mark.position);
            } else if found.yenc_data.is_none() && starts_yenc_data(text) {
                found.yenc_data = Some(YencStart::AfterTheLastLine);
                found.yenc_name = name_in_a_yenc_line(text).map(<[u8]>::to_vec);
                awaiting_yenc_data = true;
            }
            if !awaiting_yenc_data {
                lines.pass_over_lines_without(Notable::Markers, &self.notable);
            }
        }
        if lines.ended_at_the_line_fold_limit() {
            self.reached(Limit::EmailLineFolds);
        }
        Ok(found)
    }
}

struct Exports {
    outputs: Vec<(TransferEncoding, Decoding, Option<Mark>)>,
    through_the_loop: bool,
    completed: bool,
    named_by_the_headers_alone: bool,
}

fn export_encodings(headers: &mut PartHeaders, yenc: &mut Option<YencStart>) -> Exports {
    let named_by_the_headers_alone = headers.encodings.is_empty();
    if named_by_the_headers_alone {
        if headers.filename().is_none() {
            headers.add_parameter(b"name=attachment");
        } else if !headers.has_filename() {
            headers.add_transfer_encoding(b"7-bit");
        }
        if headers.encodings.is_empty() {
            return Exports {
                outputs: vec![(TransferEncoding::AsWritten, Decoding::AsWritten, None)],
                through_the_loop: false,
                completed: true,
                named_by_the_headers_alone,
            };
        }
    }
    let mut outputs = Vec::new();
    let mut index = 0usize;
    while let Some(&listed) = headers.encodings.get(index) {
        if (listed == TransferEncoding::Yencode || index == 0)
            && let Some(from) = yenc.take()
        {
            let YencStart::At(from) = from else {
                return Exports {
                    outputs,
                    through_the_loop: true,
                    completed: false,
                    named_by_the_headers_alone,
                };
            };
            outputs.push((TransferEncoding::Yencode, Decoding::YEnc, Some(from)));
            index = index.saturating_add(1);
            continue;
        }
        let mut encoding = listed;
        if encoding == TransferEncoding::Uuencode {
            encoding = TransferEncoding::AsWritten;
            if let Some(slot) = headers.encodings.get_mut(index) {
                *slot = encoding;
            }
        }
        if headers.filename().is_none() {
            headers.add_parameter(b"name=attachment");
        } else if encoding == TransferEncoding::AsWritten {
            headers.add_transfer_encoding(b"base64");
        }
        outputs.push((encoding, decoding_of(encoding), None));
        index = index.saturating_add(1);
    }
    Exports {
        outputs,
        through_the_loop: true,
        completed: true,
        named_by_the_headers_alone,
    }
}

const fn decoding_of(encoding: TransferEncoding) -> Decoding {
    match encoding {
        TransferEncoding::AsWritten
        | TransferEncoding::EightBit
        | TransferEncoding::Binary
        | TransferEncoding::Binhex
        | TransferEncoding::Uuencode => Decoding::AsWritten,
        TransferEncoding::QuotedPrintable => Decoding::QuotedPrintable,
        TransferEncoding::Base64 => Decoding::Base64,
        TransferEncoding::Yencode => Decoding::YEnc,
    }
}

fn text_part(parts: &[Option<Part>]) -> Option<usize> {
    let mut found = None;
    for (index, part) in parts.iter().enumerate() {
        let Some(part) = part else {
            continue;
        };
        if part.message.headers.media_type == MediaType::Text {
            if part.message.headers.subtype.eq_ignore_ascii_case(b"html") {
                return Some(index);
            }
            found = Some(index);
        }
    }
    found
}

fn active_list<'t>(
    inherited: &'t mut Option<&mut Vec<TextSegment>>,
    own: &'t mut Option<Vec<TextSegment>>,
) -> Option<&'t mut Vec<TextSegment>> {
    match inherited {
        Some(list) => Some(&mut **list),
        None => own.as_mut(),
    }
}

fn active_text(
    inherited: &mut Option<&mut Vec<TextSegment>>,
    own: &mut Option<Vec<TextSegment>>,
    segment: Option<TextSegment>,
) {
    let Some(segment) = segment else {
        return;
    };
    match inherited {
        Some(list) => list.push(segment),
        None => own.get_or_insert_with(Vec::new).push(segment),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use crate::byte_store::ProducedInMemory;
    use crate::mail::message::{Opened, open_message_file};
    use crate::mail::output::produce;

    const LINE_LENGTH: usize = 64;
    const LINES_BEFORE_THE_LAST_OF_A_STRETCH: usize = 15;

    fn line(text: &str) -> String {
        format!("{text:x<width$}\n", width = LINE_LENGTH - 1)
    }

    fn lines_before_the_last_of_a_stretch() -> String {
        line("words").repeat(LINES_BEFORE_THE_LAST_OF_A_STRETCH)
    }

    fn contents_of(message: &str) -> Vec<Vec<u8>> {
        let object = Object::held(
            message.as_bytes().to_vec(),
            debar_matching::WorkMeter::unlimited(),
        );
        let Opened::Message(message) = open_message_file(&object).unwrap() else {
            panic!("not a message");
        };
        let mut walker = Walker::new(
            &object,
            None,
            None,
            64,
            LinksInMail::NotChecked,
            NamesOfMailParts::NotTested,
            &BoundedMemory::bounded_by(None),
        );
        walker
            .note_the_lines_of(&mut StoredLines::new(
                &object,
                message.body.unwrap(),
                Reading::First,
            ))
            .unwrap();
        let plan = walker.walk(message, None).unwrap();
        plan.at_once
            .chain(plan.folder.filter_map(|planned| match planned {
                Planned::Output(output) => Some(output),
                Planned::UuencodedBlocks(_) => None,
            }))
            .map(|output| {
                let mut production = ProducedInMemory::default();
                produce(&object, &output, &mut production, u64::MAX).unwrap();
                production.bytes
            })
            .collect()
    }

    #[test]
    fn yenc_data_that_starts_a_stretch_of_plain_lines_is_decoded() {
        let message = format!(
            "From: a\nContent-Type: application/x; name=a\n\n{}{}KKK\n{}",
            lines_before_the_last_of_a_stretch(),
            line("=ybegin line=128 "),
            line("words").repeat(64)
        );
        assert!(
            contents_of(&message)
                .iter()
                .any(|content| content.starts_with(b"!!!"))
        );
    }

    #[test]
    fn an_encoding_named_far_into_the_lines_before_any_delimiter_starts_a_part() {
        let message = format!(
            "From: a\nContent-Type: multipart/mixed; boundary=q\n\n{}\
             Content-Transfer-Encoding: base64\n\nUEFZTE9BRA==\n",
            line("words").repeat(64)
        );
        assert!(contents_of(&message).contains(&b"PAYLOAD".to_vec()));
    }

    #[test]
    fn a_delimiter_that_ends_a_stretch_starts_the_part_after_it() {
        let boundary = "Q".repeat(LINE_LENGTH - 3);
        let message = format!(
            "From: a\nContent-Type: multipart/mixed; boundary={boundary}\n\n{}--{boundary}\n\
             Content-Type: application/x\n\nPAYLOAD\n",
            lines_before_the_last_of_a_stretch(),
        );
        assert!(contents_of(&message).contains(&b"PAYLOAD\n".to_vec()));
    }
}

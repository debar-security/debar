use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::{ChargedItems, ChargedList};
use crate::context::LinksInMail;
use crate::held_bytes::BoundedMemory;
use crate::limits::Limit;
use crate::mail::boundaries::{delimits, starts_a_part};
use crate::mail::header_text::contains;
use crate::mail::headers::{HeaderReading, MediaType, PartHeaders, TransferEncoding};
use crate::mail::line_decoding::Decoding;
use crate::mail::lines::{Reading, without_line_ends};
use crate::mail::marker_lines::{is_a_binhex_notice, names_an_encoding, starts_yenc_data};
use crate::mail::message::{
    MailboxSeparators, Markers, Message, charge_the_names_compared, is_folded_into, read_a_header,
    read_inner_message,
};
use crate::mail::notable_lines::{Notable, NotableLines};
use crate::mail::output::{HeldText, Output, Planned, TextSegment, YencStart};
use crate::mail::stored::{
    Mark, Span, StoredLine, StoredLines, Storing, UuencodedBlocks, is_c_space,
};
use crate::mail::text_lines::TextPosition;
use crate::mail::typed_bounces::{LineTyping, TypedBounce, typed_bounces};
use crate::mail::what_is_opened::{
    can_delimit_parts, first_encoded_after_its_header, message_from, something_is_found_in,
};
use crate::mail::written_encodings::is_written_in;
use crate::object::Object;

const MOST_PARTS_KEPT: usize = 1024;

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

#[derive(Debug, Default, Clone, Copy)]
struct FoundMarkers {
    encoding_line: Option<Mark>,
    binhex_line: Option<u64>,
    yenc_data: Option<YencStart>,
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
    pub folder: ChargedItems<Planned>,
    pub folder_scanned: bool,
    pub limit: Option<Limit>,
    pub limits_reached_silently: Vec<Limit>,
    pub texts_with_links: ChargedItems<Output>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Part,
    OwnTextOfTheObject,
}

#[derive(Clone)]
struct Part {
    message: Message,
    standing: Standing,
    yenc_used: bool,
}

impl Part {
    const fn new(message: Message, standing: Standing) -> Self {
        Self {
            message,
            standing,
            yenc_used: false,
        }
    }

    fn headers(&mut self) -> &mut PartHeaders {
        &mut self.message.headers
    }

    fn is_the_objects_own_text(&self) -> bool {
        self.standing == Standing::OwnTextOfTheObject
    }
}

pub struct Walker<'r, 'o> {
    object: &'r Object<'o>,
    line_typing: Option<LineTyping<'r>>,
    most_files: Option<u64>,
    deepest_level: u32,
    links: LinksInMail,
    standing: Standing,
    files: u64,
    at_once: ChargedList<Output>,
    folder: ChargedList<Planned>,
    limits_reached: Vec<Limit>,
    bounces_opened_from: Option<u64>,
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
        standing: Standing,
        memory: &BoundedMemory,
    ) -> Self {
        Self {
            object,
            line_typing,
            most_files,
            deepest_level,
            links,
            standing,
            files: 0,
            at_once: ChargedList::within(memory),
            folder: ChargedList::within(memory),
            limits_reached: Vec::new(),
            bounces_opened_from: None,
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
        let held = HeldText::within(&self.memory, segments);
        if held.is_none() {
            self.reached(Limit::RegeneratedReadingMemory);
        }
        held
    }

    fn planned_at_once(&mut self, output: Output) {
        if !self.at_once.pushed(output) {
            self.reached(Limit::RegeneratedReadingMemory);
        }
    }

    fn planned_in_the_folder(&mut self, planned: Planned) {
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
            self.body(Part::new(message, self.standing), None, 0)?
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
        let whole = Part::new(
            Message {
                headers: PartHeaders::default(),
                body: Some(span),
                markers: Markers::FromEveryLine,
            },
            self.standing,
        );
        let outer_has_markers = self.markers(&whole)?.any();
        let Some(inner) = self.inner_message_in(span, outer_has_markers)? else {
            return Ok(None);
        };
        self.note_the_limits_of(&inner);
        if !self.has_lines(inner.body)? {
            return Ok(Some(Status::Done));
        }
        self.body(Part::new(inner, self.standing), None, 0)
            .map(Some)
    }

    fn planned(mut self, status: Status) -> Plan {
        let opens_only_what_is_found = self.opens_only_what_is_found();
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
            folder: self.folder.into_items(),
            folder_scanned: folder_scanned || opens_only_what_is_found,
            limit,
            limits_reached_silently: self.limits_reached,
            texts_with_links: self.texts_with_links.into_items(),
        }
    }

    fn opens_only_what_is_found(&self) -> bool {
        self.standing == Standing::OwnTextOfTheObject
    }

    fn header_reading(&self) -> HeaderReading {
        match self.standing {
            Standing::Part => HeaderReading::WithItsQuirks,
            Standing::OwnTextOfTheObject => HeaderReading::AsMailReadersDo,
        }
    }

    fn inner_message_in(
        &self,
        body: Span,
        outer_has_markers: bool,
    ) -> Result<Option<Message>, InputError> {
        let names = self.header_reading();
        let mut inner = read_inner_message(self.object, body, outer_has_markers, names)?;
        if self.opens_only_what_is_found()
            && let Some(inner) = &mut inner
        {
            inner.markers = Markers::FromEveryLine;
        }
        Ok(inner)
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
            let nothing_is_left = main.is_the_objects_own_text()
                && !something_is_found_in(self.object, main.message)?;
            if nothing_is_left {
                return Ok(Status::Done);
            }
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
            return self.tail(main, status, level);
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
                    None => return self.tail(main, status, level),
                }
            }
            MediaType::Message if self.opens_only_what_is_found() => {
                if let Some(attached) = self.message_attached_to(&main)? {
                    return self.body(attached, None, level.saturating_add(1));
                }
            }
            MediaType::Message => return self.inner_message(&main, level),
            MediaType::Application | MediaType::Extension if self.opens_only_what_is_found() => {}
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
            status = self.typed_bounces(text, &main, level)?;
        }
        if status != Status::Done {
            return Ok(status);
        }
        self.tail(main, status, level)
    }

    fn tail(&mut self, mut main: Part, status: Status, level: u32) -> Result<Status, InputError> {
        if self.opens_only_what_is_found() {
            return Ok(match self.what_is_found_in(&main, level)? {
                Status::TooDeep => Status::TooDeep,
                Status::TooManyFiles => Status::TooManyFiles,
                _ => status,
            });
        }
        let markers = self.markers(&main)?;
        let save_it = if main.message.headers.media_type == MediaType::Message {
            markers.encoding_line.is_some()
        } else if let (Some(encoding_line), Some(body)) = (markers.encoding_line, main.message.body)
        {
            self.handed_on_from(encoding_line, body.to);
            false
        } else {
            true
        };
        if save_it {
            self.save_text_part(&mut main)?;
        }
        Ok(status)
    }

    fn handed_on_from(&mut self, encoding_line: Mark, to: u64) {
        let lines = Span {
            from: encoding_line,
            to,
        };
        self.planned_in_the_folder(Output::Bounce { lines }.into());
        self.files = self.files.saturating_add(1);
    }

    fn what_is_found_in(&mut self, main: &Part, level: u32) -> Result<Status, InputError> {
        let Some(body) = main.message.body else {
            return Ok(Status::Done);
        };
        self.decoded_as_it_states(main)?;
        let Some((line, found)) = first_encoded_after_its_header(self.object, body)? else {
            return Ok(Status::Done);
        };
        if self.held_by_a_bounce(line.position) {
            return Ok(Status::Done);
        }
        self.found_message(found, level)
    }

    fn found_message(&mut self, found: Message, level: u32) -> Result<Status, InputError> {
        self.note_the_limits_of(&found);
        let found = Part::new(found, Standing::OwnTextOfTheObject);
        self.body(found, None, level.saturating_add(1))
    }

    fn decoded_as_it_states(&mut self, part: &Part) -> Result<HandedOn, InputError> {
        let Some(body) = part.message.body else {
            return Ok(HandedOn::Nothing);
        };
        let mut outputs: Vec<Output> = Vec::new();
        let mut plan = |lines, decoding| {
            let output = Output::Lines { lines, decoding };
            if !outputs.contains(&output) {
                outputs.push(output);
            }
        };
        let yenc = self.markers(part)?.yenc_data;
        if let Some(YencStart::At(from)) = yenc {
            plan(Span { from, to: body.to }, Decoding::YEnc);
        }
        let encodings = &part.message.headers.encodings;
        for encoding in encodings {
            let is_begun_by_a_marker = *encoding == TransferEncoding::Yencode && yenc.is_some();
            if is_begun_by_a_marker
                || part.is_the_objects_own_text() && !is_written_in(self.object, body, *encoding)?
            {
                continue;
            }
            plan(body, decoding_of(*encoding));
        }
        if encodings.is_empty() && !part.is_the_objects_own_text() {
            plan(body, Decoding::AsWritten);
        }
        let mut handed_on = HandedOn::Nothing;
        for output in outputs {
            handed_on = match output {
                Output::Lines {
                    decoding: Decoding::AsWritten | Decoding::QuotedPrintable,
                    ..
                } => HandedOn::ItsText,
                _ => handed_on.or_something_else(),
            };
            self.planned_at_once(output);
            self.files = self.files.saturating_add(1);
        }
        Ok(handed_on)
    }

    fn message_attached_to(&mut self, main: &Part) -> Result<Option<Part>, InputError> {
        let Some(body) = main.message.body else {
            return Ok(None);
        };
        if !main.message.headers.attaches_a_message() {
            return Ok(None);
        }
        let Some(inner) = self.inner_message_in(body, true)? else {
            return Ok(None);
        };
        self.note_the_limits_of(&inner);
        Ok(inner
            .body
            .is_some()
            .then(|| Part::new(inner, self.standing)))
    }

    fn typed_bounces(
        &mut self,
        text: &[TextSegment],
        main: &Part,
        level: u32,
    ) -> Result<Status, InputError> {
        let found = typed_bounces(self.object, text, self.line_typing.as_ref(), &self.memory)?;
        if found.cut {
            self.reached(Limit::RegeneratedReadingMemory);
        }
        let mut bounces = found.bounces.peekable();
        if bounces.peek().is_none() {
            return Ok(Status::Done);
        }
        if main.is_the_objects_own_text() {
            for bounce in bounces {
                if let Some((from, message)) = self.message_to_be_opened(&bounce)? {
                    self.bounces_opened_from.get_or_insert(from);
                    let status = self.found_message(message, level)?;
                    if matches!(status, Status::TooDeep | Status::TooManyFiles) {
                        return Ok(status);
                    }
                }
            }
            return Ok(Status::Done);
        }
        let Some(held) = self.held_text(text.to_vec()) else {
            return Ok(Status::Done);
        };
        for bounce in bounces {
            self.planned_at_once(Output::TypedBounce {
                text: held.clone(),
                from: bounce.from,
                until: bounce.until,
                lines: bounce.lines,
            });
            self.files = self.files.saturating_add(1);
        }
        Ok(Status::Done)
    }

    fn message_to_be_opened(
        &self,
        bounce: &TypedBounce,
    ) -> Result<Option<(u64, Message)>, InputError> {
        let Some(from) = bounce.from.stored_at() else {
            return Ok(None);
        };
        let to = bounce
            .until
            .and_then(TextPosition::stored_at)
            .unwrap_or(self.object.length());
        let starts_at = Mark {
            position: from,
            storing: Storing::reading_headers(),
        };
        let Some(message) = message_from(self.object, starts_at, to)? else {
            return Ok(None);
        };
        let is_opened = something_is_found_in(self.object, message.clone())?;
        Ok(is_opened.then_some((from, message)))
    }

    fn held_by_a_bounce(&self, position: u64) -> bool {
        self.bounces_opened_from
            .is_some_and(|from| from <= position)
    }

    fn save_text_part(&mut self, part: &mut Part) -> Result<(), InputError> {
        part.headers().add_parameter(b"filename=textportion");
        if self.export(part, ExportRule::ByWhatTheExportLeaves)? {
            self.files = self.files.saturating_add(1);
        }
        Ok(())
    }

    fn inner_message(&mut self, main: &Part, level: u32) -> Result<Status, InputError> {
        let headers = &main.message.headers;
        if headers.attaches_a_message() {
            let Some(body) = main.message.body else {
                return Ok(Status::Failed);
            };
            let outer_has_markers = self.markers(main)?.any();
            let Some(inner) = self.inner_message_in(body, outer_has_markers)? else {
                return Ok(Status::Failed);
            };
            self.note_the_limits_of(&inner);
            if inner.body.is_none() {
                return Ok(Status::Failed);
            }
            let attached = Part::new(inner, self.standing);
            return self.body(attached, None, level.saturating_add(1));
        }
        if headers
            .subtype
            .eq_ignore_ascii_case(b"disposition-notification")
        {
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
        if self.standing == Standing::OwnTextOfTheObject && !can_delimit_parts(&boundary) {
            return Ok(None);
        }
        let markers = self.markers(main)?;
        let mut lines = StoredLines::new(self.object, body, Reading::Again);
        let Some(standing) = self.found_the_first_part(main, &markers, &boundary, &mut lines)?
        else {
            return Ok(None);
        };
        let subtype = if self.opens_only_what_is_found() {
            Subtype::Mixed
        } else {
            subtype_of(&main.message.headers.subtype)
        };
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
                        standing,
                    )));
                }
                break;
            };
            let part = self.read_part(&mut lines, first, &boundary, &mut in_headers, body.to)?;
            self.note_the_limits_of(&part);
            self.part_as_read(main, &mut section, subtype, Part::new(part, standing))?;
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
    ) -> Result<Option<Standing>, InputError> {
        while let Some(line) = lines.next_line()? {
            if line.text.is_none() {
                continue;
            }
            if starts_a_part(self.object, line.text(), boundary)? {
                return Ok(Some(Standing::Part));
            }
            if markers.binhex_line == Some(line.mark.position) {
                self.binhex_export(main)?;
            } else if !main.is_the_objects_own_text()
                && let Some(next) = lines.peek()?
                && markers
                    .encoding_line
                    .is_some_and(|mark| mark.position == next.mark.position)
                && main.message.headers.encoding() == TransferEncoding::AsWritten
            {
                return Ok(Some(Standing::Part));
            }
            lines.pass_over_lines_without(Notable::DelimitersAndMarkers, &self.notable);
        }
        Ok(None)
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
        if let Some(part) = section.kept.get(index).cloned().flatten() {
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
                    Part::new(part.message, part.standing),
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

    fn read_part(
        &self,
        lines: &mut StoredLines<'_>,
        first: StoredLine,
        boundary: &[u8],
        in_headers: &mut bool,
        end: u64,
    ) -> Result<Message, InputError> {
        let mut part = PartHeaders::reading(self.header_reading());
        let mut body_from: Option<Mark> = None;
        let mut body_to = end;
        let mut current = Some(first);
        while let Some(line) = current.take() {
            if *in_headers {
                self.part_header_line(lines, line, &mut part, in_headers)?;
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
        Ok(Message {
            headers: part,
            body: body_from.map(|from| Span { from, to: body_to }),
            markers: Markers::FromEveryLine,
        })
    }

    fn part_header_line(
        &self,
        lines: &mut StoredLines<'_>,
        line: StoredLine,
        part: &mut PartHeaders,
        in_headers: &mut bool,
    ) -> Result<(), InputError> {
        let Some(text) = line.text.as_deref() else {
            if !self.opens_only_what_is_found()
                && let Some(next) = lines.peek()?.and_then(|next| next.text.as_deref())
            {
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
        let mut current = line;
        while is_folded_into(current.text(), lines.peek()?)
            && !lines
                .peek()?
                .is_some_and(|next| self.header_reading().ends_the_field_above(next.text()))
        {
            let Some(next) = lines.next_line()? else {
                break;
            };
            if next.text().len() == 1 {
                *in_headers = false;
                break;
            }
            full.extend_from_slice(next.text());
            current = next;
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
                let holds_binhex =
                    !self.opens_only_what_is_found() && self.markers(&part)?.binhex_line.is_some();
                if *main_alive {
                    if holds_binhex {
                        self.binhex_export(main)?;
                    }
                    *main_alive = false;
                } else if holds_binhex {
                    self.binhex_export(&mut part)?;
                    part.message.body = None;
                    part.message.headers = PartHeaders::default();
                }
                adds_to_text = true;
            }
            MediaType::Text => {
                let disposition = part.message.headers.disposition().to_vec();
                if !disposition.eq_ignore_ascii_case(b"attachment") {
                    if !disposition.is_empty()
                        && !disposition.eq_ignore_ascii_case(b"inline")
                        && !self.opens_only_what_is_found()
                    {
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
                if !self.opens_only_what_is_found()
                    && !part.message.headers.encoding().decodes()
                    && self.markers(&part)?.encoding_line.is_none()
                {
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
        if self.opens_only_what_is_found() {
            return Ok(());
        }
        if message.message.headers.encoding() == TransferEncoding::AsWritten {
            message.headers().add_transfer_encoding(b"x-binhex");
        }
        if self.export(message, ExportRule::ByWhatTheExportLeaves)? {
            self.files = self.files.saturating_add(1);
        }
        Ok(())
    }

    fn check_links_in(&mut self, part: &mut Part) -> Result<(), InputError> {
        if self.opens_only_what_is_found() {
            return Ok(());
        }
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
        if self.opens_only_what_is_found() {
            return Ok(self.decoded_as_it_states(part)? != HandedOn::Nothing);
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
            let lines = Span {
                from: from.unwrap_or(body.from),
                to: body.to,
            };
            let output = Output::Lines { lines, decoding };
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
            if at_once {
                self.planned_at_once(output);
            } else {
                self.planned_in_the_folder(output.into());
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandedOn {
    Nothing,
    ItsText,
    SomethingElse,
}

impl HandedOn {
    const fn or_something_else(self) -> Self {
        match self {
            Self::ItsText => Self::ItsText,
            Self::Nothing | Self::SomethingElse => Self::SomethingElse,
        }
    }
}

struct Exports {
    outputs: Vec<(TransferEncoding, Decoding, Option<Mark>)>,
    through_the_loop: bool,
    completed: bool,
}

fn export_encodings(headers: &mut PartHeaders, yenc: &mut Option<YencStart>) -> Exports {
    if headers.encodings.is_empty() {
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
    use crate::mail::message::{FirstLineEnds, Opened, open_message_file};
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
        let Opened::Message(message) = open_message_file(
            &object,
            FirstLineEnds::AtALineFeed,
            HeaderReading::WithItsQuirks,
        )
        .unwrap() else {
            panic!("not a message");
        };
        let mut walker = Walker::new(
            &object,
            None,
            None,
            64,
            LinksInMail::NotChecked,
            Standing::Part,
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

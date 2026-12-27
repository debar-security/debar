use std::ops::Range;

use debar_matching::{LinkFoundIn, PageStep};

use crate::context::{CharacterReferences, ContentBeingScanned};
use crate::encoded_scripts::mark::MARK;
use crate::html::data_uri_files::DataUriFiles;
use crate::html::encoded_scripts_of_a_page::{EncodedScriptsOfAPage, LengthField, pass_the_mark};
use crate::html::entities::named_entity_value;
use crate::html::links::{ClosedElement, LinkEvent, OpenedElement};
use crate::html::output::Output;
use crate::html::style_text::{StyleEnd, StyleText};
use crate::html::view_work::ViewWork;

const MOST_NAME_BYTES: usize = 1024;
const MOST_VALUE_BYTES: usize = 1024;
const MOST_ENTITY_NAME_BYTES: usize = 1024;
const MOST_GROUPED_HIGH_BYTES: usize = 3;
const FIRST_HIGH_BYTE: u8 = 0x80;
const FULL_STOPS: [[u8; 3]; 3] = [[0xe3, 0x80, 0x82], [0xef, 0xbc, 0x8e], [0xef, 0xb9, 0x92]];
const FULL_STOP_VALUES: [u64; 3] = [0x3002, 0xff0e, 0xfe52];
pub const FULL_STOP_LEAD: u8 = 0xa1;
const BYTES_MAKING_A_FULL_STOP_AFTER_ITS_LEAD: [u8; 3] = *b"CDO";
const LARGEST_SINGLE_BYTE_ENTITY: u64 = 0xfe;
const ENTITY_VALUE_MASK: u64 = 0xffff;
const FIRST_REFERENCE_TOO_LARGE_FOR_A_DECIMAL_DIGIT: i64 = i64::MAX / 10;
const FIRST_REFERENCE_TOO_LARGE_FOR_A_HEXADECIMAL_DIGIT: i64 = i64::MAX / 16;
const DATA_URI_START: &[u8] = b"data:";
const QUOTED_DATA_URI_START: &[u8] = b"\"data:";
const MOST_MEDIA_TYPE_BYTES: usize = 1024;
const MOST_BYTES_OF_ARGUMENTS_CUT_OFF: usize = 256 * 1024;
const ENCODED_SCRIPT_LANGUAGES: [(&[u8], &[u8]); 2] = [
    (b"jscript.encode", b"javascript"),
    (b"vbscript.encode", b"vbscript"),
];
const LANGUAGE: &[u8] = b"language";
const PAGE_DIRECTIVE: &[u8] = b"%@";
const ARGUMENTS_READ_AGAIN: [&[u8]; 5] = [b"href", b"src", b"dynsrc", b"title", b"action"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    WithoutComments,
    WithoutTags,
    Scripts,
}

impl View {
    pub const ALL: [Self; 3] = [Self::WithoutComments, Self::WithoutTags, Self::Scripts];
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScriptEdges {
    pub opened: bool,
    pub text_starts: bool,
    pub closed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Element {
    None,
    Script,
    Style,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntityEnteredFrom {
    Text,
    Value,
    DataUriData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Text,
    WhitespaceRun,
    HighBytes,
    TagOpening,
    TagName,
    Comment,
    WhitespaceBeforeText,
    WhitespaceBeforeAnEncodedScript,
    AwaitsAnEncodedScript,
    LengthOfAnEncodedScript,
    EncodedScript,
    Arguments,
    ArgumentName,
    ValueOpening,
    Value,
    TagEnded,
    ClosedInItsArguments,
    EntityOpening(EntityEnteredFrom),
    NamedEntity(EntityEnteredFrom),
    NumericEntity(EntityEnteredFrom, Radix),
    DataUriMediaType,
    WhitespaceInDataUriMediaType,
    DataUriOpening,
    DataUriData,
    DataUriEscape(Option<u8>),
    DataUriEscapeRead(DataUriEscapeValue),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataUriEscapeValue {
    NoDigit,
    Byte(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Radix {
    Decimal,
    Hexadecimal,
}

impl Radix {
    const fn base(self) -> i64 {
        match self {
            Self::Decimal => 10,
            Self::Hexadecimal => 16,
        }
    }

    const fn multiplier_after(self, value: i64) -> Option<i64> {
        if matches!(self, Self::Hexadecimal)
            && value < FIRST_REFERENCE_TOO_LARGE_FOR_A_HEXADECIMAL_DIGIT
        {
            Some(Self::Hexadecimal.base())
        } else if value < FIRST_REFERENCE_TOO_LARGE_FOR_A_DECIMAL_DIGIT {
            Some(Self::Decimal.base())
        } else {
            None
        }
    }

    fn digit(self, byte: u8) -> Option<u8> {
        let radix = match self {
            Self::Decimal => 10,
            Self::Hexadecimal => 16,
        };
        char::from(byte)
            .to_digit(radix)
            .and_then(|digit| u8::try_from(digit).ok())
    }
}

enum Step {
    Consumed,
    Again,
    NeedsTheChunk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteGiven {
    Consumed,
    ToBeGivenAgain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterTheTag {
    Text,
    AnEncodedScript,
}

#[derive(Clone, Default)]
struct HighByteGroup(Vec<u8>);

impl HighByteGroup {
    fn is_full(&self) -> bool {
        self.0.len() >= MOST_GROUPED_HIGH_BYTES
    }

    fn is_full_stop(&self) -> bool {
        is_a_full_stop(&self.0)
    }

    fn makes_a_full_stop_with(&self, after_it: u8) -> bool {
        self.0 == [FULL_STOP_LEAD] && makes_a_full_stop(after_it)
    }
}

fn decoded_language(language: &[u8]) -> Option<&'static [u8]> {
    ENCODED_SCRIPT_LANGUAGES
        .iter()
        .find(|(encoded, _)| language.eq_ignore_ascii_case(encoded))
        .map(|(_, decoded)| *decoded)
}

pub fn is_a_full_stop(group: &[u8]) -> bool {
    FULL_STOPS.iter().any(|stop| stop.as_slice() == group)
}

pub fn makes_a_full_stop(after_its_lead: u8) -> bool {
    BYTES_MAKING_A_FULL_STOP_AFTER_ITS_LEAD.contains(&after_its_lead)
}

#[derive(Clone)]
struct Argument {
    name: Vec<u8>,
    value: Vec<u8>,
    has_a_value: bool,
}

impl Argument {
    const fn bytes_held(&self) -> usize {
        self.name.capacity().saturating_add(self.value.capacity())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum LanguageOfAScript {
    #[default]
    NotRead,
    Encoded,
    Plain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum CutOffByAScript {
    #[default]
    CannotBe,
    MayBe,
    MayBeWithArgumentsLeftOut,
}

#[derive(Clone, Default)]
struct Tag {
    name: Vec<u8>,
    arguments: Vec<Argument>,
    argument_bytes: usize,
    language: LanguageOfAScript,
    argument_name: Vec<u8>,
    argument_name_ended: bool,
    value: Vec<u8>,
    quote: Option<u8>,
    quoting_ended: bool,
    skipping_whitespace_in_value: bool,
    cut_off: CutOffByAScript,
}

#[derive(Clone, Default)]
struct ArgumentsCutOff {
    arguments: Vec<Argument>,
    argument_bytes: usize,
    some_were_left_out: bool,
}

impl ArgumentsCutOff {
    const fn bytes_held(&self) -> usize {
        self.arguments
            .len()
            .saturating_mul(size_of::<Argument>())
            .saturating_add(self.argument_bytes)
    }

    fn keep_those_of(&mut self, tag: Tag) {
        self.some_were_left_out |= tag.left_arguments_out();
        for argument in tag.arguments {
            if self.bytes_held() >= MOST_BYTES_OF_ARGUMENTS_CUT_OFF {
                self.some_were_left_out = true;
                return;
            }
            self.argument_bytes = self.argument_bytes.saturating_add(argument.bytes_held());
            self.arguments.push(argument);
        }
    }

    fn take(&mut self) -> Vec<Argument> {
        self.argument_bytes = 0;
        std::mem::take(&mut self.arguments)
    }
}

impl Tag {
    fn store_argument_without_value(&mut self) {
        if !self.argument_name.is_empty() {
            let name = std::mem::take(&mut self.argument_name);
            self.keep_if_it_is_read_again(Argument {
                name,
                value: Vec::new(),
                has_a_value: false,
            });
        }
        self.argument_name_ended = false;
    }

    fn store_argument_with_its_value(&mut self) {
        let mut value = std::mem::take(&mut self.value);
        if let Some(end) = value.iter().position(|byte| *byte == 0) {
            value.truncate(end);
        }
        if value.first() == Some(&b'"') {
            value.remove(0);
            value.pop();
        }
        let name = std::mem::take(&mut self.argument_name);
        self.keep_if_it_is_read_again(Argument {
            name,
            value,
            has_a_value: true,
        });
        self.argument_name_ended = false;
        self.quote = None;
        self.quoting_ended = false;
        self.skipping_whitespace_in_value = false;
    }

    fn keep_if_it_is_read_again(&mut self, argument: Argument) {
        let kept = if self.cut_off != CutOffByAScript::CannotBe {
            let has_room = self.argument_bytes_held() < MOST_BYTES_OF_ARGUMENTS_CUT_OFF;
            if !has_room {
                self.cut_off = CutOffByAScript::MayBeWithArgumentsLeftOut;
            }
            has_room
        } else if self.name == b"script" {
            self.may_be_written_again_after(&argument)
        } else if self.name == PAGE_DIRECTIVE {
            argument.name == LANGUAGE && self.argument(LANGUAGE).is_none()
        } else {
            ARGUMENTS_READ_AGAIN.contains(&argument.name.as_slice())
                && self.argument(&argument.name).is_none()
        };
        if kept {
            self.argument_bytes = self.argument_bytes.saturating_add(argument.bytes_held());
            self.arguments.push(argument);
        }
    }

    fn left_arguments_out(&self) -> bool {
        self.cut_off == CutOffByAScript::MayBeWithArgumentsLeftOut
    }

    const fn argument_bytes_held(&self) -> usize {
        self.arguments
            .len()
            .saturating_mul(size_of::<Argument>())
            .saturating_add(self.argument_bytes)
    }

    fn may_be_written_again_after(&mut self, argument: &Argument) -> bool {
        if self.language == LanguageOfAScript::NotRead && argument.name == LANGUAGE {
            if decoded_language(&argument.value).is_some() {
                self.language = LanguageOfAScript::Encoded;
            } else {
                self.language = LanguageOfAScript::Plain;
                self.arguments = Vec::new();
                self.argument_bytes = 0;
            }
        }
        self.language != LanguageOfAScript::Plain
    }

    const fn bytes_held(&self) -> usize {
        self.name
            .capacity()
            .saturating_add(
                self.arguments
                    .capacity()
                    .saturating_mul(size_of::<Argument>())
                    .saturating_mul(2),
            )
            .saturating_add(self.argument_bytes)
            .saturating_add(self.argument_name.capacity())
            .saturating_add(self.value.capacity())
    }

    const fn bytes_a_place_holds(&self) -> usize {
        self.name
            .len()
            .saturating_add(self.arguments.len().saturating_mul(size_of::<Argument>()))
            .saturating_add(self.argument_bytes)
            .saturating_add(self.argument_name.len())
            .saturating_add(self.value.len())
    }

    fn argument(&self, name: &[u8]) -> Option<&Argument> {
        self.arguments.iter().find(|argument| argument.name == name)
    }

    fn value_of(&self, name: &[u8]) -> Option<&[u8]> {
        self.argument(name)
            .filter(|argument| argument.has_a_value)
            .map(|argument| argument.value.as_slice())
    }

    fn address_in(&self, name: &[u8]) -> Option<Vec<u8>> {
        self.value_of(name)
            .filter(|value| !value.is_empty())
            .map(<[u8]>::to_vec)
    }

    fn link_event(&self, at: usize) -> Option<LinkEvent> {
        if self.name.starts_with(b"/") {
            let element = match self.name.as_slice() {
                b"/a" => ClosedElement::Anchor,
                b"/form" => ClosedElement::Form,
                _ => ClosedElement::Another,
            };
            return Some(LinkEvent::TagCloses { element, at });
        }
        self.opened_element()
            .map(|element| LinkEvent::TagOpens { element, at })
    }

    fn opened_element(&self) -> Option<OpenedElement> {
        let content = |arguments: &[(&[u8], LinkFoundIn)]| {
            OpenedElement::Content(
                arguments
                    .iter()
                    .filter_map(|(argument, found_in)| {
                        Some((*found_in, self.address_in(argument)?))
                    })
                    .collect(),
            )
        };
        let opened = match self.name.as_slice() {
            b"script" | b"style" | PAGE_DIRECTIVE => return None,
            b"a" => self
                .address_in(b"href")
                .map(|address| OpenedElement::Anchor {
                    address,
                    title: self.value_of(b"title").map(<[u8]>::to_vec),
                }),
            b"form" => self.value_of(b"action").map(|action| OpenedElement::Form {
                action: action.to_vec(),
            }),
            b"img" => Some(content(&[
                (b"src", LinkFoundIn::APicture),
                (b"dynsrc", LinkFoundIn::AnotherElement),
            ])),
            b"iframe" => Some(content(&[(b"src", LinkFoundIn::AnotherElement)])),
            b"area" => Some(content(&[(b"href", LinkFoundIn::AnotherElement)])),
            _ => None,
        };
        Some(opened.unwrap_or(OpenedElement::Another))
    }

    fn push_value_byte(&mut self, byte: u8) {
        if self.value.len() < MOST_VALUE_BYTES {
            self.value.push(byte);
        }
    }
}

#[derive(Clone)]
pub struct PageNormaliser {
    references: CharacterReferences,
    content: ContentBeingScanned,
    state: State,
    element: Element,
    space_written: bool,
    text_group: HighByteGroup,
    value_group: HighByteGroup,
    tag: Tag,
    entity_name: Vec<u8>,
    entity_value: i64,
    entity_a_script_cut_off: Option<EntityEnteredFrom>,
    arguments_a_script_cut_off: ArgumentsCutOff,
    encoded_scripts: EncodedScriptsOfAPage,
    script_text_awaited: bool,
    script_edges: ScriptEdges,
    without_comments: Output,
    without_tags: Output,
    media_type: Vec<u8>,
    data_uri_files: DataUriFiles,
    next_data_uri_quote: DataUriQuote,
    place_in_the_chunk: PlaceInTheChunk,
    style: StyleText,
    byte_in_hand_at: usize,
    stopped_at_a_style_end: bool,
    work: ViewWork,
    link_events: Option<Vec<LinkEvent>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataUriQuote {
    EndsTheData,
    IsData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlaceInTheChunk {
    Start,
    Within,
}

impl PageNormaliser {
    pub fn new(
        references: CharacterReferences,
        content: ContentBeingScanned,
        work: &ViewWork,
    ) -> Self {
        Self {
            references,
            content,
            state: State::Text,
            element: Element::None,
            space_written: false,
            text_group: HighByteGroup::default(),
            value_group: HighByteGroup::default(),
            tag: Tag::default(),
            entity_name: Vec::new(),
            entity_value: 0,
            entity_a_script_cut_off: None,
            arguments_a_script_cut_off: ArgumentsCutOff::default(),
            encoded_scripts: EncodedScriptsOfAPage::default(),
            script_text_awaited: false,
            script_edges: ScriptEdges::default(),
            without_comments: Output::new(work.clone()),
            without_tags: Output::new(work.clone()),
            media_type: Vec::new(),
            data_uri_files: DataUriFiles::new(work.clone()),
            next_data_uri_quote: DataUriQuote::EndsTheData,
            place_in_the_chunk: PlaceInTheChunk::Within,
            style: StyleText::default(),
            byte_in_hand_at: 0,
            stopped_at_a_style_end: false,
            work: work.clone(),
            link_events: None,
        }
    }

    pub fn charged_to(&self, work: &ViewWork) -> Self {
        Self {
            without_comments: self.without_comments.charged_to(work),
            without_tags: self.without_tags.charged_to(work),
            data_uri_files: self.data_uri_files.charged_to(work),
            work: work.clone(),
            ..self.clone()
        }
    }

    pub const fn bytes_held(&self) -> usize {
        self.text_group
            .0
            .capacity()
            .saturating_add(self.value_group.0.capacity())
            .saturating_add(self.tag.bytes_held())
            .saturating_add(self.entity_name.capacity())
            .saturating_add(self.without_comments.bytes_held())
            .saturating_add(self.without_tags.bytes_held())
            .saturating_add(self.media_type.capacity())
            .saturating_add(self.data_uri_files.bytes_held())
            .saturating_add(self.style.bytes_held())
            .saturating_add(self.arguments_a_script_cut_off.bytes_held())
    }

    pub const fn bytes_a_place_holds(&self) -> usize {
        self.text_group
            .0
            .len()
            .saturating_add(self.value_group.0.len())
            .saturating_add(self.tag.bytes_a_place_holds())
            .saturating_add(self.entity_name.len())
            .saturating_add(self.without_comments.bytes_a_place_holds())
            .saturating_add(self.without_tags.bytes_a_place_holds())
            .saturating_add(self.media_type.len())
            .saturating_add(self.data_uri_files.bytes_a_place_holds())
            .saturating_add(self.style.bytes_a_place_holds())
            .saturating_add(self.arguments_a_script_cut_off.bytes_held())
    }

    pub const fn made_before(&self, view: View) -> Option<u64> {
        match view {
            View::WithoutComments => Some(self.without_comments.let_go()),
            View::WithoutTags => Some(self.without_tags.let_go()),
            View::Scripts => None,
        }
    }

    pub fn noting_its_links(mut self) -> Self {
        self.link_events = Some(Vec::new());
        self
    }

    pub fn link_events(&mut self) -> impl Iterator<Item = LinkEvent> + '_ {
        self.link_events
            .iter_mut()
            .flat_map(|events| events.drain(..))
    }

    fn note(&mut self, event: impl FnOnce(&Tag) -> Option<LinkEvent>) {
        if let Some(events) = &mut self.link_events {
            events.extend(event(&self.tag));
        }
    }

    pub const fn data_uri_files(&mut self) -> &mut DataUriFiles {
        &mut self.data_uri_files
    }

    pub const fn data_uris_opened(&self) -> u64 {
        self.data_uri_files.opened()
    }

    pub fn style_spans(&self) -> &[Range<usize>] {
        self.style.spans()
    }

    pub const fn stopped_at_a_style_end(&self) -> bool {
        self.stopped_at_a_style_end
    }

    pub fn start_a_chunk(&mut self) {
        self.place_in_the_chunk = PlaceInTheChunk::Start;
        self.style.start_a_chunk(self.element == Element::Style);
    }

    pub fn go_on_in_the_chunk(&mut self) {
        self.style.go_on_in_the_chunk();
    }

    pub fn end_a_chunk(&mut self, length: usize) -> Option<usize> {
        if self.element == Element::Style
            && self.style.end_a_chunk(length) == StyleEnd::BeforeItsStart
            && self.content == ContentBeingScanned::Required
        {
            self.stopped_at_a_style_end = true;
            return None;
        }
        let goes_on_from = self.encoded_scripts.found_up_to();
        if goes_on_from.is_some() {
            self.leave_what_is_read_for(State::LengthOfAnEncodedScript);
        } else if self.encoded_scripts.a_block_goes_on() {
            self.leave_what_is_read_for(State::EncodedScript);
        } else {
            self.encoded_scripts.a_chunk_ended();
        }
        goes_on_from
    }

    fn leave_what_is_read_for(&mut self, state: State) {
        let cut_off = std::mem::take(&mut self.tag);
        self.work
            .take(PageStep::PageByteStepped, cut_off.arguments.len());
        self.arguments_a_script_cut_off.keep_those_of(cut_off);
        if let State::NamedEntity(from) = self.state {
            self.entity_a_script_cut_off = Some(from);
        }
        self.state = state;
    }

    pub const fn left_out_arguments_for_their_memory(&self) -> bool {
        self.arguments_a_script_cut_off.some_were_left_out
    }

    pub const fn reads_the_chunk_again(&self) -> bool {
        self.encoded_scripts.found_a_block()
    }

    pub const fn reads_an_encoded_script(&self) -> bool {
        self.encoded_scripts.a_search_is_due()
            || matches!(
                self.state,
                State::AwaitsAnEncodedScript
                    | State::LengthOfAnEncodedScript
                    | State::EncodedScript
            )
    }

    pub fn read_an_encoded_script_in(&mut self, chunk: &mut Vec<u8>, at: usize) -> usize {
        if self.encoded_scripts.a_search_is_due() {
            self.encoded_scripts.search(chunk, at, &self.work);
            return at;
        }
        match self.state {
            State::AwaitsAnEncodedScript => self.await_an_encoded_script(chunk, at),
            State::LengthOfAnEncodedScript => match self.encoded_scripts.read_the_length(chunk, at)
            {
                LengthField::ReadUpTo(end) => {
                    self.state = State::EncodedScript;
                    end
                }
                LengthField::CutOffByTheChunk => {
                    self.state = State::Text;
                    at
                }
            },
            _ => {
                self.encoded_scripts.decode(chunk, at, &self.work);
                self.state = State::Text;
                at
            }
        }
    }

    fn await_an_encoded_script(&mut self, chunk: &mut [u8], at: usize) -> usize {
        self.mark_script_text_start();
        let rest = chunk.get(at..).unwrap_or_default();
        if rest.starts_with(MARK) {
            self.state = State::LengthOfAnEncodedScript;
            return pass_the_mark(chunk, at);
        }
        self.work.take(PageStep::PageByteStepped, 1);
        if let Some(byte) = chunk.get_mut(at) {
            if *byte == b'\n' {
                *byte = b' ';
            }
            self.without_comments.write(byte.to_ascii_lowercase());
        }
        at.saturating_add(1)
    }

    pub fn output(&mut self, view: View) -> Option<&mut Output> {
        match view {
            View::WithoutComments => Some(&mut self.without_comments),
            View::WithoutTags => Some(&mut self.without_tags),
            View::Scripts => None,
        }
    }

    pub fn take_script_edges(&mut self) -> ScriptEdges {
        std::mem::take(&mut self.script_edges)
    }

    fn mark_script_text_start(&mut self) {
        if self.script_text_awaited {
            self.script_text_awaited = false;
            self.script_edges.text_starts = true;
        }
    }

    pub const fn reads_data_uri_bytes_as_they_are(&self) -> bool {
        matches!(
            self.state,
            State::DataUriData
                | State::DataUriEscape(_)
                | State::DataUriEscapeRead(_)
                | State::EntityOpening(EntityEnteredFrom::DataUriData)
                | State::NamedEntity(EntityEnteredFrom::DataUriData)
                | State::NumericEntity(EntityEnteredFrom::DataUriData, _)
        )
    }

    pub fn normalise_plain_text(&mut self, bytes: &[u8]) -> usize {
        if self.state != State::Text || self.stopped_at_a_style_end {
            return 0;
        }
        self.place_in_the_chunk = PlaceInTheChunk::Within;
        self.mark_script_text_start();
        if self.outside_elements() {
            self.normalise_plain_text_outside_elements(bytes)
        } else {
            self.normalise_plain_text_in_an_element(bytes)
        }
    }

    fn normalise_plain_text_outside_elements(&mut self, bytes: &[u8]) -> usize {
        let mut consumed = 0;
        while let Some(&byte) = bytes.get(consumed) {
            if is_plain_text(byte) {
                let rest = bytes.get(consumed..).unwrap_or_default();
                let run = words_with_single_spaces(rest);
                let plain = rest.get(..run).unwrap_or_default();
                self.without_comments.write_lowercased(plain);
                self.without_tags.write_lowercased(plain);
                self.space_written = false;
                consumed = consumed.saturating_add(run);
            } else if byte == b'\r' {
                consumed = consumed.saturating_add(1);
            } else if is_whitespace(byte) {
                let run = bytes
                    .get(consumed..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|&&byte| is_whitespace(byte))
                    .count();
                let after = consumed.saturating_add(run);
                if !bytes.get(after).is_some_and(|&next| is_plain_text(next)) {
                    break;
                }
                if !self.space_written {
                    self.without_tags.write(b' ');
                }
                self.without_comments.write(b' ');
                consumed = after;
            } else {
                break;
            }
        }
        consumed
    }

    fn normalise_plain_text_in_an_element(&mut self, bytes: &[u8]) -> usize {
        let mut consumed = 0;
        while let Some(&byte) = bytes.get(consumed) {
            if is_plain_text(byte) {
                let lowercased = self.lowercased_in_element(byte);
                self.without_comments.write(lowercased);
            } else if !is_whitespace(byte) {
                break;
            }
            consumed = consumed.saturating_add(1);
        }
        consumed
    }

    pub fn normalise_byte_at(&mut self, byte: u8, at: usize) -> ByteGiven {
        if self.stopped_at_a_style_end {
            return ByteGiven::Consumed;
        }
        self.byte_in_hand_at = at;
        let given = loop {
            match self.step(byte) {
                Step::Consumed => break ByteGiven::Consumed,
                Step::Again => {}
                Step::NeedsTheChunk => break ByteGiven::ToBeGivenAgain,
            }
        };
        self.place_in_the_chunk = PlaceInTheChunk::Within;
        given
    }

    pub fn finish(&mut self) {
        let entered_from = match self.state {
            _ if self.stopped_at_a_style_end => None,
            State::NamedEntity(from) => Some(from),
            _ => self.entity_a_script_cut_off,
        };
        if let Some(from) = entered_from {
            match self.value_of_the_named_entity() {
                Some(value) => self.write_entity_value(from, value),
                None => self.write_undecoded_entity(from),
            }
        }
        self.data_uri_files.close();
    }

    fn step(&mut self, byte: u8) -> Step {
        match self.state {
            State::Text => self.text(byte),
            State::WhitespaceRun => self.whitespace_run(byte),
            State::HighBytes => self.high_bytes(byte),
            State::TagOpening => self.tag_opening(byte),
            State::TagName => self.tag_name(byte),
            State::Comment => self.comment(byte),
            State::WhitespaceBeforeText => self.whitespace_before_text(byte),
            State::WhitespaceBeforeAnEncodedScript => {
                self.whitespace_before_an_encoded_script(byte)
            }
            State::AwaitsAnEncodedScript
            | State::LengthOfAnEncodedScript
            | State::EncodedScript => Step::NeedsTheChunk,
            State::Arguments => self.arguments(byte),
            State::ArgumentName => self.argument_name(byte),
            State::ValueOpening => self.value_opening(byte),
            State::Value => self.value(byte),
            State::TagEnded => self.tag_ended(byte),
            State::ClosedInItsArguments => self.closed_in_its_arguments(),
            State::EntityOpening(from) => self.entity_opening(from, byte),
            State::NamedEntity(from) => self.named_entity(from, byte),
            State::NumericEntity(from, radix) => self.numeric_entity(from, radix, byte),
            State::DataUriMediaType => self.data_uri_media_type(byte),
            State::WhitespaceInDataUriMediaType => self.whitespace_in_data_uri_media_type(byte),
            State::DataUriOpening => self.data_uri_opening(),
            State::DataUriData => self.data_uri_data(byte),
            State::DataUriEscape(first_digit) => self.data_uri_escape(first_digit, byte),
            State::DataUriEscapeRead(value) => self.data_uri_escape_read(value),
        }
    }

    fn outside_elements(&self) -> bool {
        self.element == Element::None
    }

    fn separate_in_text_without_tags(&mut self) {
        if self.outside_elements() && !self.space_written {
            self.without_tags.write(b' ');
            self.space_written = true;
        }
    }

    fn lowercased_in_element(&self, byte: u8) -> u8 {
        if byte == b'\'' && !self.outside_elements() {
            b'"'
        } else {
            byte.to_ascii_lowercase()
        }
    }

    fn text(&mut self, byte: u8) -> Step {
        self.mark_script_text_start();
        match byte {
            b'<' => {
                let at = self.byte_in_hand_at;
                self.note(|_| Some(LinkEvent::MarkupOpens { at }));
                self.without_comments.write(b'<');
                self.separate_in_text_without_tags();
                self.tag = Tag {
                    cut_off: if self.encoded_scripts.may_cut_off_a_tag() {
                        CutOffByAScript::MayBe
                    } else {
                        CutOffByAScript::CannotBe
                    },
                    ..Tag::default()
                };
                self.state = State::TagOpening;
            }
            b'&' => {
                self.separate_in_text_without_tags();
                self.state = State::EntityOpening(EntityEnteredFrom::Text);
            }
            _ if is_whitespace(byte) => {
                self.separate_in_text_without_tags();
                self.state = State::WhitespaceRun;
            }
            _ if byte >= FIRST_HIGH_BYTE => {
                self.text_group.0.clear();
                self.text_group.0.push(byte);
                self.state = State::HighBytes;
            }
            _ if byte < b' ' => {
                self.without_comments.write(byte);
                self.separate_in_text_without_tags();
            }
            _ => {
                let lowercased = self.lowercased_in_element(byte);
                self.without_comments.write(lowercased);
                if self.outside_elements() {
                    self.without_tags.write(byte.to_ascii_lowercase());
                    self.space_written = false;
                }
            }
        }
        Step::Consumed
    }

    fn whitespace_run(&mut self, byte: u8) -> Step {
        if is_whitespace(byte) {
            return Step::Consumed;
        }
        if self.outside_elements() {
            self.without_comments.write(b' ');
        }
        self.state = State::Text;
        Step::Again
    }

    fn high_bytes(&mut self, byte: u8) -> Step {
        if self.text_group.makes_a_full_stop_with(byte) {
            self.without_comments.write(b'.');
            self.without_tags.write(b'.');
            self.text_group.0.clear();
            return Step::Consumed;
        }
        if byte >= FIRST_HIGH_BYTE && !self.text_group.is_full() {
            self.text_group.0.push(byte);
            return Step::Consumed;
        }
        self.emit_text_group();
        self.state = State::Text;
        Step::Again
    }

    fn emit_text_group(&mut self) {
        let group = std::mem::take(&mut self.text_group);
        if group.is_full_stop() {
            self.without_comments.write(b'.');
            self.without_tags.write(b'.');
            return;
        }
        if group.0.is_empty() {
            self.without_comments.write(0);
        }
        self.without_comments.write_all(&group.0);
        let missing = MOST_GROUPED_HIGH_BYTES.saturating_sub(group.0.len());
        let at = |index: usize| {
            index
                .checked_sub(missing)
                .and_then(|index| group.0.get(index))
                .copied()
                .unwrap_or(0)
        };
        let (first, second) = (at(0), at(1));
        if first != 0 {
            self.without_tags.write(first);
        }
        if first != 0 || second != 0 {
            self.without_tags.write(second);
        }
        self.without_tags.write(second);
    }

    fn tag_opening(&mut self, byte: u8) -> Step {
        if is_whitespace(byte) {
            return Step::Consumed;
        }
        if byte == b'!' {
            if self.outside_elements() {
                self.without_comments.take_back_last_byte();
            } else {
                self.without_comments.write(b'!');
            }
            self.state = State::Comment;
            return Step::Consumed;
        }
        if !self.outside_elements() && byte != b'/' {
            self.without_comments.write(byte.to_ascii_lowercase());
            self.state = State::Text;
            return Step::Consumed;
        }
        self.state = State::TagName;
        Step::Again
    }

    fn tag_name(&mut self, byte: u8) -> Step {
        if byte == b'>' {
            self.without_comments.write(b'>');
            self.state = State::TagEnded;
            self.take_over_the_arguments_a_script_cut_off();
        } else if is_whitespace(byte) {
            self.take_over_the_arguments_a_script_cut_off();
            self.state = if self.outside_elements() {
                State::Arguments
            } else {
                State::TagEnded
            };
        } else {
            let lowercased = byte.to_ascii_lowercase();
            self.without_comments.write(lowercased);
            if self.tag.name.len() < MOST_NAME_BYTES {
                self.tag.name.push(lowercased);
            }
        }
        Step::Consumed
    }

    fn take_over_the_arguments_a_script_cut_off(&mut self) {
        let cut_off = self.arguments_a_script_cut_off.take();
        self.work.take(PageStep::PageByteStepped, cut_off.len());
        for argument in cut_off {
            self.tag.keep_if_it_is_read_again(argument);
        }
    }

    fn comment(&mut self, byte: u8) -> Step {
        if !self.outside_elements() && !is_whitespace(byte) {
            let lowercased = self.lowercased_in_element(byte);
            self.without_comments.write(lowercased);
        }
        if byte == b'>' {
            self.state = State::WhitespaceBeforeText;
        }
        Step::Consumed
    }

    fn whitespace_before_text(&mut self, byte: u8) -> Step {
        if is_whitespace(byte) {
            return Step::Consumed;
        }
        self.state = State::Text;
        Step::Again
    }

    const fn whitespace_before_an_encoded_script(&mut self, byte: u8) -> Step {
        if is_whitespace(byte) {
            return Step::Consumed;
        }
        self.state = State::AwaitsAnEncodedScript;
        Step::NeedsTheChunk
    }

    fn arguments(&mut self, byte: u8) -> Step {
        match byte {
            _ if is_whitespace(byte) => {}
            b'>' => {
                self.store_an_argument_without_value();
                self.without_comments.write(b'>');
                self.state = State::ClosedInItsArguments;
            }
            b'=' => {
                self.tag.argument_name_ended = false;
                self.without_comments.write(b'=');
                self.state = State::ValueOpening;
            }
            _ => {
                if self.tag.argument_name_ended {
                    self.store_an_argument_without_value();
                }
                if self.tag.argument_name.is_empty() {
                    self.without_comments.write(b' ');
                }
                self.state = State::ArgumentName;
                return Step::Again;
            }
        }
        Step::Consumed
    }

    fn argument_name(&mut self, byte: u8) -> Step {
        if is_whitespace(byte) {
            self.tag.argument_name_ended = true;
            self.state = State::Arguments;
            return Step::Consumed;
        }
        if byte == b'>' {
            self.store_an_argument_without_value();
            self.without_comments.write(b'>');
            self.state = State::ClosedInItsArguments;
            return Step::Consumed;
        }
        if byte == b'=' {
            self.state = State::Arguments;
            return Step::Again;
        }
        let lowercased = byte.to_ascii_lowercase();
        self.without_comments.write(lowercased);
        if self.tag.argument_name.len() < MOST_NAME_BYTES {
            self.tag.argument_name.push(lowercased);
        }
        Step::Consumed
    }

    fn value_opening(&mut self, byte: u8) -> Step {
        if is_whitespace(byte) {
            return Step::Consumed;
        }
        self.tag.value.clear();
        self.tag.quoting_ended = false;
        self.tag.skipping_whitespace_in_value = false;
        self.state = State::Value;
        self.tag.quote = None;
        Step::Again
    }

    fn value(&mut self, byte: u8) -> Step {
        if self.tag.skipping_whitespace_in_value {
            if is_whitespace(byte) {
                return Step::Consumed;
            }
            self.tag.skipping_whitespace_in_value = false;
        }
        if self.tag.value == DATA_URI_START || self.tag.value == QUOTED_DATA_URI_START {
            self.without_comments.take_back_last_byte();
            if self.tag.quote.is_some() {
                self.without_comments.write(b'"');
            }
            self.media_type.clear();
            self.state = State::DataUriMediaType;
            return Step::Again;
        }
        if is_quote(byte) && self.tag.value.is_empty() {
            self.tag.quote = Some(byte);
            self.without_comments.write(b'"');
            self.tag.push_value_byte(b'"');
            return Step::Consumed;
        }
        if self.tag.quote == Some(byte) && !self.tag.quoting_ended {
            self.without_comments.write(b'"');
            self.tag.push_value_byte(b'"');
            self.store_an_argument_with_its_value();
            self.state = State::Arguments;
            return Step::Consumed;
        }
        if is_quote(byte) {
            self.without_comments.write(b'"');
            self.tag.push_value_byte(b'"');
            return Step::Consumed;
        }
        if is_whitespace(byte) || byte == b'>' {
            if self.tag.quote.is_some() && !self.tag.quoting_ended {
                self.without_comments.write(byte);
                self.tag
                    .push_value_byte(if byte == b'>' { b'>' } else { b' ' });
                self.tag.quoting_ended = true;
                self.tag.skipping_whitespace_in_value = true;
                return Step::Consumed;
            }
            self.store_an_argument_with_its_value();
            self.state = State::Arguments;
            return Step::Again;
        }
        if byte == b'&' {
            self.state = State::EntityOpening(EntityEnteredFrom::Value);
            return Step::Consumed;
        }
        if byte >= FIRST_HIGH_BYTE {
            if self.value_group.is_full() {
                self.emit_value_group();
            }
            self.value_group.0.push(byte);
            return Step::Consumed;
        }
        if !self.value_group.0.is_empty() {
            if self.value_group.makes_a_full_stop_with(byte) {
                self.value_group.0.clear();
                self.without_comments.write(b'.');
                self.tag.push_value_byte(b'.');
                return Step::Consumed;
            }
            self.emit_value_group();
        }
        self.without_comments.write(byte.to_ascii_lowercase());
        self.tag.push_value_byte(byte);
        Step::Consumed
    }

    fn emit_value_group(&mut self) {
        let group = std::mem::take(&mut self.value_group);
        if group.is_full_stop() {
            self.without_comments.write(b'.');
            self.tag.push_value_byte(b'.');
            return;
        }
        self.without_comments.write_all(&group.0);
        for &byte in &group.0 {
            self.tag.push_value_byte(byte);
        }
    }

    fn tag_ended(&mut self, byte: u8) -> Step {
        if is_whitespace(byte) {
            return Step::Consumed;
        }
        let after_the_tag = self.act_on_the_tag();
        if self.stopped_at_a_style_end {
            return Step::Consumed;
        }
        self.state = match after_the_tag {
            AfterTheTag::Text => State::Text,
            AfterTheTag::AnEncodedScript => State::AwaitsAnEncodedScript,
        };
        self.once_a_search_is_made()
    }

    fn closed_in_its_arguments(&mut self) -> Step {
        let after_the_tag = self.act_on_the_tag();
        if self.stopped_at_a_style_end {
            return Step::Consumed;
        }
        self.state = match after_the_tag {
            AfterTheTag::Text => State::WhitespaceBeforeText,
            AfterTheTag::AnEncodedScript => State::WhitespaceBeforeAnEncodedScript,
        };
        self.once_a_search_is_made()
    }

    const fn once_a_search_is_made(&self) -> Step {
        if self.encoded_scripts.a_search_is_due() {
            Step::NeedsTheChunk
        } else {
            Step::Again
        }
    }

    fn store_an_argument_without_value(&mut self) {
        self.work.take(PageStep::ArgumentStored, 1);
        self.tag.store_argument_without_value();
    }

    fn store_an_argument_with_its_value(&mut self) {
        self.work.take(PageStep::ArgumentStored, 1);
        self.tag.store_argument_with_its_value();
    }

    fn value_of_the_named_entity(&self) -> Option<u64> {
        self.work.take(PageStep::ReferenceWritten, 1);
        named_entity_value(&self.entity_name)
    }

    fn act_on_the_tag(&mut self) -> AfterTheTag {
        let acted_at = self.byte_in_hand_at;
        self.work.take(PageStep::TagActedOn, 1);
        self.note(|tag| tag.link_event(acted_at));
        let after_the_tag = self.act_on_the_tag_by_its_name(acted_at);
        self.arguments_a_script_cut_off.some_were_left_out |=
            self.tag.left_arguments_out() && after_the_tag == AfterTheTag::AnEncodedScript;
        self.tag = Tag::default();
        after_the_tag
    }

    fn act_on_the_tag_by_its_name(&mut self, acted_at: usize) -> AfterTheTag {
        match self.tag.name.as_slice() {
            b"/script" => {
                self.script_edges.closed = self.element == Element::Script;
                self.leave_the_style_for(Element::None);
            }
            b"/style" if self.element == Element::Style => {
                if self.style.end_at(acted_at) == StyleEnd::BeforeItsStart
                    && self.content == ContentBeingScanned::Required
                {
                    self.stopped_at_a_style_end = true;
                }
                self.element = Element::None;
            }
            b"script" => {
                self.leave_the_style_for(Element::Script);
                self.script_text_awaited = true;
                self.script_edges.opened = true;
                return self.rewrite_an_encoded_script_tag();
            }
            PAGE_DIRECTIVE => {
                if self
                    .tag
                    .value_of(LANGUAGE)
                    .is_some_and(|language| decoded_language(language).is_some())
                {
                    self.encoded_scripts.search_from_here();
                }
            }
            b"style" => {
                self.style.begin_at(acted_at);
                self.element = Element::Style;
            }
            b"a" => self.write_link_without_tags(b"href"),
            b"img" => self.write_link_without_tags(b"src"),
            _ => {}
        }
        AfterTheTag::Text
    }

    fn leave_the_style_for(&mut self, next: Element) {
        if self.element == Element::Style {
            self.style.drop_since_the_last_append();
        }
        self.element = next;
    }

    fn write_link_without_tags(&mut self, argument: &[u8]) {
        let Some(link) = self
            .tag
            .argument(argument)
            .map(|argument| argument.value.clone())
            .filter(|value| !value.is_empty())
        else {
            return;
        };
        self.without_tags.write_all(&link);
        self.without_tags.write(b' ');
        self.space_written = true;
    }

    fn rewrite_an_encoded_script_tag(&mut self) -> AfterTheTag {
        let Some(language) = self
            .tag
            .arguments
            .iter_mut()
            .find(|argument| argument.name == LANGUAGE)
        else {
            return AfterTheTag::Text;
        };
        let Some(decoded) = decoded_language(&language.value) else {
            return AfterTheTag::Text;
        };
        language.value = decoded.to_vec();
        self.without_comments.write(b'<');
        let name = self.tag.name.clone();
        self.without_comments.write_all(&name);
        for argument in &self.tag.arguments {
            self.without_comments.write(b' ');
            self.without_comments.write_all(&argument.name);
            if !argument.value.is_empty() {
                self.without_comments.write_all(b"=\"");
                for &byte in &argument.value {
                    self.without_comments.write(byte.to_ascii_lowercase());
                }
                self.without_comments.write(b'"');
            }
        }
        self.without_comments.write(b'>');
        AfterTheTag::AnEncodedScript
    }

    fn entity_opening(&mut self, from: EntityEnteredFrom, byte: u8) -> Step {
        if self.entity_a_script_cut_off.is_none() {
            self.entity_name.clear();
        }
        self.entity_value = 0;
        if byte == b'#' {
            self.state = State::NumericEntity(from, Radix::Decimal);
            return Step::Consumed;
        }
        if self.references == CharacterReferences::NumericAlone {
            self.write_undecoded_entity(from);
            self.state = return_state(from);
            return Step::Again;
        }
        self.state = State::NamedEntity(from);
        Step::Again
    }

    fn named_entity(&mut self, from: EntityEnteredFrom, byte: u8) -> Step {
        if is_entity_name_byte(byte) && self.entity_name.len() < MOST_ENTITY_NAME_BYTES {
            self.entity_name.push(byte);
            return Step::Consumed;
        }
        self.entity_a_script_cut_off = None;
        if byte == b';' {
            if let Some(value) = self.value_of_the_named_entity() {
                self.write_entity_value(from, value);
            } else {
                self.write_undecoded_entity(from);
                self.write_entity_bytes(from, b";");
            }
            self.state = return_state(from);
            return Step::Consumed;
        }
        self.write_undecoded_entity(from);
        self.state = return_state(from);
        Step::Again
    }

    fn write_undecoded_entity(&mut self, from: EntityEnteredFrom) {
        self.without_comments.write(b'&');
        let name = std::mem::take(&mut self.entity_name);
        for &byte in &name {
            self.without_comments.write(byte.to_ascii_lowercase());
        }
        if from == EntityEnteredFrom::Value {
            self.tag.push_value_byte(b'&');
            for &byte in &name {
                self.tag.push_value_byte(byte.to_ascii_lowercase());
            }
        }
    }

    fn write_entity_value(&mut self, from: EntityEnteredFrom, value: u64) {
        self.write_entity_bytes(from, &entity_bytes(value));
    }

    fn write_entity_bytes(&mut self, from: EntityEnteredFrom, bytes: &[u8]) {
        self.without_comments.write_all(bytes);
        if from == EntityEnteredFrom::Value {
            for &byte in bytes {
                self.tag.push_value_byte(byte);
            }
        }
    }

    fn numeric_entity(&mut self, from: EntityEnteredFrom, radix: Radix, byte: u8) -> Step {
        if self.entity_value == 0 && matches!(byte, b'x' | b'X') {
            self.state = State::NumericEntity(from, Radix::Hexadecimal);
            return Step::Consumed;
        }
        if let Some(digit) = radix.digit(byte) {
            let grown = radix
                .multiplier_after(self.entity_value)
                .and_then(|multiplier| self.entity_value.checked_mul(multiplier))
                .and_then(|value| value.checked_add(i64::from(digit)));
            if let Some(value) = grown {
                self.entity_value = value;
            } else {
                self.write_unfinished_numeric_entity();
                self.state = return_state(from);
            }
            return Step::Consumed;
        }
        if byte == b';' {
            let value = self.entity_value.unsigned_abs();
            if from == EntityEnteredFrom::Value {
                self.tag.push_value_byte(low_byte(value));
            }
            if value < u64::from(FIRST_HIGH_BYTE) {
                self.without_comments
                    .write(low_byte(value).to_ascii_lowercase());
            } else {
                self.work.take(PageStep::ReferenceWritten, 1);
                match self.references {
                    CharacterReferences::NamedAndNumeric => self
                        .without_comments
                        .write_all(&entity_bytes(value & ENTITY_VALUE_MASK)),
                    CharacterReferences::NumericAlone => self
                        .without_comments
                        .write(low_byte(value).to_ascii_lowercase()),
                }
            }
            self.state = return_state(from);
            return Step::Consumed;
        }
        self.write_unfinished_numeric_entity();
        self.state = return_state(from);
        Step::Again
    }

    fn write_unfinished_numeric_entity(&mut self) {
        let byte = low_byte(self.entity_value.unsigned_abs());
        self.without_comments.write(byte);
    }

    fn data_uri_media_type(&mut self, byte: u8) -> Step {
        if is_quote(byte) {
            if self.tag.quote == Some(byte) {
                self.leave_the_data_uri_and_its_argument();
            } else {
                self.add_to_the_media_type(b'"');
            }
            return Step::Consumed;
        }
        if is_whitespace(byte) || byte == b'>' {
            if self.tag.quote.is_none() {
                self.leave_the_data_uri_and_its_argument();
                return Step::Again;
            }
            self.add_to_the_media_type(if byte == b'>' { b'>' } else { b' ' });
            self.tag.quote = None;
            self.state = State::WhitespaceInDataUriMediaType;
            return Step::Consumed;
        }
        if byte == b',' {
            self.state = State::DataUriOpening;
            return Step::Consumed;
        }
        self.add_to_the_media_type(byte.to_ascii_lowercase());
        Step::Consumed
    }

    fn add_to_the_media_type(&mut self, byte: u8) {
        if self.media_type.len() < MOST_MEDIA_TYPE_BYTES {
            self.media_type.push(byte);
        }
    }

    fn whitespace_in_data_uri_media_type(&mut self, byte: u8) -> Step {
        if is_whitespace(byte) {
            return Step::Consumed;
        }
        self.state = State::DataUriMediaType;
        Step::Again
    }

    fn leave_the_data_uri_and_its_argument(&mut self) {
        self.tag.argument_name.clear();
        self.leave_the_data_uri();
    }

    fn leave_the_data_uri(&mut self) {
        self.tag.value.clear();
        self.tag.quote = None;
        self.state = State::Arguments;
    }

    fn data_uri_opening(&mut self) -> Step {
        self.work.take(PageStep::DataUriOpened, 1);
        self.data_uri_files.open(&self.media_type);
        self.next_data_uri_quote = DataUriQuote::EndsTheData;
        self.state = State::DataUriData;
        Step::Again
    }

    fn data_uri_data(&mut self, byte: u8) -> Step {
        let quote = std::mem::replace(&mut self.next_data_uri_quote, DataUriQuote::EndsTheData);
        let ends = match self.tag.quote {
            Some(opening) => byte == opening && quote == DataUriQuote::EndsTheData,
            None => is_whitespace(byte) || byte == b'>',
        };
        if ends {
            self.data_uri_files.close();
            self.leave_the_data_uri();
            return Step::Consumed;
        }
        match byte {
            b'%' => self.state = State::DataUriEscape(None),
            b'&' => self.state = State::EntityOpening(EntityEnteredFrom::DataUriData),
            _ => self.data_uri_files.write(byte),
        }
        Step::Consumed
    }

    fn data_uri_escape(&mut self, first_digit: Option<u8>, byte: u8) -> Step {
        let digit = Radix::Hexadecimal.digit(byte);
        let value = match (first_digit, digit) {
            (None, Some(first)) => {
                self.state = State::DataUriEscape(Some(first));
                return Step::Consumed;
            }
            (None, None) => {
                if byte == b'\\' && self.place_in_the_chunk == PlaceInTheChunk::Within {
                    self.next_data_uri_quote = DataUriQuote::IsData;
                }
                DataUriEscapeValue::NoDigit
            }
            (Some(first), second) => DataUriEscapeValue::Byte(
                first.saturating_mul(16).saturating_add(second.unwrap_or(0)),
            ),
        };
        self.state = State::DataUriEscapeRead(value);
        Step::Consumed
    }

    fn data_uri_escape_read(&mut self, value: DataUriEscapeValue) -> Step {
        match value {
            DataUriEscapeValue::NoDigit => {
                self.data_uri_files.write(b'%');
                self.data_uri_files.write(b'0');
            }
            DataUriEscapeValue::Byte(byte) => self.data_uri_files.write(byte),
        }
        self.state = State::DataUriData;
        Step::Again
    }
}

const fn return_state(from: EntityEnteredFrom) -> State {
    match from {
        EntityEnteredFrom::Text => State::Text,
        EntityEnteredFrom::Value => State::Value,
        EntityEnteredFrom::DataUriData => State::DataUriData,
    }
}

const fn low_byte(value: u64) -> u8 {
    value.to_le_bytes()[0]
}

fn entity_bytes(value: u64) -> Vec<u8> {
    if value == 0 {
        return Vec::new();
    }
    if value <= LARGEST_SINGLE_BYTE_ENTITY {
        return vec![low_byte(value)];
    }
    if FULL_STOP_VALUES.contains(&value) {
        return vec![b'.'];
    }
    format!("&#x{value:04x};").into_bytes()
}

pub const fn is_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn words_with_single_spaces(bytes: &[u8]) -> usize {
    let mut length = 0;
    while let Some(&byte) = bytes.get(length) {
        let next_is_plain_text = || {
            bytes
                .get(length.saturating_add(1))
                .is_some_and(|&next| is_plain_text(next))
        };
        if is_plain_text(byte) {
            length = length.saturating_add(1);
        } else if byte == b' ' && length > 0 && next_is_plain_text() {
            length = length.saturating_add(2);
        } else {
            break;
        }
    }
    length
}

const fn is_plain_text(byte: u8) -> bool {
    matches!(byte, 0x21..=0x7f) && byte != b'<' && byte != b'&'
}

const fn is_quote(byte: u8) -> bool {
    byte == b'"' || byte == b'\''
}

const fn is_entity_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'-')
}

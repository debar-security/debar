use crate::html::entities::{longest_entity_name, named_entity_value};

const DATA_URI_SCHEME: &[u8] = b"data:";
const CSS_ESCAPE: u32 = 0x5c;
const MOST_CSS_ESCAPE_DIGITS: u8 = 6;
const CDATA_SECTION_OPENING: &[u8] = b"[CDATA[";
const STYLE_ELEMENT_NAME: &[u8] = b"style";
const PREFIXED_STYLE_ELEMENT_NAME: [u8; 6] = *b":style";
const STYLE_END_TAG: &[u8] = b"</style";
const LONGEST_REFERENCE_NAME: usize = longest_entity_name();
const DECIMAL: u32 = 10;
const HEXADECIMAL: u32 = 16;
const ENDS_EVERY_TOKEN: u8 = b' ';
const WHITESPACE_REFERENCES: [(&[u8], u32); 2] = [(b"Tab", 0x09), (b"NewLine", 0x0a)];

#[derive(Default)]
pub struct StyleWatch {
    place: Place,
    text: StyleText,
    held: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Place {
    #[default]
    Outside,
    TagOpened,
    TagName(TagNameEnd),
    StyleTag,
    Style {
        end_matched: usize,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct TagNameEnd {
    last_bytes: [u8; PREFIXED_STYLE_ELEMENT_NAME.len()],
    length: usize,
}

impl TagNameEnd {
    fn after(self, byte: u8) -> Self {
        let mut last_bytes = self.last_bytes;
        last_bytes.rotate_left(1);
        if let Some(last) = last_bytes.last_mut() {
            *last = byte.to_ascii_lowercase();
        }
        Self {
            last_bytes,
            length: self.length.saturating_add(1),
        }
    }

    fn names_a_style(self) -> bool {
        self.length == STYLE_ELEMENT_NAME.len() && self.last_bytes.ends_with(STYLE_ELEMENT_NAME)
    }

    fn names_a_prefixed_style(self) -> bool {
        self.length > PREFIXED_STYLE_ELEMENT_NAME.len()
            && self.last_bytes == PREFIXED_STYLE_ELEMENT_NAME
    }
}

impl StyleWatch {
    pub fn read_all(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        while !rest.is_empty() {
            if self.place == Place::Outside {
                let Some(tag) = memchr::memchr(b'<', rest) else {
                    return;
                };
                rest = rest.get(tag..).unwrap_or_default();
            }
            if let Some((&byte, after)) = rest.split_first() {
                self.read(byte);
                rest = after;
            }
        }
    }

    fn read(&mut self, byte: u8) {
        self.place = match self.place {
            Place::TagOpened if byte.is_ascii_alphabetic() => {
                Place::TagName(TagNameEnd::default().after(byte))
            }
            Place::Outside | Place::TagOpened => Self::outside(byte),
            Place::TagName(name) => self.tag_name(name, byte),
            Place::StyleTag if byte == b'>' => Place::Style { end_matched: 0 },
            Place::StyleTag => Place::StyleTag,
            Place::Style { end_matched } => self.style(end_matched, byte),
        };
    }

    pub fn finish(&mut self) {
        if matches!(self.place, Place::Style { .. }) {
            self.text.read(ENDS_EVERY_TOKEN);
        }
        self.leave_the_style();
    }

    pub const fn holds_a_data_uri(&self) -> bool {
        self.held || self.text.holds_a_data_uri()
    }

    const fn outside(byte: u8) -> Place {
        if byte == b'<' {
            Place::TagOpened
        } else {
            Place::Outside
        }
    }

    fn tag_name(&mut self, name: TagNameEnd, byte: u8) -> Place {
        if !ends_a_tag_name(byte) {
            return if byte == b'<' {
                Place::TagOpened
            } else {
                Place::TagName(name.after(byte))
            };
        }
        if name.names_a_prefixed_style() {
            self.held = true;
        }
        match (name.names_a_style(), byte) {
            (true, b'>') => Place::Style { end_matched: 0 },
            (true, _) => Place::StyleTag,
            (false, _) => Place::Outside,
        }
    }

    fn style(&mut self, end_matched: usize, byte: u8) -> Place {
        if byte != 0 {
            self.text.read(byte);
        }
        if end_matched == STYLE_END_TAG.len() && ends_a_tag_name(byte) {
            self.leave_the_style();
            return Place::Outside;
        }
        let end_matched = match STYLE_END_TAG.get(end_matched) {
            Some(expected) if byte.to_ascii_lowercase() == *expected => {
                end_matched.saturating_add(1)
            }
            _ => usize::from(STYLE_END_TAG.first() == Some(&byte)),
        };
        Place::Style { end_matched }
    }

    fn leave_the_style(&mut self) {
        self.held = self.holds_a_data_uri() || self.text.is_inside_markup();
        self.text = StyleText::default();
    }
}

const fn ends_a_tag_name(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == b'/' || byte == b'>'
}

struct StyleText {
    written: SchemeSearch,
    css: CssText,
    xml: MarkupText,
    foreign_content: MarkupText,
}

impl Default for StyleText {
    fn default() -> Self {
        Self {
            written: SchemeSearch::default(),
            css: CssText::default(),
            xml: MarkupText::new(Dialect::Xml),
            foreign_content: MarkupText::new(Dialect::ForeignContent),
        }
    }
}

impl StyleText {
    fn read(&mut self, byte: u8) {
        let character = u32::from(byte);
        self.written.take(character);
        self.css.take(character);
        self.xml.take(byte);
        self.foreign_content.take(byte);
    }

    const fn is_inside_markup(&self) -> bool {
        self.xml.is_inside_markup() || self.foreign_content.is_inside_markup()
    }

    const fn holds_a_data_uri(&self) -> bool {
        self.written.found
            || self.css.scheme.found
            || self.xml.holds_a_data_uri()
            || self.foreign_content.holds_a_data_uri()
    }
}

#[derive(Default)]
struct SchemeSearch {
    matched: usize,
    found: bool,
}

impl SchemeSearch {
    fn take(&mut self, character: u32) {
        if is_whitespace(character) {
            return;
        }
        let folded = u8::try_from(character)
            .ok()
            .map(|byte| byte.to_ascii_lowercase());
        self.matched = if folded.is_some() && folded == DATA_URI_SCHEME.get(self.matched).copied() {
            self.matched.saturating_add(1)
        } else {
            usize::from(folded.is_some() && folded == DATA_URI_SCHEME.first().copied())
        };
        if self.matched == DATA_URI_SCHEME.len() {
            self.found = true;
            self.matched = 0;
        }
    }
}

#[derive(Default)]
struct CssText {
    escape: CssEscape,
    scheme: SchemeSearch,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum CssEscape {
    #[default]
    None,
    Opened,
    HexDigits {
        value: u32,
        digits: u8,
    },
}

impl CssText {
    fn take(&mut self, character: u32) {
        match self.escape {
            CssEscape::None => self.take_unescaped(character),
            CssEscape::Opened => {
                self.escape =
                    hex_digit(character).map_or(CssEscape::None, |digit| CssEscape::HexDigits {
                        value: digit,
                        digits: 1,
                    });
                if self.escape == CssEscape::None {
                    self.scheme.take(character);
                }
            }
            CssEscape::HexDigits { value, digits } => match hex_digit(character) {
                Some(digit) if digits < MOST_CSS_ESCAPE_DIGITS => {
                    self.escape = CssEscape::HexDigits {
                        value: value.saturating_mul(HEXADECIMAL).saturating_add(digit),
                        digits: digits.saturating_add(1),
                    };
                }
                _ => {
                    self.escape = CssEscape::None;
                    self.scheme.take(value);
                    self.take_unescaped(character);
                }
            },
        }
    }

    fn take_unescaped(&mut self, character: u32) {
        if character == CSS_ESCAPE {
            self.escape = CssEscape::Opened;
        } else {
            self.scheme.take(character);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dialect {
    Xml,
    ForeignContent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Markup {
    Text,
    Opened,
    DeclarationOpened,
    CommentOpening,
    CdataSectionOpening(usize),
    Comment {
        dashes: u8,
        bang: bool,
        only_dashes_yet: bool,
    },
    CdataSection {
        closing_brackets: u8,
    },
    ProcessingInstruction {
        question_mark: bool,
    },
    BogusComment,
    EndTagName(usize),
    StyleEndTag,
    ReferenceOpened,
    NumericReferenceOpened,
    NumericReference {
        radix: u32,
        value: u32,
        digits: bool,
    },
    NamedReference,
}

enum Step {
    Consumed,
    Again,
}

struct MarkupText {
    dialect: Dialect,
    state: Markup,
    reference_name: Vec<u8>,
    css: CssText,
    holds_an_element: bool,
}

impl MarkupText {
    const fn new(dialect: Dialect) -> Self {
        Self {
            dialect,
            state: Markup::Text,
            reference_name: Vec::new(),
            css: CssText {
                escape: CssEscape::None,
                scheme: SchemeSearch {
                    matched: 0,
                    found: false,
                },
            },
            holds_an_element: false,
        }
    }

    const fn holds_a_data_uri(&self) -> bool {
        self.holds_an_element || self.css.scheme.found
    }

    const fn is_inside_markup(&self) -> bool {
        matches!(
            self.state,
            Markup::Comment { .. }
                | Markup::CdataSection { .. }
                | Markup::ProcessingInstruction { .. }
                | Markup::BogusComment
        )
    }

    fn take(&mut self, byte: u8) {
        while let Step::Again = self.step(byte) {}
    }

    fn step(&mut self, byte: u8) -> Step {
        match self.state {
            Markup::Text => self.text(byte),
            Markup::Opened => self.opened(byte),
            Markup::DeclarationOpened => self.declaration_opened(byte),
            Markup::CommentOpening => self.comment_opening(byte),
            Markup::CdataSectionOpening(matched) => self.cdata_section_opening(matched, byte),
            Markup::Comment {
                dashes,
                bang,
                only_dashes_yet,
            } => self.comment(dashes, bang, only_dashes_yet, byte),
            Markup::CdataSection { closing_brackets } => self.cdata_section(closing_brackets, byte),
            Markup::ProcessingInstruction { question_mark } => {
                self.processing_instruction(question_mark, byte)
            }
            Markup::BogusComment | Markup::StyleEndTag => {
                if byte == b'>' {
                    self.state = Markup::Text;
                }
                Step::Consumed
            }
            Markup::EndTagName(matched) => self.end_tag_name(matched, byte),
            Markup::ReferenceOpened => self.reference_opened(byte),
            Markup::NumericReferenceOpened => self.numeric_reference_opened(byte),
            Markup::NumericReference {
                radix,
                value,
                digits,
            } => self.numeric_reference(radix, value, digits, byte),
            Markup::NamedReference => self.named_reference(byte),
        }
    }

    fn text(&mut self, byte: u8) -> Step {
        match byte {
            b'&' => self.state = Markup::ReferenceOpened,
            b'<' => self.state = Markup::Opened,
            _ => self.css.take(u32::from(byte)),
        }
        Step::Consumed
    }

    fn opened(&mut self, byte: u8) -> Step {
        self.state = match byte {
            b'!' => Markup::DeclarationOpened,
            b'?' => match self.dialect {
                Dialect::Xml => Markup::ProcessingInstruction {
                    question_mark: false,
                },
                Dialect::ForeignContent => Markup::BogusComment,
            },
            b'/' => Markup::EndTagName(0),
            _ if byte.is_ascii_alphabetic() => {
                self.holds_an_element = true;
                Markup::BogusComment
            }
            _ => {
                self.css.take(u32::from(b'<'));
                self.state = Markup::Text;
                return Step::Again;
            }
        };
        Step::Consumed
    }

    fn declaration_opened(&mut self, byte: u8) -> Step {
        self.state = match byte {
            b'-' => Markup::CommentOpening,
            _ if CDATA_SECTION_OPENING.first() == Some(&byte) => Markup::CdataSectionOpening(1),
            _ => self.an_element_is_held(),
        };
        Step::Consumed
    }

    fn comment_opening(&mut self, byte: u8) -> Step {
        self.state = if byte == b'-' {
            Markup::Comment {
                dashes: 0,
                bang: false,
                only_dashes_yet: true,
            }
        } else {
            self.an_element_is_held()
        };
        Step::Consumed
    }

    fn cdata_section_opening(&mut self, matched: usize, byte: u8) -> Step {
        self.state = if CDATA_SECTION_OPENING.get(matched) != Some(&byte) {
            self.an_element_is_held()
        } else if matched.saturating_add(1) == CDATA_SECTION_OPENING.len() {
            Markup::CdataSection {
                closing_brackets: 0,
            }
        } else {
            Markup::CdataSectionOpening(matched.saturating_add(1))
        };
        Step::Consumed
    }

    const fn an_element_is_held(&mut self) -> Markup {
        self.holds_an_element = true;
        Markup::BogusComment
    }

    const fn comment(&mut self, dashes: u8, bang: bool, only_dashes_yet: bool, byte: u8) -> Step {
        let foreign = matches!(self.dialect, Dialect::ForeignContent);
        let closed_by_dashes = dashes >= 2;
        let closed_early = foreign && (bang || only_dashes_yet);
        self.state = match byte {
            b'>' if closed_by_dashes || closed_early => Markup::Text,
            b'-' => Markup::Comment {
                dashes: if bang { 1 } else { dashes.saturating_add(1) },
                bang: false,
                only_dashes_yet,
            },
            b'!' if foreign && dashes >= 2 && !bang => Markup::Comment {
                dashes,
                bang: true,
                only_dashes_yet: false,
            },
            _ => Markup::Comment {
                dashes: 0,
                bang: false,
                only_dashes_yet: false,
            },
        };
        Step::Consumed
    }

    fn cdata_section(&mut self, closing_brackets: u8, byte: u8) -> Step {
        match byte {
            b']' if closing_brackets >= 2 => self.css.take(u32::from(b']')),
            b']' => {
                self.state = Markup::CdataSection {
                    closing_brackets: closing_brackets.saturating_add(1),
                };
            }
            b'>' if closing_brackets >= 2 => self.state = Markup::Text,
            _ => {
                for _ in 0..closing_brackets {
                    self.css.take(u32::from(b']'));
                }
                self.css.take(u32::from(byte));
                self.state = Markup::CdataSection {
                    closing_brackets: 0,
                };
            }
        }
        Step::Consumed
    }

    const fn processing_instruction(&mut self, question_mark: bool, byte: u8) -> Step {
        self.state = match byte {
            b'>' if question_mark => Markup::Text,
            _ => Markup::ProcessingInstruction {
                question_mark: byte == b'?',
            },
        };
        Step::Consumed
    }

    fn end_tag_name(&mut self, matched: usize, byte: u8) -> Step {
        self.state = match STYLE_ELEMENT_NAME.get(matched) {
            Some(expected) if byte.to_ascii_lowercase() == *expected => {
                Markup::EndTagName(matched.saturating_add(1))
            }
            None if byte == b'>' => Markup::Text,
            None if byte == b'/' || byte.is_ascii_whitespace() => Markup::StyleEndTag,
            _ => self.an_element_is_held(),
        };
        Step::Consumed
    }

    fn reference_opened(&mut self, byte: u8) -> Step {
        if byte == b'#' {
            self.state = Markup::NumericReferenceOpened;
            return Step::Consumed;
        }
        if byte.is_ascii_alphanumeric() {
            self.reference_name.clear();
            self.state = Markup::NamedReference;
        } else {
            self.css.take(u32::from(b'&'));
            self.state = Markup::Text;
        }
        Step::Again
    }

    fn numeric_reference_opened(&mut self, byte: u8) -> Step {
        let hexadecimal = byte == b'x' || byte == b'X';
        self.state = Markup::NumericReference {
            radix: if hexadecimal { HEXADECIMAL } else { DECIMAL },
            value: 0,
            digits: false,
        };
        if hexadecimal {
            Step::Consumed
        } else {
            Step::Again
        }
    }

    fn numeric_reference(&mut self, radix: u32, value: u32, digits: bool, byte: u8) -> Step {
        if let Some(digit) = char::from(byte).to_digit(radix) {
            self.state = Markup::NumericReference {
                radix,
                value: value.saturating_mul(radix).saturating_add(digit),
                digits: true,
            };
            return Step::Consumed;
        }
        self.state = Markup::Text;
        if !digits {
            self.css.take(u32::from(b'&'));
            self.css.take(u32::from(b'#'));
            if radix == HEXADECIMAL {
                self.css.take(u32::from(b'x'));
            }
            return Step::Again;
        }
        self.css.take(value);
        if byte == b';' {
            Step::Consumed
        } else {
            Step::Again
        }
    }

    fn named_reference(&mut self, byte: u8) -> Step {
        if byte.is_ascii_alphanumeric() && self.reference_name.len() < LONGEST_REFERENCE_NAME {
            self.reference_name.push(byte);
            return Step::Consumed;
        }
        self.state = Markup::Text;
        if byte == b';'
            && let Some(character) = reference_value(&self.reference_name)
        {
            self.css.take(character);
            return Step::Consumed;
        }
        self.css.take(u32::from(b'&'));
        for &name_byte in &self.reference_name {
            self.css.take(u32::from(name_byte));
        }
        Step::Again
    }
}

fn reference_value(name: &[u8]) -> Option<u32> {
    named_entity_value(name)
        .and_then(|value| u32::try_from(value).ok())
        .or_else(|| {
            WHITESPACE_REFERENCES
                .iter()
                .find(|(whitespace_name, _)| *whitespace_name == name)
                .map(|(_, character)| *character)
        })
}

fn hex_digit(character: u32) -> Option<u32> {
    char::from_u32(character).and_then(|character| character.to_digit(HEXADECIMAL))
}

const fn is_whitespace(character: u32) -> bool {
    matches!(character, 0x09..=0x0d | 0x20)
}

#[cfg(test)]
mod tests {
    use super::StyleWatch;

    fn holds_a_data_uri(style: &[u8]) -> bool {
        let mut watch = StyleWatch::default();
        watch.read_all(b"<style>");
        watch.read_all(style);
        watch.finish();
        watch.holds_a_data_uri()
    }

    #[test]
    fn a_style_naming_the_scheme_in_any_spelling_holds_a_data_uri() {
        let spellings: [&[u8]; 18] = [
            b"p { background: url(data:image/png;base64,QUJD) }",
            b"p { background: url(DATA:image/png;base64,QUJD) }",
            b"p { background: url(\"Data:image/png;base64,QUJD\") }",
            b"p { background: url(\\64 ata:image/png;base64,QUJD) }",
            b"p { background: url(\\44\\41\\54\\41\\3a image/png;base64,QUJD) }",
            b"p { background: url(\\000064ata:image/png;base64,QUJD) }",
            b"p { background: url(\\64\rata:image/png;base64,QUJD) }",
            b"p { background: url(\\64\\61t\\61\\:image/png;base64,QUJD) }",
            b"p { background: url(\\64\r\nata:image/png;base64,QUJD) }",
            b"p { background: url(\"da\\\nta:image/png;base64,QUJD\") }",
            b"p { background: url(\"da\\9 ta:image/png;base64,QUJD\") }",
            b"p { background: url(&#100;ata:image/png;base64,QUJD) }",
            b"p { background: url(&#x64;ata&colon;image/png;base64,QUJD) }",
            b"p { background: url(&bsol;64 ata:image/png;base64,QUJD) }",
            b"p { background: url(da&Tab;ta:image/png;base64,QUJD) }",
            b"p { background: url(da<!-- x -->ta:image/png;base64,QUJD) }",
            b"p { background: url(da<![CDATA[t]]>a:image/png;base64,QUJD) }",
            b"p { background: url(\\<!---->64 ata:image/png;base64,QUJD) }",
        ];
        for spelling in spellings {
            assert!(
                holds_a_data_uri(spelling),
                "{}",
                String::from_utf8_lossy(spelling)
            );
        }
    }

    #[test]
    fn a_style_the_page_cannot_follow_to_its_end_holds_a_data_uri() {
        let unfollowed: [&[u8]; 5] = [
            b"p { } <b>x</b>",
            b"p { } <![CDATA[ </style>",
            b"p { } <!-- </style>",
            b"p { } <!-->x<![CDATA[--> </style>",
            b"p { } </b>",
        ];
        for style in unfollowed {
            assert!(
                holds_a_data_uri(style),
                "{}",
                String::from_utf8_lossy(style)
            );
        }
    }

    #[test]
    fn a_style_without_the_scheme_holds_none() {
        let plain: [&[u8]; 6] = [
            b"p { background: url(image.png) }",
            b"/*<![CDATA[*/ p { color: red } /*]]>*/</style>",
            b"<!-- p { color: red } --></style>",
            b"p::before { content: \"\\201C\" } a { b: c & d }</style>",
            b"p { font-family: metadata }</style>",
            b"p { content: \"a < b\" }</STYLE >",
        ];
        for style in plain {
            assert!(
                !holds_a_data_uri(style),
                "{}",
                String::from_utf8_lossy(style)
            );
        }
    }
}

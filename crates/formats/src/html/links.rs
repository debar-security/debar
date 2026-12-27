use std::rc::Rc;

use debar_matching::{Link, LinkFoundIn, WorkMeter};
use debar_platform::input::{InputError, ObjectBytes};

use crate::charged_list::{ChargedItems, ChargedList};
use crate::context::{CharacterReferences, ContentBeingScanned};
use crate::held_bytes::{BoundedMemory, GrowingRoom, bytes_held_by};
use crate::html::output::Ready;
use crate::html::page_chunks::{PageInChunks, PageReading, Reread};
use crate::html::page_normaliser::{FULL_STOP_LEAD, is_a_full_stop, makes_a_full_stop};
use crate::html::style_images::{StyleOfAText, StyleOfATextRead};
use crate::object::Object;

const MOST_SHOWN_BYTES: usize = 1024;
const MOST_GROUPED_HIGH_BYTES: usize = 3;
const LONGEST_ADDRESS_IN_TEXT: usize = 1023;
const BYTES_AFTER_THE_LAST_ADDRESS_START: usize = 10;
const SCHEME_NAME_BYTES: usize = 4;
const LOWER_CASE: u8 = 0x20;
const HELD_BESIDE_AN_ADDRESS_BYTES: u64 = 24;
const HELD_TO_READ_A_PAGE_BYTES: u64 = 64 * 1024;

pub struct TextRead {
    pub(crate) style: StyleOfAText,
    pub links: LinksInAText,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoughtInAText {
    StyleImages,
    StyleImagesAndLinks,
}

pub struct LinksInAText {
    links: ChargedItems<Link>,
    had_room: bool,
    _room: GrowingRoom,
}

impl TextRead {
    #[must_use]
    pub const fn style_had_room(&self) -> bool {
        !matches!(self.style, StyleOfAText::HadNoRoom)
    }
}

impl LinksInAText {
    #[must_use]
    pub const fn had_room(&self) -> bool {
        self.had_room
    }
}

impl Iterator for LinksInAText {
    type Item = Link;

    fn next(&mut self) -> Option<Link> {
        self.links.next()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkEvent {
    MarkupOpens { at: usize },
    TagCloses { element: ClosedElement, at: usize },
    TagOpens { element: OpenedElement, at: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedElement {
    Anchor,
    Form,
    Another,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenedElement {
    Anchor {
        address: Vec<u8>,
        title: Option<Vec<u8>>,
    },
    Form {
        action: Vec<u8>,
    },
    Content(Vec<(LinkFoundIn, Vec<u8>)>),
    Another,
}

pub fn text_read_as_a_page(
    text: Vec<u8>,
    sought: SoughtInAText,
    references: CharacterReferences,
    content: ContentBeingScanned,
    work: &WorkMeter,
    memory: &BoundedMemory,
) -> Result<TextRead, InputError> {
    let mut style = StyleOfATextRead::within(memory);
    let mut collected = LinkCollector::within(memory);
    let text_twice = bytes_held_by(&text).saturating_mul(2);
    let Some(_text_and_reader) =
        memory.room_for(text_twice.saturating_add(HELD_TO_READ_A_PAGE_BYTES))
    else {
        collected.had_room = false;
        return Ok(TextRead {
            style: StyleOfAText::HadNoRoom,
            links: collected.finished(),
        });
    };
    let page = Object::held(text, work.clone());
    let mut chunks = match sought {
        SoughtInAText::StyleImages => PageInChunks::new(
            page.clone(),
            &PageReading::passing_over_scripts(references, content),
        ),
        SoughtInAText::StyleImagesAndLinks => {
            PageInChunks::for_its_links(page.clone(), references, content)
        }
    };
    while chunks.normalise_a_chunk(Reread::Yes)? {
        style.read(&chunks);
        let events = chunks.link_events();
        let chunk = chunks.text_of_the_chunk();
        collected.read(events, chunk);
        chunks.let_go_of_what_is(Ready::Every);
    }
    if chunks.stopped_at_a_style_end() {
        return Ok(TextRead {
            style: StyleOfAText::CutShortAtAStyleEnd,
            links: LinkCollector::within(memory).finished(),
        });
    }
    let style = style.finished(work.clone());
    if collected.element_seen || sought == SoughtInAText::StyleImages {
        return Ok(TextRead {
            style,
            links: collected.finished(),
        });
    }
    let mut bytes = vec![0u8; usize::try_from(page.length()).unwrap_or(0)];
    page.read_again_at(0, &mut bytes)?;
    collected.add_addresses_written_in(&bytes);
    Ok(TextRead {
        style,
        links: collected.finished(),
    })
}

struct LinkCollector {
    links: ChargedList<Link>,
    room: GrowingRoom,
    had_room: bool,
    nothing: Rc<[u8]>,
    anchor: Option<Anchor>,
    form_action: Option<Rc<[u8]>>,
    element_seen: bool,
}

struct Anchor {
    address: Rc<[u8]>,
    shown: Vec<u8>,
    text_from: Option<usize>,
}

impl LinkCollector {
    fn within(memory: &BoundedMemory) -> Self {
        Self {
            links: ChargedList::within(memory),
            room: memory.growing_room(),
            had_room: true,
            nothing: Rc::from([]),
            anchor: None,
            form_action: None,
            element_seen: false,
        }
    }

    fn kept(&mut self, address: &[u8]) -> Rc<[u8]> {
        let bytes = address
            .length()
            .saturating_add(HELD_BESIDE_AN_ADDRESS_BYTES);
        self.had_room = self.had_room && self.room.grown_by(bytes);
        if self.had_room {
            address.into()
        } else {
            Rc::clone(&self.nothing)
        }
    }

    fn read(&mut self, events: Vec<LinkEvent>, chunk: &[u8]) {
        if let Some(anchor) = &mut self.anchor
            && anchor.text_from.is_some()
        {
            anchor.text_from = Some(0);
        }
        for event in events {
            match event {
                LinkEvent::MarkupOpens { at } => {
                    if let Some(anchor) = &mut self.anchor {
                        anchor.show_up_to(at, chunk);
                        anchor.text_from = None;
                    }
                }
                LinkEvent::TagCloses { element, at } => {
                    match element {
                        ClosedElement::Anchor => self.close_the_anchor(),
                        ClosedElement::Form => self.form_action = None,
                        ClosedElement::Another => {}
                    }
                    if let Some(anchor) = &mut self.anchor {
                        anchor.text_from = Some(at);
                    }
                }
                LinkEvent::TagOpens { element, at } => {
                    if let Some(anchor) = &mut self.anchor {
                        anchor.text_from.get_or_insert(at);
                    }
                    self.open(element, at);
                }
            }
        }
        if let Some(anchor) = &mut self.anchor {
            anchor.show_up_to(chunk.len(), chunk);
        }
    }

    fn open(&mut self, element: OpenedElement, at: usize) {
        match element {
            OpenedElement::Anchor { address, title } => {
                self.close_the_anchor();
                if let Some(title) = title {
                    let goes_to = self.kept(&copied(&address));
                    let shows = self.kept(stored(&title));
                    self.add(goes_to, shows, LinkFoundIn::AnotherElement);
                }
                let stored_address = self.kept(stored(&address));
                self.add_beside_the_form(&stored_address);
                self.element_seen = true;
                self.anchor = Some(Anchor {
                    address: stored_address,
                    shown: Vec::new(),
                    text_from: Some(at),
                });
            }
            OpenedElement::Form { action } => {
                self.form_action = Some(self.kept(&copied(&action)));
            }
            OpenedElement::Content(sources) => {
                for (found_in, source) in sources {
                    let shows = self.kept(stored(&source));
                    self.element_seen = true;
                    if let Some(anchor) = &self.anchor {
                        let goes_to = Rc::clone(&anchor.address);
                        self.add(goes_to, Rc::clone(&shows), found_in);
                    }
                    self.add_beside_the_form(&shows);
                    if self.form_action.is_some()
                        && let Some(anchor) = &mut self.anchor
                    {
                        anchor.shown.clear();
                    }
                }
            }
            OpenedElement::Another => {}
        }
    }

    fn add_beside_the_form(&mut self, shows: &Rc<[u8]>) {
        if let Some(action) = &self.form_action {
            let goes_to = Rc::clone(action);
            self.add(goes_to, Rc::clone(shows), LinkFoundIn::AnotherElement);
        }
    }

    fn add(&mut self, goes_to: Rc<[u8]>, shows: Rc<[u8]>, found_in: LinkFoundIn) {
        self.element_seen = true;
        self.had_room = self.had_room
            && self.links.pushed(Link {
                goes_to,
                shows,
                found_in,
            });
    }

    fn close_the_anchor(&mut self) {
        if let Some(anchor) = self.anchor.take() {
            let shows = self.kept(&anchor.shown);
            self.add(anchor.address, shows, LinkFoundIn::AnAnchor);
        }
    }

    fn finished(mut self) -> LinksInAText {
        self.close_the_anchor();
        LinksInAText {
            links: self.links.into_items(),
            had_room: self.had_room,
            _room: self.room,
        }
    }

    fn add_addresses_written_in(&mut self, text: &[u8]) {
        let mut at = 0usize;
        while at.saturating_add(BYTES_AFTER_THE_LAST_ADDRESS_START) < text.len() {
            let rest = text.get(at..).unwrap_or_default();
            if starts_an_address(rest) {
                let after_the_scheme = rest.get(SCHEME_NAME_BYTES..).unwrap_or_default();
                let length = after_the_scheme
                    .iter()
                    .take(LONGEST_ADDRESS_IN_TEXT)
                    .take_while(|byte| !matches!(byte, b' ' | b'\n' | b'\t'))
                    .count()
                    .saturating_add(SCHEME_NAME_BYTES)
                    .min(LONGEST_ADDRESS_IN_TEXT);
                let address = rest.get(..length).unwrap_or_default();
                let address = address.split(|byte| *byte == 0).next().unwrap_or_default();
                let goes_to = self.kept(address);
                let shows = Rc::clone(&self.nothing);
                self.add(goes_to, shows, LinkFoundIn::AnAnchor);
                at = at.saturating_add(length);
            }
            at = at.saturating_add(1);
        }
    }
}

impl Anchor {
    fn show_up_to(&mut self, end: usize, chunk: &[u8]) {
        if let Some(from) = self.text_from {
            show(&mut self.shown, chunk.get(from..end).unwrap_or_default());
        }
    }
}

fn copied(value: &[u8]) -> Vec<u8> {
    let mut shown = Vec::new();
    show(&mut shown, value);
    shown
}

fn stored(value: &[u8]) -> &[u8] {
    match value.strip_prefix(b"\"") {
        Some(quoted) => quoted.split_last().map_or(&[][..], |(_, before)| before),
        None => value,
    }
}

fn show(shown: &mut Vec<u8>, text: &[u8]) {
    let mut group: Vec<u8> = Vec::with_capacity(MOST_GROUPED_HIGH_BYTES);
    for byte in text {
        if shown.len() >= MOST_SHOWN_BYTES {
            return;
        }
        if !group.is_empty() && (byte.is_ascii() || group.len() == MOST_GROUPED_HIGH_BYTES) {
            if group == [FULL_STOP_LEAD] && makes_a_full_stop(*byte) {
                shown.push(b'.');
                group.clear();
                continue;
            }
            if is_a_full_stop(&group) {
                shown.push(b'.');
            } else {
                let room = MOST_SHOWN_BYTES
                    .saturating_sub(1)
                    .saturating_sub(shown.len());
                shown.extend(group.iter().take(room));
            }
            group.clear();
        }
        if byte.is_ascii() {
            shown.push(if *byte == b'\n' { b' ' } else { *byte });
        } else {
            group.push(*byte);
        }
    }
}

fn starts_an_address(text: &[u8]) -> bool {
    let is = |name: &[u8; SCHEME_NAME_BYTES]| {
        text.iter()
            .zip(name)
            .all(|(byte, wanted)| byte | LOWER_CASE == *wanted)
    };
    let byte_at = |at: usize| text.get(at).copied();
    is(b"ftp:")
        || (is(b"http")
            && (byte_at(4) == Some(b':') || (byte_at(5) == Some(b's') && byte_at(6) == Some(b':'))))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    fn links_of(text: &[u8]) -> Vec<(String, String)> {
        let read = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        text_read_as_a_page(
            text.to_vec(),
            SoughtInAText::StyleImagesAndLinks,
            CharacterReferences::NamedAndNumeric,
            ContentBeingScanned::Required,
            &WorkMeter::unlimited(),
            &BoundedMemory::bounded_by(None),
        )
        .unwrap()
        .links
        .map(|link| (read(&link.goes_to), read(&link.shows)))
        .collect()
    }

    fn assert_links(text: &[u8], expected: &[(&str, &str)]) {
        let expected: Vec<(String, String)> = expected
            .iter()
            .map(|(goes_to, shows)| ((*goes_to).to_owned(), (*shows).to_owned()))
            .collect();
        assert_eq!(links_of(text), expected, "{}", text.escape_ascii());
    }

    #[test]
    fn an_anchor_shows_the_text_between_its_tags_as_the_page_writes_it() {
        for (page, shows) in [
            (&b"<a href='x:a'>b</a> c"[..], "b"),
            (b"<a href=x:a>b<i>c</i> d</a>", "bcd"),
            (b"<a href=x:a>b\nc", "b c"),
            (b"<a href=x:a>b&#46;c</a>", "b&#46;c"),
            (b"<a href=x:a>b<!-- c -->d<i>e</a>", "be"),
            (b"<a href=x:a>b\xe3\x80\x82c</a>", "b.c"),
        ] {
            assert_links(page, &[("x:a", shows)]);
        }
    }

    #[test]
    fn a_title_a_picture_a_frame_and_a_form_each_make_a_link_of_their_own() {
        assert_links(b"<a href=x:a title=b>c</a>", &[("x:a", "b"), ("x:a", "c")]);
        assert_links(
            b"<a href=x:a><img src=b dynsrc=c><iframe src=d><area href=e></a>",
            &[
                ("x:a", "b"),
                ("x:a", "c"),
                ("x:a", "d"),
                ("x:a", "e"),
                ("x:a", ""),
            ],
        );
        assert_links(
            b"<form action=x:f><a href=x:a>b</a></form><a href=x:c>d</a>",
            &[("x:f", "x:a"), ("x:a", "b"), ("x:c", "d")],
        );
    }

    #[test]
    fn a_picture_a_frame_or_an_area_in_a_form_empties_what_its_link_has_shown() {
        for content in [
            "<img src=b>",
            "<img dynsrc=b>",
            "<iframe src=b>",
            "<area href=b>",
        ] {
            let page = format!("<form action=x:f><a href=x:a>c{content}d</a></form>");
            assert_links(
                page.as_bytes(),
                &[("x:f", "x:a"), ("x:a", "b"), ("x:f", "b"), ("x:a", "d")],
            );
            let page = format!("<a href=x:a>c{content}d</a>");
            assert_links(page.as_bytes(), &[("x:a", "b"), ("x:a", "cd")]);
        }
    }

    #[test]
    fn an_address_keeps_no_unfinished_entity_and_ends_at_a_null_byte() {
        for (page, address) in [
            (&b"<a href='x:&#97b&Foo;c'>\n"[..], "x:b&foo;c"),
            (b"<a href=x:a&#0;b>\n", "x:a"),
            (b"<a href='x:abc&#0;d'>\n", "x:ab"),
        ] {
            assert_links(page, &[(address, " ")]);
        }
    }

    #[test]
    fn an_anchor_left_open_ends_at_the_next_one() {
        assert_links(b"<a href=x:a>b<a href=x:c>d", &[("x:a", "b"), ("x:c", "d")]);
    }

    #[test]
    fn text_shown_across_the_pieces_a_page_is_read_in_is_shown_whole() {
        let shown = "word ".repeat(80);
        for words_before in (1_550..1_660).step_by(7) {
            let before = "word ".repeat(words_before);
            let page = format!("{before}<a href=x:a>{shown}</a>");

            assert_links(page.as_bytes(), &[("x:a", &shown)]);
        }
    }

    #[test]
    fn an_address_written_in_a_text_goes_on_after_the_longest_one() {
        let text = format!("http://{} ", "a".repeat(3_000));

        let found = links_of(text.as_bytes());

        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0.len(), LONGEST_ADDRESS_IN_TEXT);
    }

    #[test]
    fn addresses_written_in_a_text_are_links_only_when_it_holds_no_element_with_one() {
        let text = b"see http://a.b/c and FTP:d or https://e.f/ for more of it";

        assert_links(text, &[("http://a.b/c", ""), ("FTP:d", "")]);
        assert_links(&[text, &b"<img src=g>\n"[..]].concat(), &[]);
    }
}

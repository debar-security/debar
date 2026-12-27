use std::rc::Rc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use debar_image::FoundBy;
use debar_matching::WorkMeter;
use memchr::memmem;

use crate::byte_store::{Production, StoreError, released_unfinished, write_within};
use crate::context::ModuleContext;
use crate::held_bytes::{BoundedMemory, GrowingRoom, HeldBytes, Pieces};
use crate::html::kept_text::{Clusters, KeptText};
use crate::html::output::Ready;
use crate::html::page_chunks::{PageInChunks, PageReading, Reread};
use crate::html::page_made_again::{Form, PageMadeAgain};
use crate::module::{ModuleError, Part, PartBytes, PartRole};
use crate::object::{Object, ReadingCharged, Regenerable as _};

const DATA_URI_START: &str = "data:";
const URL_FUNCTION: &str = "url";
const BASE64_WORD_AFTER_ITS_FIRST_LETTER: &str = "ase64";
const MEDIA_TYPE_END: &str = ";";
const PADDING: u8 = b'=';
const QUOTE: char = '"';
const ENCODED_SEGMENT_BYTES: usize = 4096;
const DECODED_SEGMENT_BYTES: usize = ENCODED_SEGMENT_BYTES / 4 * 3;
const LONGEST_MARK_SPLIT_BY_A_PIECE: usize = DATA_URI_START.len() - 1;
const REPLACEMENT: &[u8] = "\u{fffd}".as_bytes();

#[derive(Default)]
pub struct StyleDataWatch {
    tail: Vec<u8>,
    holds_a_data_uri: bool,
}

impl StyleDataWatch {
    pub fn watch(&mut self, piece: &[u8]) {
        let head = piece
            .get(..LONGEST_MARK_SPLIT_BY_A_PIECE.min(piece.len()))
            .unwrap_or_default();
        let across = [self.tail.as_slice(), head].concat();
        self.holds_a_data_uri |= memmem::find(&across, DATA_URI_START.as_bytes()).is_some()
            || memmem::find(piece, DATA_URI_START.as_bytes()).is_some();
        let joined = [self.tail.as_slice(), piece].concat();
        self.tail = joined
            .get(joined.len().saturating_sub(LONGEST_MARK_SPLIT_BY_A_PIECE)..)
            .unwrap_or_default()
            .to_vec();
    }

    pub const fn holds_a_data_uri(&self) -> bool {
        self.holds_a_data_uri
    }
}

#[derive(Debug, Clone, Default)]
pub struct StyleCharacters {
    unfinished: Vec<u8>,
}

impl StyleCharacters {
    pub fn follow(&mut self, piece: &[u8], into: &mut Vec<u8>) {
        if piece.is_empty() {
            return;
        }
        let mut bytes = std::mem::take(&mut self.unfinished);
        bytes.extend_from_slice(piece);
        let mut rest = bytes.as_slice();
        while let Err(not_utf8) = std::str::from_utf8(rest) {
            let (valid, after) = rest.split_at(not_utf8.valid_up_to());
            into.extend_from_slice(valid);
            let Some(invalid) = not_utf8.error_len() else {
                self.unfinished = after.to_vec();
                return;
            };
            into.extend_from_slice(REPLACEMENT);
            rest = after.get(invalid..).unwrap_or_default();
        }
        into.extend_from_slice(rest);
    }

    pub fn end(&mut self, into: &mut Vec<u8>) {
        if !std::mem::take(&mut self.unfinished).is_empty() {
            into.extend_from_slice(REPLACEMENT);
        }
    }
}

pub struct StyleCollector {
    production: Box<dyn Production>,
    characters: StyleCharacters,
    piece: Vec<u8>,
}

impl StyleCollector {
    pub fn new(production: Box<dyn Production>) -> Self {
        Self {
            production,
            characters: StyleCharacters::default(),
            piece: Vec::new(),
        }
    }

    pub fn collect(&mut self, piece: &[u8]) -> Result<(), StoreError> {
        self.piece.clear();
        self.characters.follow(piece, &mut self.piece);
        self.production.write(&self.piece)
    }

    fn finished_text(mut self) -> Result<Box<dyn Production>, StoreError> {
        self.piece.clear();
        self.characters.end(&mut self.piece);
        self.production.write(&self.piece)?;
        Ok(self.production)
    }
}

pub struct StyleOfATextRead {
    pieces: Pieces,
    characters: StyleCharacters,
    data_uris: StyleDataWatch,
    room: GrowingRoom,
    had_room: bool,
}

pub enum StyleOfAText {
    Images(Box<StyleImages<'static>>),
    HoldsNoData,
    CutShortAtAStyleEnd,
    HadNoRoom,
}

impl StyleOfATextRead {
    pub fn within(memory: &BoundedMemory) -> Self {
        Self {
            pieces: Pieces::default(),
            characters: StyleCharacters::default(),
            data_uris: StyleDataWatch::default(),
            room: memory.growing_room(),
            had_room: true,
        }
    }

    pub fn read(&mut self, chunks: &PageInChunks<'_>) {
        let style = chunks.style_text();
        if style.is_empty() {
            return;
        }
        chunks.charge_keeping_the_style_text();
        self.data_uris.watch(style);
        let mut characters = Vec::new();
        self.characters.follow(style, &mut characters);
        self.keep(&characters);
    }

    pub fn finished(mut self, work: WorkMeter) -> StyleOfAText {
        if !self.data_uris.holds_a_data_uri() {
            return StyleOfAText::HoldsNoData;
        }
        let mut characters = Vec::new();
        self.characters.end(&mut characters);
        self.keep(&characters);
        let Self {
            pieces,
            mut room,
            had_room,
            ..
        } = self;
        if !had_room || !room.grown_by(pieces.length()) {
            return StyleOfAText::HadNoRoom;
        }
        let text = HeldBytes::charged_to(room.memory().counts(), pieces.into_contiguous());
        StyleOfAText::Images(Box::new(StyleImages {
            text: KeptText::new(Rc::new(text), work),
            resume_at: 0,
            _reading_charged: None,
        }))
    }

    fn keep(&mut self, characters: &[u8]) {
        let wanted = self.pieces.capacity_with(as_length(characters.len()));
        let more = wanted.saturating_sub(self.room.charged());
        self.had_room = self.had_room && self.room.grown_by(more);
        if self.had_room {
            self.pieces.extend_from_slice(characters);
        }
    }
}

pub struct StyleImages<'o> {
    text: KeptText<'o>,
    resume_at: u64,
    _reading_charged: Option<ReadingCharged>,
}

impl<'o> StyleImages<'o> {
    pub fn of_the_page(page: &Object<'_>, context: &ModuleContext) -> Result<Self, ModuleError> {
        let mut style = StyleCollector::new(context.produce()?);
        if let Err(refused) = collect_the_style_of(page, context, &mut style) {
            released_unfinished(style.production);
            return Err(refused);
        }
        let production = style.finished_text()?;
        Ok(Self {
            text: KeptText::new(production.finished(), context.work()),
            resume_at: 0,
            _reading_charged: None,
        })
    }

    pub fn made_again(page: &Rc<PageMadeAgain<'o>>, context: &mut ModuleContext) -> Option<Self> {
        let text = page.form(Form::Style);
        let reading_charged =
            context.regenerated_reading_charged(text.most_reading_state_bytes())?;
        Some(Self {
            text: KeptText::new(Rc::new(text), context.work()),
            resume_at: 0,
            _reading_charged: Some(reading_charged),
        })
    }

    pub fn next_image<'p>(
        &mut self,
        context: &mut ModuleContext,
    ) -> Result<StyleSearch<'p>, ModuleError> {
        while let Some(found) = next_image_data(&mut self.text, self.resume_at)? {
            self.resume_at = found.resume_at;
            match decoded(&self.text, found.data, context)? {
                Decoded::Image(image) => return Ok(StyleSearch::Image(image)),
                Decoded::Empty | Decoded::Refused => {}
                Decoded::NotBase64 => return self.stopped_at_undecodable_data(),
            }
        }
        self.resume_at = self.text.length();
        Ok(StyleSearch::NoDataLeft)
    }

    fn stopped_at_undecodable_data<'p>(&mut self) -> Result<StyleSearch<'p>, ModuleError> {
        let end = self.text.length();
        let more_left = self
            .text
            .find(self.resume_at, end, DATA_URI_START)?
            .is_some();
        self.resume_at = end;
        Ok(if more_left {
            StyleSearch::StoppedWithDataLeft
        } else {
            StyleSearch::NoDataLeft
        })
    }
}

fn collect_the_style_of(
    page: &Object<'_>,
    context: &ModuleContext,
    style: &mut StyleCollector,
) -> Result<(), ModuleError> {
    let mut chunks = PageInChunks::new(
        page.clone(),
        &PageReading::passing_over_scripts(
            context.content_switches().character_references,
            context.content_being_scanned(),
        ),
    );
    while chunks.normalise_a_chunk(Reread::Yes)? {
        style.collect(chunks.style_text())?;
        chunks.let_go_of_what_is(Ready::Every);
    }
    Ok(())
}

pub enum StyleSearch<'o> {
    Image(Part<'o>),
    StoppedWithDataLeft,
    NoDataLeft,
}

struct FoundData {
    data: (u64, u64),
    resume_at: u64,
}

fn next_image_data(text: &mut KeptText<'_>, from: u64) -> Result<Option<FoundData>, ModuleError> {
    let end = text.length();
    let mut at = from;
    loop {
        let Some(url) = text.find(at, end, URL_FUNCTION)? else {
            return Ok(None);
        };
        at = url.saturating_add(as_length(URL_FUNCTION.len()));
        let Some(opening) = after_whitespace_then(text, at, end, '(')? else {
            continue;
        };
        let Some(closing) = closing_parenthesis(text, opening, end)? else {
            return Ok(None);
        };
        at = closing;
        if let Some(data) = base64_data(text, opening, closing)? {
            return Ok(Some(FoundData {
                data,
                resume_at: closing,
            }));
        }
    }
}

fn after_whitespace_then(
    text: &mut KeptText<'_>,
    from: u64,
    end: u64,
    delimiter: char,
) -> Result<Option<u64>, ModuleError> {
    let mut clusters = Clusters::new(from, end);
    while let Some(cluster) = clusters.next(text)? {
        if cluster.only == Some(delimiter) {
            return Ok(Some(cluster.end));
        }
        let first_whitespace = text.past(cluster.start, cluster.end, |character| {
            !character.is_whitespace()
        })?;
        if first_whitespace == cluster.end {
            return Ok(None);
        }
    }
    Ok(None)
}

fn closing_parenthesis(
    text: &mut KeptText<'_>,
    from: u64,
    end: u64,
) -> Result<Option<u64>, ModuleError> {
    let mut depth = 1usize;
    let mut clusters = Clusters::new(from, end);
    while let Some(cluster) = clusters.next(text)? {
        match cluster.only {
            Some('(') => depth = depth.saturating_add(1),
            Some(')') if depth > 1 => depth = depth.saturating_sub(1),
            Some(')') => return Ok(Some(cluster.start)),
            _ => {}
        }
    }
    Ok(None)
}

fn base64_data(
    text: &mut KeptText<'_>,
    start: u64,
    end: u64,
) -> Result<Option<(u64, u64)>, ModuleError> {
    let (start, end) = trimmed(text, start, end, char::is_whitespace)?;
    let (start, end) = trimmed(text, start, end, |character| character == QUOTE)?;
    let (start, end) = trimmed(text, start, end, char::is_whitespace)?;
    if !text.starts_with(start, end, DATA_URI_START)? {
        return Ok(None);
    }
    let media_type = start.saturating_add(as_length(DATA_URI_START.len()));
    let Some(media_type_end) = text.find(media_type, end, MEDIA_TYPE_END)? else {
        return Ok(None);
    };
    let after_media_type = media_type_end.saturating_add(as_length(MEDIA_TYPE_END.len()));
    let Some(after_b) = after_whitespace_then(text, after_media_type, end, 'b')? else {
        return Ok(None);
    };
    if !text.starts_with(after_b, end, BASE64_WORD_AFTER_ITS_FIRST_LETTER)? {
        return Ok(None);
    }
    let after_word = after_b.saturating_add(as_length(BASE64_WORD_AFTER_ITS_FIRST_LETTER.len()));
    let Some(after_comma) = after_whitespace_then(text, after_word, end, ',')? else {
        return Ok(None);
    };
    let data = text.past(after_comma, end, char::is_whitespace)?;
    Ok(Some((data, end)))
}

fn trimmed(
    text: &mut KeptText<'_>,
    start: u64,
    end: u64,
    trimmed_away: impl Fn(char) -> bool + Copy,
) -> Result<(u64, u64), ModuleError> {
    let start = text.past(start, end, trimmed_away)?;
    let end = text.back_past(start, end, trimmed_away)?;
    Ok((start, end))
}

enum Decoded<'o> {
    Image(Part<'o>),
    Empty,
    Refused,
    NotBase64,
}

fn decoded<'o>(
    text: &KeptText<'_>,
    (start, end): (u64, u64),
    context: &mut ModuleContext,
) -> Result<Decoded<'o>, ModuleError> {
    let mut production = context.produce()?;
    let most_written = context.most_written_before_admission();
    let segments = SegmentsOf {
        text,
        at: start,
        end,
    };
    let Some(length) = decoded_into(segments, production.as_mut(), most_written)? else {
        released_unfinished(production);
        return Ok(Decoded::NotBase64);
    };
    if length == 0 {
        released_unfinished(production);
        return Ok(Decoded::Empty);
    }
    if context.admit_a_part(length).is_err() {
        released_unfinished(production);
        return Ok(Decoded::Refused);
    }
    Ok(Decoded::Image(Part {
        bytes: PartBytes::Kept(production.finished()),
        role: PartRole::Child {
            kind: None,
            found_by: FoundBy::TheReference,
        },
    }))
}

struct SegmentsOf<'t> {
    text: &'t KeptText<'t>,
    at: u64,
    end: u64,
}

impl Iterator for SegmentsOf<'_> {
    type Item = Result<Vec<u8>, ModuleError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.at >= self.end {
            return None;
        }
        let to = self
            .at
            .saturating_add(as_length(ENCODED_SEGMENT_BYTES))
            .min(self.end);
        let segment = self.text.read(self.at, to);
        self.at = to;
        Some(segment)
    }
}

fn decoded_into(
    segments: impl Iterator<Item = Result<Vec<u8>, ModuleError>>,
    production: &mut dyn Production,
    most_written: u64,
) -> Result<Option<u64>, ModuleError> {
    let mut decoded = [0u8; DECODED_SEGMENT_BYTES];
    let mut decoded_length = 0u64;
    let mut segments = segments.peekable();
    while let Some(segment) = segments.next() {
        let segment = segment?;
        let last = segments.peek().is_none();
        if !last && segment.contains(&PADDING) {
            return Ok(None);
        }
        let Ok(length) = STANDARD.decode_slice(&segment, &mut decoded) else {
            return Ok(None);
        };
        decoded_length = decoded_length.saturating_add(as_length(length));
        write_within(
            production,
            decoded.get(..length).unwrap_or_default(),
            most_written,
        )?;
    }
    Ok(Some(decoded_length))
}

fn as_length(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::byte_store::ProducedInMemory;

    fn kept(text: &str) -> KeptText<'static> {
        let mut production: Box<dyn Production> = Box::new(ProducedInMemory::default());
        production.write(text.as_bytes()).unwrap();
        KeptText::new(production.finished(), WorkMeter::unlimited())
    }

    fn images(text: &str) -> Vec<String> {
        let mut kept = kept(text);
        let mut found = Vec::new();
        let mut at = 0;
        while let Some(image) = next_image_data(&mut kept, at).unwrap() {
            let (start, end) = image.data;
            found.push(String::from_utf8(kept.read(start, end).unwrap()).unwrap());
            at = image.resume_at;
        }
        found
    }

    fn collected(pieces: &[&[u8]]) -> (bool, Vec<u8>) {
        let mut collector = StyleCollector::new(Box::new(ProducedInMemory::default()));
        let mut watch = StyleDataWatch::default();
        for piece in pieces {
            collector.collect(piece).unwrap();
            watch.watch(piece);
        }
        let holds = watch.holds_a_data_uri();
        let kept = collector.finished_text().unwrap().finished();
        let mut bytes = vec![0; usize::try_from(kept.length()).unwrap()];
        kept.read_at(0, &mut bytes).unwrap();
        (holds, bytes)
    }

    #[test]
    fn each_url_holding_base64_data_is_found_as_the_supported_format_finds_it() {
        assert_eq!(
            images(
                "p{b:url(data:image/png;base64,QUJD)} q{b:url \n ( \" data:x ; base64 ,  REVG \" )} \
r{x:f(url(data:;base64,R0hJ))}"
            ),
            ["QUJD", "REVG", "R0hJ"]
        );
    }

    #[test]
    fn a_url_the_supported_format_passes_over_yields_no_data() {
        for text in [
            "p{b:url(DATA:;base64,QUJD)}",
            "p{b:url(data:;BASE64,QUJD)}",
            "p{b:url(data:image/png,QUJD)}",
            "p{b:URL(data:;base64,QUJD)}",
            "p{b:url('data:;base64,QUJD')}",
            "p{b:url(\u{301}data:;base64,QUJD)}",
            "p{b:url(data:;base64,\u{301}QUJD)}",
            "p{b:url(data:;b\u{301}ase64,QUJD)}",
            "p{b:url x(data:;base64,QUJD)}",
        ] {
            assert_eq!(images(text), Vec::<String>::new(), "{text}");
        }
    }

    #[test]
    fn a_url_left_open_ends_the_search() {
        assert_eq!(
            images("p{b:url(data:;base64,QUJD} q{b:url(data:;base64,REVG)}"),
            Vec::<String>::new()
        );
    }

    fn work_searching(text: &str) -> u64 {
        let work = WorkMeter::unlimited();
        let mut production: Box<dyn Production> = Box::new(ProducedInMemory::default());
        production.write(text.as_bytes()).unwrap();
        let mut kept = KeptText::new(production.finished(), work.clone());
        let mut at = 0;
        while let Some(image) = next_image_data(&mut kept, at).unwrap() {
            at = image.resume_at;
        }
        work.spent()
    }

    #[test]
    fn each_step_of_a_search_is_charged_as_recorded() {
        let recorded = [
            ("a{b:url( data:x ; base64 , QUJD )}", 644_815),
            ("url(e\u{301}", 73_213),
            ("words without any address ", 6_734),
        ];
        let measured = recorded.map(|(unit, _)| (unit, work_searching(&unit.repeat(1_000))));
        assert_eq!(measured, recorded);
    }

    #[test]
    fn searching_costs_work_in_proportion_to_the_text() {
        for unit in [
            "urlx ",
            "url(",
            "url(data:;base64,QUJD) ",
            "url((((",
            "url \u{301}",
        ] {
            let once = work_searching(&unit.repeat(20_000));
            let twice = work_searching(&unit.repeat(40_000));
            assert!(
                twice <= once.saturating_mul(3),
                "{unit:?}: {once} then {twice}"
            );
        }
    }

    #[test]
    fn a_tab_may_stand_around_the_word_base64() {
        assert_eq!(images("p{b:url(data:x;\tbase64\t,\tQUJD)}"), ["QUJD"]);
    }

    #[test]
    fn a_parenthesis_joined_to_a_mark_neither_opens_nor_closes() {
        assert_eq!(
            images("p{b:url(data:;base64,QUJD)\u{301} x)}"),
            ["QUJD)\u{301} x"]
        );
    }

    #[test]
    fn a_cluster_joining_whitespace_to_a_prepended_mark_counts_as_whitespace() {
        assert_eq!(images("p{b:url\u{600} (data:;base64,QUJD)}"), ["QUJD"]);
        assert_eq!(
            images("p{b:url\u{600}(data:;base64,QUJD)}"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_grammar_holds_across_the_windows_the_text_is_read_in() {
        let filler = "x".repeat(8189);
        let data = "QUJD".repeat(3000);
        let text =
            format!("{filler}url(data:;base64,{data}) {filler}\u{e9}url ( data:;base64,REVG)");
        assert_eq!(images(&text), [data.as_str(), "REVG"]);
    }

    #[test]
    fn data_is_decoded_only_when_it_is_padded_base64_free_of_whitespace() {
        let decodes = |data: &[u8]| {
            let mut production = ProducedInMemory::default();
            let segments = data
                .chunks(ENCODED_SEGMENT_BYTES)
                .map(|segment| Ok(segment.to_vec()));
            decoded_into(segments, &mut production, u64::MAX)
                .unwrap()
                .map(|_| production.bytes)
        };
        assert_eq!(decodes(b"QUJD"), Some(b"ABC".to_vec()));
        assert_eq!(decodes(b"QQ=="), Some(b"A".to_vec()));
        let mut cut = ProducedInMemory::default();
        let whole = decoded_into([Ok(b"QUJD".to_vec())].into_iter(), &mut cut, 2).unwrap();
        assert_eq!((whole, cut.bytes), (Some(3), b"AB".to_vec()));
        let long = "QUJD".repeat(2000);
        assert_eq!(decodes(long.as_bytes()), Some(b"ABC".repeat(2000)));
        let padded_early = ["QQ==", &long].concat();
        for refused in [
            &b"QUJ"[..],
            b"QQ",
            b"QR==",
            b"QU JD",
            b"QQ==QUJD",
            padded_early.as_bytes(),
        ] {
            assert_eq!(
                decodes(refused),
                None,
                "{}",
                String::from_utf8_lossy(refused)
            );
        }
    }

    #[test]
    fn style_text_is_kept_as_the_supported_format_reads_it_whatever_its_pieces() {
        assert_eq!(
            collected(&[b"a\xc3", b"\xa9b\xff", b"c\xe4\xb8"]),
            (false, "a\u{e9}b\u{fffd}c\u{fffd}".as_bytes().to_vec())
        );
        assert!(collected(&[b"p{b:url(da", b"ta:;base64,QUJD)}"]).0);
        assert!(collected(&[b"p{b:url(d", b"a", b"ta:"]).0);
        assert!(!collected(&[b"p{}", b"q{color:red}"]).0);
    }
}

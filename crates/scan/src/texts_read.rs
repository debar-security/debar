use std::collections::{BTreeMap, BTreeSet};

use debar_formats::{
    Accounts, BytesBefore, Decoded, LinesRead, Object, OpenedMessage, PlacesOnceDecoded,
    ReadBecause, base64_is_the_same_once_decoded, without_blanks_at_the_end,
};

use crate::room_for_names::RoomForNames;

pub(crate) const ROOM_FOR_A_TEXT: u64 = 512;
const UNITS_FOR_AN_ENTRY: u64 = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TextId(pub(crate) usize);

impl TextId {
    pub(crate) fn as_an_opening(self) -> u64 {
        u64::try_from(self.0).unwrap_or(u64::MAX)
    }

    pub(crate) fn opened_as(opening: u64) -> Self {
        Self(usize::try_from(opening).unwrap_or(usize::MAX))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Within {
    Nothing,
    TheText(TextId),
    WhatWasMadeFrom(TextId),
}

impl Within {
    pub(crate) const fn nearest(self) -> Option<TextId> {
        match self {
            Self::Nothing => None,
            Self::TheText(text) | Self::WhatWasMadeFrom(text) => Some(text),
        }
    }

    pub(crate) const fn the_text(self) -> Option<TextId> {
        match self {
            Self::TheText(text) => Some(text),
            Self::Nothing | Self::WhatWasMadeFrom(_) => None,
        }
    }

    pub(crate) const fn of_a_part(self) -> Self {
        match self.nearest() {
            Some(text) => Self::WhatWasMadeFrom(text),
            None => Self::Nothing,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ReadAs {
    WrittenOrQuotedPrintable(Decoded),
    Base64,
    Uuencoded,
    YEnc,
}

impl From<Decoded> for ReadAs {
    fn from(decoded: Decoded) -> Self {
        match decoded {
            Decoded::AsWritten | Decoded::QuotedPrintable => {
                Self::WrittenOrQuotedPrintable(decoded)
            }
            Decoded::Base64
            | Decoded::Base64StartedAgainAfterPadding
            | Decoded::Base64WithPaddingPassedOver => Self::Base64,
            Decoded::Uuencoded => Self::Uuencoded,
            Decoded::YEnc => Self::YEnc,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Place {
    pub(crate) at: u64,
    pub(crate) after: Option<BytesBefore>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlaceOfAName {
    pub(crate) text: TextId,
    pub(crate) place: Option<Place>,
    pub(crate) in_what_was_made_from_it: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Starts {
    after: BytesBefore,
    is_the_same_once_decoded: bool,
}

#[derive(Debug, Clone, Copy)]
struct Text {
    container: Option<TextId>,
    lines: Option<LinesRead>,
    scanned: bool,
    may_be_read_otherwise: bool,
    opened_before: Option<OpenedMessage>,
    content_from: u64,
    content_after: Option<BytesBefore>,
    a_text_in_it_is_missing: bool,
    starts: Option<Starts>,
    places_in_it: PlacesOnceDecoded,
}

#[derive(Debug, Clone, Copy)]
struct Covered {
    to: u64,
    by: TextId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeldAgainst {
    ADecodingStated,
    ABlockDecoded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Stretch {
    container: TextId,
    from: u64,
    to: u64,
    decoded: Decoded,
}

pub(crate) struct TextsRead {
    texts: Vec<Text>,
    of_lines: BTreeMap<Stretch, TextId>,
    as_stated: BTreeMap<(TextId, u64), Covered>,
    blocks: BTreeMap<(TextId, u64), Covered>,
    blocks_announced: BTreeSet<(TextId, u64)>,
    room: RoomForNames,
}

impl TextsRead {
    pub(crate) fn kept_in(room: RoomForNames) -> Self {
        Self {
            texts: Vec::new(),
            of_lines: BTreeMap::new(),
            as_stated: BTreeMap::new(),
            blocks: BTreeMap::new(),
            blocks_announced: BTreeSet::new(),
            room,
        }
    }

    fn added(&mut self, text: Text, accounts: &Accounts) -> Option<TextId> {
        if !self
            .room
            .admits(ROOM_FOR_A_TEXT, UNITS_FOR_AN_ENTRY, accounts)
        {
            if let Some(container) = text.container {
                self.misses_a_text_in(container);
            }
            return None;
        }
        let id = TextId(self.texts.len());
        self.texts.push(text);
        Some(id)
    }

    pub(crate) fn misses_a_text_in(&mut self, TextId(at): TextId) {
        if let Some(text) = self.texts.get_mut(at) {
            text.a_text_in_it_is_missing = true;
        }
    }

    pub(crate) fn message_within(
        &mut self,
        container: Option<TextId>,
        accounts: &Accounts,
    ) -> Option<TextId> {
        let may_be_read_otherwise = self.may_be_read_otherwise(container);
        self.added(
            Text {
                container,
                lines: None,
                scanned: false,
                may_be_read_otherwise,
                opened_before: None,
                content_from: 0,
                content_after: None,
                a_text_in_it_is_missing: false,
                starts: None,
                places_in_it: PlacesOnceDecoded::default(),
            },
            accounts,
        )
    }

    fn may_be_read_otherwise(&self, text: Option<TextId>) -> bool {
        text.and_then(|TextId(at)| self.texts.get(at))
            .is_some_and(|text| text.may_be_read_otherwise)
    }

    pub(crate) fn lines_of(
        &mut self,
        container: TextId,
        lines: LinesRead,
        object: &Object<'_>,
        accounts: &Accounts,
    ) -> Option<TextId> {
        if let ReadBecause::ABlockIsAnnounced { at, .. } = lines.because
            && let Some(after) = self.bytes_before(container, at, object)
        {
            self.blocks_announced.insert((container, after.as_it_is));
        }
        let lines = LinesRead {
            to: without_blanks_at_the_end(object, lines.from, lines.to).ok()?,
            ..lines
        };
        let stretch = Stretch {
            container,
            from: lines.from,
            to: lines.to,
            decoded: lines.decoded,
        };
        let id = if let Some(known) = self.of_lines.get(&stretch) {
            *known
        } else {
            let starts = self.starts(container, &lines, object);
            let may_be_read_otherwise =
                lines.decoded == Decoded::AsWritten || self.may_be_read_otherwise(Some(container));
            let id = self.added(
                Text {
                    container: Some(container),
                    lines: Some(lines),
                    scanned: false,
                    may_be_read_otherwise,
                    opened_before: None,
                    content_from: 0,
                    content_after: None,
                    a_text_in_it_is_missing: false,
                    starts,
                    places_in_it: PlacesOnceDecoded::default(),
                },
                accounts,
            )?;
            self.of_lines.insert(stretch, id);
            id
        };
        match lines.because {
            ReadBecause::TheHeadersStateOnlyThis => {
                self.as_stated.insert(
                    (container, lines.from),
                    Covered {
                        to: lines.to,
                        by: id,
                    },
                );
            }
            ReadBecause::ABlockIsAnnounced { at, whole: true } => {
                self.blocks.insert(
                    (container, at),
                    Covered {
                        to: lines.from.max(at.saturating_add(1)),
                        by: id,
                    },
                );
            }
            ReadBecause::ABlockIsAnnounced { whole: false, .. }
            | ReadBecause::ItMayBeReadSoToo
            | ReadBecause::ItsBlocksAreSought => {}
        }
        Some(id)
    }

    pub(crate) fn was_scanned(&mut self, TextId(at): TextId) {
        if let Some(text) = self.texts.get_mut(at) {
            text.scanned = true;
        }
    }

    pub(crate) fn content_starts_at(&mut self, text: TextId, at: u64, object: &Object<'_>) {
        let content_after = self.bytes_before(text, at, object);
        if let Some(text) = self.texts.get_mut(text.0) {
            text.content_from = at;
            text.content_after = content_after;
        }
    }

    pub(crate) fn was_opened_before(&mut self, TextId(at): TextId, before: OpenedMessage) {
        if let Some(text) = self.texts.get_mut(at) {
            text.opened_before = Some(before);
        }
    }

    fn starts(
        &mut self,
        container: TextId,
        lines: &LinesRead,
        object: &Object<'_>,
    ) -> Option<Starts> {
        let after = self.bytes_before(container, lines.from, object)?;
        let is_the_same_once_decoded = ReadAs::from(lines.decoded) != ReadAs::Base64
            || !self.may_be_read_otherwise(Some(container))
            || base64_is_the_same_once_decoded(object, lines.from, lines.to).ok()?;
        Some(Starts {
            after,
            is_the_same_once_decoded,
        })
    }

    pub(crate) fn bytes_before(
        &mut self,
        text: TextId,
        place: u64,
        object: &Object<'_>,
    ) -> Option<BytesBefore> {
        let text = self.texts.get_mut(text.0)?;
        text.places_in_it.bytes_before(place, object).ok()
    }

    pub(crate) fn may_answer(&self, name: PlaceOfAName) -> bool {
        name.place.is_some() || self.may_be_read_otherwise(Some(name.text))
    }

    pub(crate) fn weighed(&self) -> TextsWeighed<'_> {
        TextsWeighed {
            texts: self,
            read_as_stated: self.read_where_nothing_else_is_stated(),
            scanned: self.scanned_where_they_start(),
        }
    }

    fn scanned_where_they_start(&self) -> BTreeMap<(TextId, ReadAs, u64), TextId> {
        self.texts
            .iter()
            .enumerate()
            .filter(|(_, text)| text.scanned)
            .filter_map(|(at, text)| {
                let read_as = ReadAs::from(text.lines?.decoded);
                let after = text.starts?.after.as_it_is;
                Some(((text.container?, read_as, after), TextId(at)))
            })
            .collect()
    }

    fn was_decoded(&self, text: TextId, place: u64) -> bool {
        let mut text = text;
        let mut place = place;
        loop {
            if self.is_covered(&self.blocks, text, place) {
                return true;
            }
            let Some(read) = self.texts.get(text.0) else {
                return false;
            };
            if let Some(before) = read.opened_before
                && let Some(place) = place
                    .checked_sub(read.content_from)
                    .and_then(|ahead| before.content_from.checked_add(ahead))
                && self.is_covered(&self.blocks, TextId::opened_as(before.opening), place)
            {
                return true;
            }
            let (Some(container), Some(lines)) = (read.container, read.lines) else {
                return false;
            };
            if lines.decoded != Decoded::AsWritten {
                return false;
            }
            text = container;
            place = place.saturating_add(lines.from);
        }
    }

    fn is_covered(&self, by: &BTreeMap<(TextId, u64), Covered>, text: TextId, place: u64) -> bool {
        self.covers(by, text, place, place.saturating_add(1))
    }

    fn covers(
        &self,
        by: &BTreeMap<(TextId, u64), Covered>,
        text: TextId,
        from: u64,
        to: u64,
    ) -> bool {
        self.covering(by, text, from, to).is_some()
    }

    fn covering(
        &self,
        by: &BTreeMap<(TextId, u64), Covered>,
        text: TextId,
        from: u64,
        to: u64,
    ) -> Option<TextId> {
        let (_, covered) = by.range((text, 0)..=(text, from)).next_back()?;
        let is_scanned = self
            .texts
            .get(covered.by.0)
            .is_some_and(|text| text.scanned);
        (covered.to >= to && is_scanned).then_some(covered.by)
    }

    fn read_where_nothing_else_is_stated(&self) -> Vec<bool> {
        let mut leads_to: Vec<(TextId, usize)> = Vec::new();
        let mut reached = vec![false; self.texts.len()];
        let mut to_follow = Vec::new();
        for (at, text) in self.texts.iter().enumerate() {
            if let Some(before) = text.opened_before {
                leads_to.push((TextId(at), TextId::opened_as(before.opening).0));
            }
            match (text.container, text.lines) {
                _ if text.a_text_in_it_is_missing => to_follow.push(at),
                (None, _) => to_follow.push(at),
                (Some(container), Some(lines))
                    if lines.decoded == Decoded::AsWritten
                        && self.covers(&self.as_stated, container, lines.from, lines.to) => {}
                (Some(container), _) => leads_to.push((container, at)),
            }
        }
        leads_to.sort_unstable();
        while let Some(at) = to_follow.pop() {
            let Some(first_time) = reached.get_mut(at).filter(|reached| !**reached) else {
                continue;
            };
            *first_time = true;
            let from = leads_to.partition_point(|(text, _)| *text < TextId(at));
            to_follow.extend(
                leads_to
                    .iter()
                    .skip(from)
                    .take_while(|(text, _)| *text == TextId(at))
                    .map(|(_, next)| *next),
            );
        }
        reached
    }
}

pub(crate) struct TextsWeighed<'t> {
    texts: &'t TextsRead,
    read_as_stated: Vec<bool>,
    scanned: BTreeMap<(TextId, ReadAs, u64), TextId>,
}

impl TextsWeighed<'_> {
    pub(crate) fn answer(&self, name: PlaceOfAName, against: HeldAgainst) -> bool {
        let PlaceOfAName { text, place, .. } = name;
        let is_read_as_stated = self.read_as_stated.get(text.0).copied().unwrap_or(true);
        if !is_read_as_stated && self.a_decoding_stated_read_it_too(name) {
            return true;
        }
        place.is_some_and(|place| {
            let was_decoded =
                against == HeldAgainst::ABlockDecoded && self.texts.was_decoded(text, place.at);
            was_decoded || self.a_decoding_stated_of_its_lines_has_the_block(text, place)
        })
    }

    fn a_decoding_stated_of_its_lines_has_the_block(&self, text: TextId, place: Place) -> bool {
        let Some(decoding) = self.texts.covering(
            &self.texts.as_stated,
            text,
            place.at,
            place.at.saturating_add(1),
        ) else {
            return false;
        };
        let Some(after) = place.after.zip(self.start_of(decoding)) else {
            return false;
        };
        let (block, start) = after;
        self.is_decoded_from_quoted_printable(decoding)
            && self
                .texts
                .blocks_announced
                .contains(&(decoding, block.after(start.after).once_decoded))
    }

    fn a_decoding_stated_read_it_too(&self, name: PlaceOfAName) -> bool {
        let mut read_from_it = Vec::new();
        let mut as_written = Some(name.text);
        while let Some(text) = as_written {
            if let Some(decoding) = self.stated_instead_of(text)
                && self.reads_the_same(decoding, text, &read_from_it, name)
            {
                return true;
            }
            read_from_it.push(text);
            as_written = self.texts.texts.get(text.0).and_then(|text| text.container);
        }
        false
    }

    fn stated_instead_of(&self, as_written: TextId) -> Option<TextId> {
        let text = self.texts.texts.get(as_written.0)?;
        let lines = text.lines?;
        if lines.decoded != Decoded::AsWritten {
            return None;
        }
        self.texts
            .covering(&self.texts.as_stated, text.container?, lines.from, lines.to)
    }

    fn reads_the_same(
        &self,
        decoding: TextId,
        as_written: TextId,
        read_from_it: &[TextId],
        name: PlaceOfAName,
    ) -> bool {
        if !self.is_decoded_from_quoted_printable(decoding) {
            return read_from_it.is_empty()
                && name.place.is_none()
                && !name.in_what_was_made_from_it;
        }
        let (Some(whole), Some(start)) = (self.start_of(decoding), self.start_of(as_written))
        else {
            return false;
        };
        let mut goes_on_before = start.after.after(whole.after).once_decoded;
        let mut put_before = self.put_before(as_written);
        let mut is_still_encoded = true;
        let mut the_same = decoding;
        let place_in_the_same = |after: BytesBefore, is_still_encoded, put_before, before: u64| {
            if is_still_encoded {
                after.once_decoded
            } else {
                after.as_it_is
            }
            .checked_sub(put_before)
            .map(|after| after.saturating_add(before))
        };
        for text in read_from_it.iter().rev() {
            let (Some(start), Some(lines)) = (self.start_of(*text), self.lines(*text)) else {
                return false;
            };
            if is_still_encoded && !start.is_the_same_once_decoded {
                return false;
            }
            let read_as = ReadAs::from(lines.decoded);
            let Some(found) =
                place_in_the_same(start.after, is_still_encoded, put_before, goes_on_before)
                    .and_then(|after| self.scanned_in(the_same, read_as, after))
            else {
                return false;
            };
            is_still_encoded &= matches!(read_as, ReadAs::WrittenOrQuotedPrintable(_));
            goes_on_before = self.put_before(found);
            put_before = lines.put_before;
            the_same = found;
        }
        match name.place {
            None => !(is_still_encoded && name.in_what_was_made_from_it),
            Some(place) => place
                .after
                .and_then(|after| {
                    place_in_the_same(after, is_still_encoded, put_before, goes_on_before)
                })
                .is_some_and(|after| self.announces_a_block(the_same, after)),
        }
    }

    fn scanned_in(&self, container: TextId, read_as: ReadAs, after: u64) -> Option<TextId> {
        self.scanned
            .get(&(container, read_as, after))
            .or_else(|| {
                let (before, after) = self.in_the_message_opened_before(container, after)?;
                self.scanned.get(&(before, read_as, after))
            })
            .copied()
    }

    fn announces_a_block(&self, text: TextId, after: u64) -> bool {
        let announced = &self.texts.blocks_announced;
        let mut at = Some((text, after));
        while let Some((text, after)) = at {
            let is_announced = announced.contains(&(text, after))
                || self
                    .in_the_message_opened_before(text, after)
                    .is_some_and(|before| announced.contains(&before));
            if is_announced {
                return true;
            }
            at = self.in_the_container_as_written(text, after);
        }
        false
    }

    fn in_the_container_as_written(&self, text: TextId, after: u64) -> Option<(TextId, u64)> {
        let text = self.texts.texts.get(text.0)?;
        let lines = text.lines?;
        let after = after.checked_sub(lines.put_before)?;
        let start = text.starts?.after.as_it_is;
        (lines.decoded == Decoded::AsWritten)
            .then_some((text.container?, start.saturating_add(after)))
    }

    fn in_the_message_opened_before(&self, text: TextId, after: u64) -> Option<(TextId, u64)> {
        let text = self.texts.texts.get(text.0)?;
        let before = TextId::opened_as(text.opened_before?.opening);
        let content = self.texts.texts.get(before.0)?.content_after?;
        let ahead = after.checked_sub(text.content_after?.as_it_is)?;
        Some((before, content.as_it_is.saturating_add(ahead)))
    }

    fn lines(&self, text: TextId) -> Option<LinesRead> {
        self.texts.texts.get(text.0)?.lines
    }

    fn start_of(&self, text: TextId) -> Option<Starts> {
        self.texts.texts.get(text.0)?.starts
    }

    fn put_before(&self, text: TextId) -> u64 {
        self.lines(text).map_or(0, |lines| lines.put_before)
    }

    fn is_decoded_from_quoted_printable(&self, text: TextId) -> bool {
        self.lines(text)
            .is_some_and(|lines| lines.decoded == Decoded::QuotedPrintable)
    }
}

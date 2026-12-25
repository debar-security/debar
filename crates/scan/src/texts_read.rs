use std::collections::{BTreeMap, BTreeSet};

use debar_formats::{
    Accounts, BytesBefore, Decoded, LinesRead, Object, OpenedMessage, PlacesOnceDecoded,
    ReadBecause, base64_is_the_same_once_decoded, without_blanks_at_the_end,
};

use crate::room_for_names::RoomForNames;

pub(crate) const ROOM_FOR_A_TEXT: u64 = 240;
const ROOM_FOR_THE_CONTENT_OF_A_MESSAGE: u64 = 128;
pub(crate) const ROOM_FOR_A_STRETCH_COVERED: u64 = 64;
const ROOM_FOR_A_BLOCK_ANNOUNCED: u64 = 32;
const ROOM_FOR_THE_END_OF_A_PART: u64 = 96;
const UNITS_FOR_AN_ENTRY: u64 = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TextId(u32);

impl TextId {
    const NEVER_GIVEN: Self = Self(u32::MAX);

    fn of_the_text_at(index: usize) -> Self {
        u32::try_from(index).map_or(Self::NEVER_GIVEN, Self)
    }

    fn index(self) -> usize {
        usize::try_from(self.0).unwrap_or(usize::MAX)
    }

    pub(crate) fn as_an_opening(self) -> u64 {
        u64::from(self.0)
    }

    pub(crate) fn opened_as(opening: u64) -> Self {
        u32::try_from(opening).map_or(Self::NEVER_GIVEN, Self)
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
struct Extent {
    after: BytesBefore,
    up_to: BytesBefore,
    is_the_same_once_decoded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FromTo {
    after: u64,
    up_to: u64,
}

pub(crate) struct MessageOpen<'o> {
    pub(crate) object: Object<'o>,
    pub(crate) places: PlacesOnceDecoded,
}

impl MessageOpen<'_> {
    pub(crate) fn bytes_before(&mut self, place: u64) -> Option<BytesBefore> {
        self.places.bytes_before(place, &self.object).ok()
    }
}

#[derive(Debug, Clone, Copy)]
struct Text {
    container: Option<TextId>,
    lines: Option<LinesOfAText>,
    extent: Option<Extent>,
    scanned: bool,
    may_be_read_otherwise: bool,
    a_text_in_it_is_missing: bool,
}

#[derive(Debug, Clone, Copy)]
struct LinesOfAText {
    from: u64,
    to: u64,
    decoded: Decoded,
    put_before: u8,
}

#[derive(Debug, Clone, Copy)]
struct ContentOfAMessage {
    from: u64,
    after: Option<BytesBefore>,
    opened_before: Option<OpenedMessage>,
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
    contents: BTreeMap<TextId, ContentOfAMessage>,
    of_lines: BTreeMap<Stretch, TextId>,
    as_stated: BTreeMap<(TextId, u64), Covered>,
    blocks: BTreeMap<(TextId, u64), Covered>,
    blocks_announced: BTreeSet<(TextId, u64)>,
    ends_at_its_delimiter: BTreeMap<(TextId, ReadAs, u64), Extent>,
    room: RoomForNames,
}

impl TextsRead {
    pub(crate) fn kept_in(room: RoomForNames) -> Self {
        Self {
            texts: Vec::new(),
            contents: BTreeMap::new(),
            of_lines: BTreeMap::new(),
            as_stated: BTreeMap::new(),
            blocks: BTreeMap::new(),
            blocks_announced: BTreeSet::new(),
            ends_at_its_delimiter: BTreeMap::new(),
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
        let id = TextId::of_the_text_at(self.texts.len());
        self.texts.push(text);
        Some(id)
    }

    fn text(&self, id: TextId) -> Option<&Text> {
        self.texts.get(id.index())
    }

    fn has_room_for(&mut self, bytes: u64, accounts: &Accounts) -> bool {
        self.room.admits(bytes, UNITS_FOR_AN_ENTRY, accounts)
    }

    pub(crate) fn misses_a_text_in(&mut self, id: TextId) {
        if let Some(text) = self.texts.get_mut(id.index()) {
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
                a_text_in_it_is_missing: false,
                extent: None,
            },
            accounts,
        )
    }

    fn may_be_read_otherwise(&self, text: Option<TextId>) -> bool {
        text.and_then(|text| self.text(text))
            .is_some_and(|text| text.may_be_read_otherwise)
    }

    pub(crate) fn lines_of(
        &mut self,
        container: TextId,
        lines: LinesRead,
        message: &mut MessageOpen<'_>,
        accounts: &Accounts,
    ) -> Option<TextId> {
        if let ReadBecause::ABlockIsAnnounced { at, .. } = lines.because
            && let Some(after) = message.bytes_before(at)
            && self.has_room_for(ROOM_FOR_A_BLOCK_ANNOUNCED, accounts)
        {
            self.blocks_announced.insert((container, after.as_it_is));
        }
        let lines = LinesRead {
            to: without_blanks_at_the_end(&message.object, lines.from, lines.to).ok()?,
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
            let extent = self.extent(container, &lines, message);
            let may_be_read_otherwise =
                lines.decoded == Decoded::AsWritten || self.may_be_read_otherwise(Some(container));
            let id = self.added(
                Text {
                    container: Some(container),
                    lines: Some(LinesOfAText {
                        from: lines.from,
                        to: lines.to,
                        decoded: lines.decoded,
                        put_before: lines.put_before,
                    }),
                    scanned: false,
                    may_be_read_otherwise,
                    a_text_in_it_is_missing: false,
                    extent,
                },
                accounts,
            )?;
            self.of_lines.insert(stretch, id);
            id
        };
        match lines.because {
            ReadBecause::ItMayBeReadSoToo
            | ReadBecause::ItsBlocksAreSought
            | ReadBecause::ABlockIsAnnounced { whole: false, .. } => {}
            _ if !self.has_room_for(ROOM_FOR_A_STRETCH_COVERED, accounts) => {}
            ReadBecause::TheHeadersStateOnlyThis => {
                self.as_stated.insert(
                    (container, lines.from),
                    Covered {
                        to: lines.to,
                        by: id,
                    },
                );
            }
            ReadBecause::ABlockIsAnnounced { at, .. } => {
                self.blocks.insert(
                    (container, at),
                    Covered {
                        to: lines.from.max(at.saturating_add(1)),
                        by: id,
                    },
                );
            }
        }
        Some(id)
    }

    pub(crate) fn was_scanned(&mut self, id: TextId) {
        if let Some(text) = self.texts.get_mut(id.index()) {
            text.scanned = true;
        }
    }

    pub(crate) fn content_starts_at(
        &mut self,
        text: TextId,
        at: u64,
        message: &mut MessageOpen<'_>,
        accounts: &Accounts,
    ) {
        if !self.contents.contains_key(&text)
            && self.has_room_for(ROOM_FOR_THE_CONTENT_OF_A_MESSAGE, accounts)
        {
            self.contents.insert(
                text,
                ContentOfAMessage {
                    from: at,
                    after: message.bytes_before(at),
                    opened_before: None,
                },
            );
        }
    }

    pub(crate) fn was_opened_before(&mut self, text: TextId, before: OpenedMessage) {
        match self.contents.get_mut(&text) {
            Some(content) => content.opened_before = Some(before),
            None => self.misses_a_text_in(TextId::opened_as(before.opening)),
        }
    }

    pub(crate) fn a_part_ends_at_its_delimiter(
        &mut self,
        container: TextId,
        lines: LinesRead,
        message: &mut MessageOpen<'_>,
        accounts: &Accounts,
    ) {
        let is_stated_otherwise = self.text(container).is_some_and(|text| {
            text.container
                .zip(text.lines)
                .and_then(|(within, lines)| covering(&self.as_stated, within, lines.from, lines.to))
                .is_some()
        });
        let was_read_past_it = || {
            let lines_from = |from, to| Stretch {
                container,
                from,
                to,
                decoded: Decoded::AsWritten,
            };
            let past_it = lines.to.saturating_add(1);
            self.of_lines
                .range(lines_from(lines.from, past_it)..lines_from(lines.from.saturating_add(1), 0))
                .any(|(stretch, _)| ReadAs::from(stretch.decoded) == ReadAs::from(lines.decoded))
        };
        let may_be_asked_for = self.may_be_read_otherwise(Some(container))
            && (is_stated_otherwise || was_read_past_it());
        if may_be_asked_for
            && self.has_room_for(ROOM_FOR_THE_END_OF_A_PART, accounts)
            && let Some(extent) = self.extent(container, &lines, message)
        {
            self.ends_at_its_delimiter.insert(
                (
                    container,
                    ReadAs::from(lines.decoded),
                    extent.after.as_it_is,
                ),
                extent,
            );
        }
    }

    fn extent(
        &self,
        container: TextId,
        lines: &LinesRead,
        message: &mut MessageOpen<'_>,
    ) -> Option<Extent> {
        let after = message.bytes_before(lines.from)?;
        let up_to = message.bytes_before(lines.to)?;
        let is_the_same_once_decoded = ReadAs::from(lines.decoded) != ReadAs::Base64
            || !self.may_be_read_otherwise(Some(container))
            || base64_is_the_same_once_decoded(&message.object, lines.from, lines.to).ok()?;
        Some(Extent {
            after,
            up_to,
            is_the_same_once_decoded,
        })
    }

    pub(crate) fn may_answer(&self, name: PlaceOfAName) -> bool {
        name.place.is_some() || self.may_be_read_otherwise(Some(name.text))
    }

    pub(crate) fn weighed(&self) -> TextsWeighed<'_> {
        let mut weighed = TextsWeighed {
            texts: self,
            read_as_stated: self.read_where_nothing_else_is_stated(),
            scanned: self.scanned_by_their_extents(),
            ends_in_a_decoding: BTreeMap::new(),
        };
        weighed.ends_in_a_decoding = weighed.ends_where_the_text_is_decoded();
        weighed
    }

    fn scanned_by_their_extents(&self) -> BTreeMap<(TextId, ReadAs, FromTo), TextId> {
        self.texts
            .iter()
            .enumerate()
            .filter(|(_, text)| text.scanned)
            .filter_map(|(at, text)| {
                let read_as = ReadAs::from(text.lines?.decoded);
                let extent = text.extent?;
                let from_to = FromTo {
                    after: extent.after.as_it_is,
                    up_to: extent.up_to.as_it_is,
                };
                Some((
                    (text.container?, read_as, from_to),
                    TextId::of_the_text_at(at),
                ))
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
            let Some(read) = self.text(text) else {
                return false;
            };
            if let Some(content) = self.contents.get(&text)
                && let Some(before) = content.opened_before
                && let Some(place) = place
                    .checked_sub(content.from)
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
        covering(by, text, from, to).filter(|by| self.text(*by).is_some_and(|text| text.scanned))
    }

    fn read_where_nothing_else_is_stated(&self) -> Vec<bool> {
        let mut leads_to: Vec<(TextId, TextId)> = self
            .contents
            .iter()
            .filter_map(|(text, content)| {
                Some((*text, TextId::opened_as(content.opened_before?.opening)))
            })
            .collect();
        let mut reached = vec![false; self.texts.len()];
        let mut to_follow = Vec::new();
        for (index, text) in self.texts.iter().enumerate() {
            let at = TextId::of_the_text_at(index);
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
            let Some(first_time) = reached.get_mut(at.index()).filter(|reached| !**reached) else {
                continue;
            };
            *first_time = true;
            let from = leads_to.partition_point(|(text, _)| *text < at);
            to_follow.extend(
                leads_to
                    .iter()
                    .skip(from)
                    .take_while(|(text, _)| *text == at)
                    .map(|(_, next)| *next),
            );
        }
        reached
    }
}

fn covering(
    by: &BTreeMap<(TextId, u64), Covered>,
    text: TextId,
    from: u64,
    to: u64,
) -> Option<TextId> {
    let (_, covered) = by.range((text, 0)..=(text, from)).next_back()?;
    (covered.to >= to).then_some(covered.by)
}

impl Extent {
    const fn length_read(&self, decoded: Decoded) -> Option<u64> {
        let length = self.up_to.after(self.after);
        match decoded {
            Decoded::AsWritten => Some(length.as_it_is),
            Decoded::QuotedPrintable => Some(length.once_decoded),
            Decoded::Base64
            | Decoded::Base64StartedAgainAfterPadding
            | Decoded::Base64WithPaddingPassedOver
            | Decoded::Uuencoded
            | Decoded::YEnc => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PartEnded {
    up_to: u64,
    extent: Extent,
}

#[derive(Debug, Clone, Copy)]
struct PlaceInTheSame {
    is_still_encoded: bool,
    put_before: u64,
    goes_on_before: u64,
}

impl PlaceInTheSame {
    fn of(self, place: BytesBefore) -> Option<u64> {
        let after = if self.is_still_encoded {
            place.once_decoded
        } else {
            place.as_it_is
        };
        after
            .checked_sub(self.put_before)
            .map(|after| after.saturating_add(self.goes_on_before))
    }
}

struct DecodedInstead {
    decoding: TextId,
    goes_on_before: u64,
}

pub(crate) struct TextsWeighed<'t> {
    texts: &'t TextsRead,
    read_as_stated: Vec<bool>,
    scanned: BTreeMap<(TextId, ReadAs, FromTo), TextId>,
    ends_in_a_decoding: BTreeMap<(TextId, ReadAs, u64), PartEnded>,
}

impl TextsWeighed<'_> {
    fn ends_where_the_text_is_decoded(&self) -> BTreeMap<(TextId, ReadAs, u64), PartEnded> {
        self.texts
            .ends_at_its_delimiter
            .iter()
            .filter_map(|((text, read_as, _), extent)| {
                let instead = self.stated_instead_of(*text)?;
                let place = PlaceInTheSame {
                    is_still_encoded: true,
                    put_before: self.put_before(*text),
                    goes_on_before: instead.goes_on_before,
                };
                Some((
                    (instead.decoding, *read_as, place.of(extent.after)?),
                    PartEnded {
                        up_to: place.of(extent.up_to)?,
                        extent: *extent,
                    },
                ))
            })
            .collect()
    }

    pub(crate) fn answer(&self, name: PlaceOfAName, against: HeldAgainst) -> bool {
        let PlaceOfAName { text, place, .. } = name;
        let is_read_as_stated = self
            .read_as_stated
            .get(text.index())
            .copied()
            .unwrap_or(true);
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
        let Some(after) = place.after.zip(self.extent_of(decoding)) else {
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
                && self.reads_the_same(&decoding, text, &read_from_it, name)
            {
                return true;
            }
            read_from_it.push(text);
            as_written = self.texts.text(text).and_then(|text| text.container);
        }
        false
    }

    fn stated_instead_of(&self, as_written: TextId) -> Option<DecodedInstead> {
        let mut text = as_written;
        let mut goes_on_before = 0u64;
        loop {
            let read = self.texts.text(text)?;
            let lines = read.lines?;
            let start = read.extent?.after;
            let container = read.container?;
            if lines.decoded != Decoded::AsWritten {
                return None;
            }
            let decoding =
                self.texts
                    .covering(&self.texts.as_stated, container, lines.from, lines.to);
            if let Some(decoding) = decoding {
                let ahead = start.after(self.extent_of(decoding)?.after).once_decoded;
                return Some(DecodedInstead {
                    decoding,
                    goes_on_before: goes_on_before.saturating_add(ahead),
                });
            }
            let is_the_rest_of_its_container = lines.put_before > 0;
            if !is_the_rest_of_its_container {
                return None;
            }
            let ahead = start.once_decoded.checked_sub(self.put_before(container))?;
            goes_on_before = goes_on_before.saturating_add(ahead);
            text = container;
        }
    }

    fn reads_the_same(
        &self,
        &DecodedInstead {
            decoding,
            goes_on_before,
        }: &DecodedInstead,
        as_written: TextId,
        read_from_it: &[TextId],
        name: PlaceOfAName,
    ) -> bool {
        if !self.is_decoded_from_quoted_printable(decoding) {
            return read_from_it.is_empty()
                && name.place.is_none()
                && !name.in_what_was_made_from_it;
        }
        let mut place = PlaceInTheSame {
            is_still_encoded: true,
            put_before: self.put_before(as_written),
            goes_on_before,
        };
        let mut the_same = decoding;
        let mut part_ends_after = None;
        for text in read_from_it.iter().rev() {
            let (Some(lines), Some(whole)) = (self.lines(*text), self.extent_of(*text)) else {
                return false;
            };
            if part_ends_after.is_some_and(|end| whole.after.as_it_is >= end) {
                return true;
            }
            let read_as = ReadAs::from(lines.decoded);
            let read_to_its_end = PartEnded {
                up_to: place.of(whole.up_to).unwrap_or(u64::MAX),
                extent: whole,
            };
            let scanned_over = |ended: PartEnded| {
                if place.is_still_encoded && !ended.extent.is_the_same_once_decoded {
                    return None;
                }
                let from_to = FromTo {
                    after: place.of(whole.after)?,
                    up_to: ended.up_to,
                };
                self.scanned_in(the_same, read_as, from_to)
            };
            let found = if let Some(found) = scanned_over(read_to_its_end) {
                part_ends_after = None;
                found
            } else if let Some(ended) = self.ended_at_its_delimiter(*text, the_same, place)
                && let Some(found) = scanned_over(ended)
            {
                part_ends_after = ended.extent.length_read(lines.decoded);
                found
            } else {
                return false;
            };
            place = PlaceInTheSame {
                is_still_encoded: place.is_still_encoded
                    && matches!(read_as, ReadAs::WrittenOrQuotedPrintable(_)),
                put_before: u64::from(lines.put_before),
                goes_on_before: self.put_before(found),
            };
            the_same = found;
        }
        match name.place {
            None => !(place.is_still_encoded && name.in_what_was_made_from_it),
            Some(at) => at
                .after
                .and_then(|after| place.of(after))
                .is_some_and(|after| self.announces_a_block(the_same, after)),
        }
    }

    fn ended_at_its_delimiter(
        &self,
        text: TextId,
        the_same: TextId,
        place: PlaceInTheSame,
    ) -> Option<PartEnded> {
        let read = self.texts.text(text)?;
        let read_as = ReadAs::from(read.lines?.decoded);
        let after = read.extent?.after;
        let in_the_decoding = self
            .ends_in_a_decoding
            .get(&(the_same, read_as, place.of(after)?));
        if let Some(ended) = in_the_decoding {
            return Some(*ended);
        }
        let extent =
            *self
                .texts
                .ends_at_its_delimiter
                .get(&(read.container?, read_as, after.as_it_is))?;
        Some(PartEnded {
            up_to: place.of(extent.up_to)?,
            extent,
        })
    }

    fn scanned_in(&self, container: TextId, read_as: ReadAs, from_to: FromTo) -> Option<TextId> {
        self.scanned
            .get(&(container, read_as, from_to))
            .or_else(|| {
                let (before, after) =
                    self.in_the_message_opened_before(container, from_to.after)?;
                let (_, up_to) = self.in_the_message_opened_before(container, from_to.up_to)?;
                self.scanned
                    .get(&(before, read_as, FromTo { after, up_to }))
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
        let text = self.texts.text(text)?;
        let lines = text.lines?;
        let after = after.checked_sub(u64::from(lines.put_before))?;
        let start = text.extent?.after.as_it_is;
        (lines.decoded == Decoded::AsWritten)
            .then_some((text.container?, start.saturating_add(after)))
    }

    fn in_the_message_opened_before(&self, text: TextId, after: u64) -> Option<(TextId, u64)> {
        let content = self.texts.contents.get(&text)?;
        let before = TextId::opened_as(content.opened_before?.opening);
        let the_same = self.texts.contents.get(&before)?;
        let ahead = after.checked_sub(content.after?.as_it_is)?;
        Some((before, the_same.after?.as_it_is.saturating_add(ahead)))
    }

    fn lines(&self, text: TextId) -> Option<LinesOfAText> {
        self.texts.text(text)?.lines
    }

    fn extent_of(&self, text: TextId) -> Option<Extent> {
        self.texts.text(text)?.extent
    }

    fn put_before(&self, text: TextId) -> u64 {
        self.lines(text)
            .map_or(0, |lines| u64::from(lines.put_before))
    }

    fn is_decoded_from_quoted_printable(&self, text: TextId) -> bool {
        self.lines(text)
            .is_some_and(|lines| lines.decoded == Decoded::QuotedPrintable)
    }
}

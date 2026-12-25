use std::collections::BTreeMap;

use debar_formats::{Accounts, Decoded, LinesRead, OpenedMessage, ReadBecause};

use crate::room_for_names::RoomForNames;

pub(crate) const ROOM_FOR_A_TEXT: u64 = 256;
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

#[derive(Debug, Clone, Copy)]
struct Text {
    container: Option<TextId>,
    lines: Option<LinesRead>,
    scanned: bool,
    may_be_read_otherwise: bool,
    opened_before: Option<OpenedMessage>,
    content_from: u64,
    a_text_in_it_is_missing: bool,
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
    room: RoomForNames,
}

impl TextsRead {
    pub(crate) fn kept_in(room: RoomForNames) -> Self {
        Self {
            texts: Vec::new(),
            of_lines: BTreeMap::new(),
            as_stated: BTreeMap::new(),
            blocks: BTreeMap::new(),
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
                a_text_in_it_is_missing: false,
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
        accounts: &Accounts,
    ) -> Option<TextId> {
        let stretch = Stretch {
            container,
            from: lines.from,
            to: lines.to,
            decoded: lines.decoded,
        };
        let id = if let Some(known) = self.of_lines.get(&stretch) {
            *known
        } else {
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
                    a_text_in_it_is_missing: false,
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

    pub(crate) fn was_opened_before(
        &mut self,
        TextId(at): TextId,
        before: OpenedMessage,
        content_from: u64,
    ) {
        if let Some(text) = self.texts.get_mut(at) {
            text.opened_before = Some(before);
            text.content_from = content_from;
        }
    }

    pub(crate) fn may_answer(&self, text: TextId, place: Option<u64>) -> bool {
        place.is_some() || self.may_be_read_otherwise(Some(text))
    }

    pub(crate) fn weighed(&self) -> TextsWeighed<'_> {
        TextsWeighed {
            texts: self,
            read_as_stated: self.read_where_nothing_else_is_stated(),
        }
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
        by.range((text, 0)..=(text, from))
            .next_back()
            .is_some_and(|(_, covered)| {
                covered.to >= to
                    && self
                        .texts
                        .get(covered.by.0)
                        .is_some_and(|text| text.scanned)
            })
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
}

impl TextsWeighed<'_> {
    pub(crate) fn answer(&self, text: TextId, place: Option<u64>, against: HeldAgainst) -> bool {
        let TextId(at) = text;
        if !self.read_as_stated.get(at).copied().unwrap_or(true) {
            return true;
        }
        place.is_some_and(|place| match against {
            HeldAgainst::ADecodingStated => {
                self.texts.is_covered(&self.texts.as_stated, text, place)
            }
            HeldAgainst::ABlockDecoded => self.texts.was_decoded(text, place),
        })
    }
}

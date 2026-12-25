use std::collections::BTreeMap;

use debar_formats::{Accounts, Decoded, GrowingRoom, LinesRead, OpenedMessage, ReadBecause};

use crate::not_scanned::ContentNotScanned;
use crate::report::LimitEvent;

const ROOM_FOR_A_TEXT: u64 = 256;
const ROOM_FOR_A_CLAIM: u64 = 128;
const UNITS_FOR_AN_ENTRY: u64 = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TextId(usize);

impl TextId {
    pub(crate) fn as_an_opening(self) -> u64 {
        u64::try_from(self.0).unwrap_or(u64::MAX)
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
}

#[derive(Debug, Clone, Copy)]
struct Covered {
    to: u64,
    by: TextId,
}

pub(crate) enum Name {
    Damage(LimitEvent),
    NotScanned(ContentNotScanned),
}

struct Claim {
    text: TextId,
    place: Option<u64>,
    name: Name,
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
    claims: Vec<Claim>,
    room: GrowingRoom,
    all_was_recorded: bool,
}

impl TextsRead {
    pub(crate) fn kept_in(accounts: &Accounts) -> Self {
        Self {
            texts: Vec::new(),
            of_lines: BTreeMap::new(),
            as_stated: BTreeMap::new(),
            blocks: BTreeMap::new(),
            claims: Vec::new(),
            room: accounts.memory().growing_room(),
            all_was_recorded: true,
        }
    }

    fn admits(&mut self, room: u64, accounts: &Accounts) -> bool {
        let admitted = accounts
            .work()
            .charge_within_the_budget(UNITS_FOR_AN_ENTRY)
            .is_ok()
            && self.room.grown_by(room);
        self.all_was_recorded &= admitted;
        admitted
    }

    fn added(&mut self, text: Text, accounts: &Accounts) -> Option<TextId> {
        self.admits(ROOM_FOR_A_TEXT, accounts).then(|| {
            let id = TextId(self.texts.len());
            self.texts.push(text);
            id
        })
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

    pub(crate) fn held_back(
        &mut self,
        text: TextId,
        place: Option<u64>,
        name: Name,
        accounts: &Accounts,
    ) -> Result<(), Name> {
        let nothing_can_answer = place.is_none() && !self.may_be_read_otherwise(Some(text));
        if nothing_can_answer || !self.admits(ROOM_FOR_A_CLAIM, accounts) {
            return Err(name);
        }
        self.claims.push(Claim { text, place, name });
        Ok(())
    }

    pub(crate) fn names_unanswered(&mut self) -> Vec<Name> {
        let claims = std::mem::take(&mut self.claims);
        if claims.is_empty() {
            return Vec::new();
        }
        let read_as_stated = self.read_where_nothing_else_is_stated();
        claims
            .into_iter()
            .filter(|claim| !self.all_was_recorded || !self.is_answered(claim, &read_as_stated))
            .map(|claim| claim.name)
            .collect()
    }

    fn is_answered(&self, claim: &Claim, read_as_stated: &[bool]) -> bool {
        let TextId(at) = claim.text;
        if !read_as_stated.get(at).copied().unwrap_or(true) {
            return true;
        }
        let Some(place) = claim.place else {
            return false;
        };
        match claim.name {
            Name::Damage(_) => self.is_covered(&self.as_stated, claim.text, place),
            Name::NotScanned(_) => self.was_decoded(claim.text, place),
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
                && let Ok(opening) = usize::try_from(before.opening)
                && self.is_covered(&self.blocks, TextId(opening), place)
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
            if let Some(before) = text.opened_before
                && let Ok(opening) = usize::try_from(before.opening)
            {
                leads_to.push((TextId(at), opening));
            }
            match (text.container, text.lines) {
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

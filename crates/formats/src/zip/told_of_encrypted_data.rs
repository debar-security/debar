use std::collections::{BTreeMap, BTreeSet};

use crate::module::{IfItFails, ListedMember, ReadAs, ToldOfItsContent};
use crate::zip::headers::IMPLODED;

const MOST_STATEMENTS_HELD: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ReadOneWay {
    starts_at: u64,
    length: u64,
    compressed_size: u64,
    method: u16,
    flags_of_data_alone: Option<u16>,
    names_nothing_if_it_fails: bool,
    holds_nothing: bool,
    grows: bool,
    imploded_length: Option<u64>,
}

impl ReadOneWay {
    fn of(member: &ListedMember) -> Self {
        let told = &member.told;
        Self {
            starts_at: member.starts_at,
            length: member.length,
            compressed_size: told.compressed_size,
            method: told.method,
            flags_of_data_alone: match told.read_as {
                ReadAs::AMemberBehindItsHeader => None,
                ReadAs::DataAlone { flags, .. } => Some(flags),
            },
            names_nothing_if_it_fails: matches!(
                told.read_as,
                ReadAs::DataAlone {
                    if_it_fails: IfItFails::NothingIsNamed,
                    ..
                }
            ),
            holds_nothing: member.holds_nothing(),
            grows: told.real_size > told.compressed_size,
            imploded_length: (told.method == IMPLODED).then_some(told.real_size),
        }
    }
}

#[derive(Default)]
pub struct ToldOfEncryptedData {
    members: Vec<(ListedMember, BTreeSet<ToldOfItsContent>)>,
    by_reading: BTreeMap<ReadOneWay, usize>,
    held: usize,
}

impl ToldOfEncryptedData {
    #[must_use]
    pub fn takes_in(&mut self, member: ListedMember) -> bool {
        if self.held >= MOST_STATEMENTS_HELD {
            return false;
        }
        self.held = self.held.saturating_add(member.told.contents.len());
        let next = self.members.len();
        let at = *self
            .by_reading
            .entry(ReadOneWay::of(&member))
            .or_insert(next);
        if let Some((_, told)) = self.members.get_mut(at) {
            told.extend(member.told.contents.iter().copied());
        } else {
            let told = member.told.contents.iter().copied().collect();
            self.members.push((member, told));
        }
        true
    }

    pub fn hand_on(self, each: &mut dyn FnMut(ListedMember)) {
        for (mut member, told) in self.members {
            member.told.contents = told.into_iter().collect();
            each(member);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use super::*;
    use crate::module::ToldByItsListing;

    fn told_with_the_check(check: u32) -> ListedMember {
        ListedMember {
            starts_at: 0,
            length: 40,
            told: ToldByItsListing {
                compressed_size: 40,
                real_size: 28,
                method: 0,
                contents: Rc::from([ToldOfItsContent {
                    check: Some(check),
                    real_size: 28,
                    modified_at: [0; 2],
                    is_understood: true,
                }]),
                read_as: ReadAs::DataAlone {
                    flags: 1,
                    if_it_fails: IfItFails::TheFileIsNamed,
                },
            },
        }
    }

    #[test]
    fn what_is_told_past_the_most_held_is_refused() {
        let mut told = ToldOfEncryptedData::default();
        let most = u32::try_from(MOST_STATEMENTS_HELD).unwrap_or(u32::MAX);
        assert!((0..most).all(|check| told.takes_in(told_with_the_check(check))));
        assert!(!told.takes_in(told_with_the_check(most)));
        let mut handed_on = Vec::new();
        told.hand_on(&mut |member| handed_on.push(member.told.contents.len()));
        assert_eq!(handed_on, [MOST_STATEMENTS_HELD]);
    }
}

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;

const PLACES_IN_A_WORD: u64 = 64;
const WORDS_OF_A_STRETCH: usize = 64;
const PLACES_IN_A_STRETCH: u64 = 4096;
const STRETCH_HELD_BYTES: u64 = 576;
const TABLE_OF_STRETCHES_HELD_BYTES: u64 = 768;

type Stretch = [u64; WORDS_OF_A_STRETCH];

#[derive(Clone, Default, PartialEq, Eq)]
pub struct PlacesMarked {
    stretches: BTreeMap<u64, Box<Stretch>>,
    marked: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marking {
    Done,
    FoundNoRoom,
}

impl PlacesMarked {
    #[must_use]
    pub const fn count(&self) -> u64 {
        self.marked
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.marked == 0
    }

    #[must_use]
    pub fn contains(&self, place: u64) -> bool {
        let (stretch, word, bit) = placed_at(place);
        self.stretches
            .get(&stretch)
            .and_then(|words| words.get(word))
            .is_some_and(|word| word & bit != 0)
    }

    pub fn mark_where_held(
        &mut self,
        place: u64,
        room_for: &mut dyn FnMut(u64) -> bool,
    ) -> Marking {
        let (stretch, word, bit) = placed_at(place);
        let table = if self.stretches.is_empty() {
            TABLE_OF_STRETCHES_HELD_BYTES
        } else {
            0
        };
        let words = match self.stretches.entry(stretch) {
            Entry::Occupied(held) => held.into_mut(),
            Entry::Vacant(unheld) => {
                if !room_for(STRETCH_HELD_BYTES.saturating_add(table)) {
                    return Marking::FoundNoRoom;
                }
                unheld.insert(Box::new([0; WORDS_OF_A_STRETCH]))
            }
        };
        if let Some(word) = words.get_mut(word)
            && *word & bit == 0
        {
            *word |= bit;
            self.marked = self.marked.saturating_add(1);
        }
        Marking::Done
    }

    #[must_use]
    pub fn first_from(&self, place: u64) -> Option<u64> {
        self.from(place).next()
    }

    #[must_use]
    pub fn count_from(&self, place: u64) -> u64 {
        self.words_from(place)
            .map(|(_, word)| u64::from(word.count_ones()))
            .fold(0, u64::saturating_add)
    }

    pub fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        self.from(0)
    }

    fn from(&self, place: u64) -> impl Iterator<Item = u64> + '_ {
        self.words_from(place).flat_map(|(first, word)| {
            std::iter::successors((word != 0).then_some(word), |word| {
                let rest = word & word.wrapping_sub(1);
                (rest != 0).then_some(rest)
            })
            .map(move |word| first.saturating_add(u64::from(word.trailing_zeros())))
        })
    }

    fn words_from(&self, place: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        let (stretch, first_word, bit) = placed_at(place);
        self.stretches
            .range(stretch..)
            .flat_map(move |(&index, words)| {
                let skipped = if index == stretch { first_word } else { 0 };
                let start = index.saturating_mul(PLACES_IN_A_STRETCH);
                words
                    .iter()
                    .enumerate()
                    .skip(skipped)
                    .map(move |(word, &marks)| {
                        let kept = if index == stretch && word == first_word {
                            marks & !bit.wrapping_sub(1)
                        } else {
                            marks
                        };
                        let before = u64::try_from(word)
                            .unwrap_or(u64::MAX)
                            .saturating_mul(PLACES_IN_A_WORD);
                        (start.saturating_add(before), kept)
                    })
            })
    }
}

impl FromIterator<u64> for PlacesMarked {
    fn from_iter<I: IntoIterator<Item = u64>>(places: I) -> Self {
        let mut marked = Self::default();
        for place in places {
            marked.mark_where_held(place, &mut |_| true);
        }
        marked
    }
}

impl fmt::Debug for PlacesMarked {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_set().entries(self.iter()).finish()
    }
}

fn placed_at(place: u64) -> (u64, usize, u64) {
    let within = place % PLACES_IN_A_STRETCH;
    let word = usize::try_from(within / PLACES_IN_A_WORD).unwrap_or(0);
    (
        place / PLACES_IN_A_STRETCH,
        word,
        1 << (within % PLACES_IN_A_WORD),
    )
}

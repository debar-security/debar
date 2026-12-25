use std::cell::{Cell, OnceCell};

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use debar_image::{ByteSet, rarity_of_any_byte};

use crate::expression_search::ExpressionSearchFailure;
use crate::searched_work::SearchedWork;
use crate::wanted_bytes::WantedBytes;
use crate::work_meter::ExpressionWork;

const HOW_OFTEN_THE_COMMONEST_BYTE_IS_MET: u32 = 1 << 16;
const RARITY_OF_A_BIT: u8 = 16;
const VALUES_LOOKED_FOR_AT_ONCE: u32 = 3;
const BYTES_BETWEEN_CHARGES: usize = 64 * 1024;
const BYTES_SEARCHED_TOGETHER_BETWEEN_CHARGES: usize = 4 * 1024;
const BYTES_COMPARED_FOR_A_BYTE_PASSED: usize = 8;
const BYTES_COMPARED_FOR_THE_COST_OF_A_PLACE: usize = 12;
const BYTES_COMPARED_FOR_THE_COST_OF_A_TEXT: usize = 5;
const BYTES_COMPARED_FREELY: usize = 4 * 1024;

#[derive(Clone)]
pub(crate) struct TextFinder<'a> {
    one_of: &'a [Vec<u8>],
    shared_with_the_one_before: Vec<usize>,
    looked_for_at: usize,
    looked_for: WantedBytes,
    longest: usize,
    bytes_passed: Cell<usize>,
    bytes_compared: Cell<usize>,
    all_together: OnceCell<Option<AhoCorasick>>,
}

impl<'a> TextFinder<'a> {
    pub(crate) fn of(one_of: &'a [Vec<u8>]) -> Option<Self> {
        let shortest = one_of.iter().map(Vec::len).min()?;
        let looked_for_at = (0..shortest).min_by_key(|place| commonness_at(one_of, *place))?;
        let looked_for = WantedBytes::in_the_set(&ByteSet::of(bytes_at(one_of, looked_for_at)));
        Some(Self {
            one_of,
            shared_with_the_one_before: shared_with_the_ones_before(one_of),
            looked_for_at,
            looked_for,
            longest: one_of.iter().map(Vec::len).max()?,
            bytes_passed: Cell::new(0),
            bytes_compared: Cell::new(0),
            all_together: OnceCell::new(),
        })
    }

    pub(crate) async fn next(
        &self,
        object: &[u8],
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<usize>, ExpressionSearchFailure> {
        let mut from = from;
        loop {
            if searched.turn_is_over() {
                searched.next_turn().await;
            }
            if self.compares_more_than_it_passes()
                && let Some(all_together) = self.all_together(searched)?
            {
                return self
                    .next_of_all_together(all_together, object, from, searched)
                    .await;
            }
            let Some(ahead) = object
                .get(from.saturating_add(self.looked_for_at)..)
                .filter(|ahead| !ahead.is_empty())
            else {
                return Ok(None);
            };
            let step = ahead.get(..BYTES_BETWEEN_CHARGES).unwrap_or(ahead);
            let met = self.looked_for.first_in(step);
            let passed = met.unwrap_or(step.len());
            searched.expression_worked(ExpressionWork::TextLookedFor {
                units_passing_over: passed.div_ceil(self.looked_for.bytes_passed_over_for_a_unit()),
                places_tried: usize::from(met.is_some()),
            })?;
            from = from.saturating_add(passed);
            add_to(&self.bytes_passed, passed.saturating_add(1));
            if met.is_none() {
                continue;
            }
            let Compared {
                is_met,
                texts,
                bytes,
            } = self.compared_with(object.get(from..).unwrap_or_default());
            searched.expression_worked(ExpressionWork::TextsCompared { texts, bytes })?;
            add_to(
                &self.bytes_compared,
                texts
                    .saturating_mul(BYTES_COMPARED_FOR_THE_COST_OF_A_TEXT)
                    .saturating_add(BYTES_COMPARED_FOR_THE_COST_OF_A_PLACE)
                    .saturating_add(bytes),
            );
            if is_met {
                return Ok(Some(from));
            }
            from = from.saturating_add(1);
        }
    }

    const fn compares_more_than_it_passes(&self) -> bool {
        self.bytes_compared.get()
            > self
                .bytes_passed
                .get()
                .saturating_mul(BYTES_COMPARED_FOR_A_BYTE_PASSED)
                .saturating_add(BYTES_COMPARED_FREELY)
    }

    fn all_together(
        &self,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<&AhoCorasick>, ExpressionSearchFailure> {
        if self.all_together.get().is_none() {
            let states = self
                .one_of
                .iter()
                .map(Vec::len)
                .fold(1, usize::saturating_add);
            searched.expression_worked(ExpressionWork::TextCompiled {
                states: u32::try_from(states).unwrap_or(u32::MAX),
            })?;
        }
        let compiled = self.all_together.get_or_init(|| {
            AhoCorasick::builder()
                .kind(Some(AhoCorasickKind::DFA))
                .match_kind(MatchKind::LeftmostFirst)
                .ascii_case_insensitive(true)
                .prefilter(false)
                .build(self.one_of)
                .ok()
        });
        Ok(compiled.as_ref())
    }

    async fn next_of_all_together(
        &self,
        all_together: &AhoCorasick,
        object: &[u8],
        from: usize,
        searched: &SearchedWork<'_>,
    ) -> Result<Option<usize>, ExpressionSearchFailure> {
        let mut from = from;
        while from < object.len() {
            let next = from.saturating_add(BYTES_SEARCHED_TOGETHER_BETWEEN_CHARGES);
            let to = next.saturating_add(self.longest).min(object.len());
            let met = all_together.find(aho_corasick::Input::new(object).span(from..to));
            let searched_to = met.map_or(to, |met| met.end());
            searched.expression_worked(ExpressionWork::TextLookedFor {
                units_passing_over: 0,
                places_tried: 1,
            })?;
            searched.expression_worked(ExpressionWork::TextsCompared {
                texts: 1,
                bytes: searched_to.saturating_sub(from),
            })?;
            if let Some(met) = met.filter(|met| met.start() < next) {
                return Ok(Some(met.start()));
            }
            from = next;
            searched.next_turn().await;
        }
        Ok(None)
    }

    fn compared_with(&self, here: &[u8]) -> Compared {
        let mut texts = 0usize;
        let mut bytes = 0usize;
        let mut same_as_the_one_before = 0usize;
        for (text, shared) in self.one_of.iter().zip(&self.shared_with_the_one_before) {
            let shared = *shared;
            texts = texts.saturating_add(1);
            if same_as_the_one_before < shared {
                continue;
            }
            let more = same_in_lower_case(
                text.get(shared..).unwrap_or_default(),
                here.get(shared..).unwrap_or_default(),
            );
            bytes = bytes.saturating_add(more);
            same_as_the_one_before = shared.saturating_add(more);
            if same_as_the_one_before == text.len() {
                return Compared {
                    is_met: true,
                    texts,
                    bytes,
                };
            }
        }
        Compared {
            is_met: false,
            texts,
            bytes,
        }
    }
}

fn add_to(all: &Cell<usize>, more: usize) {
    all.set(all.get().saturating_add(more));
}

struct Compared {
    is_met: bool,
    texts: usize,
    bytes: usize,
}

fn shared_with_the_ones_before(texts: &[Vec<u8>]) -> Vec<usize> {
    std::iter::once([].as_slice())
        .chain(texts.iter().map(Vec::as_slice))
        .zip(texts)
        .map(|(before, text)| {
            before
                .iter()
                .zip(text)
                .take_while(|(one, other)| one == other)
                .count()
        })
        .collect()
}

fn same_in_lower_case(text: &[u8], here: &[u8]) -> usize {
    text.iter()
        .zip(here)
        .take_while(|(one, held)| **one == held.to_ascii_lowercase())
        .count()
}

fn bytes_at(one_of: &[Vec<u8>], place: usize) -> impl Iterator<Item = u8> {
    one_of
        .iter()
        .filter_map(move |text| text.get(place))
        .flat_map(|byte| [byte.to_ascii_lowercase(), byte.to_ascii_uppercase()])
}

fn commonness_at(one_of: &[Vec<u8>], place: usize) -> (bool, u32) {
    let bytes = ByteSet::of(bytes_at(one_of, place));
    let (values, commonness) = (0..=u8::MAX)
        .filter(|byte| bytes.contains(*byte))
        .map(|byte| {
            HOW_OFTEN_THE_COMMONEST_BYTE_IS_MET >> (rarity_of_any_byte(byte) / RARITY_OF_A_BIT)
        })
        .fold((0u32, 0u32), |(values, all), one| {
            (values.saturating_add(1), all.saturating_add(one))
        });
    (values > VALUES_LOOKED_FOR_AT_ONCE, commonness)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use super::TextFinder;
    use crate::expression_search::without_turns;
    use crate::searched_work::SearchedWork;
    use crate::wanted_bytes::WantedBytes;
    use crate::work_meter::WorkMeter;

    fn places(one_of: &[&str], object: &[u8]) -> Vec<usize> {
        let one_of: Vec<Vec<u8>> = one_of.iter().map(|text| text.as_bytes().to_vec()).collect();
        places_of(&one_of, object)
    }

    fn places_of(one_of: &[Vec<u8>], object: &[u8]) -> Vec<usize> {
        let finder = TextFinder::of(one_of).unwrap();
        let work = WorkMeter::unlimited();
        let searched = SearchedWork::charging(&work);
        std::iter::successors(
            without_turns(finder.next(object, 0, &searched)).unwrap(),
            |at| without_turns(finder.next(object, at.saturating_add(1), &searched)).unwrap(),
        )
        .collect()
    }

    #[test]
    fn each_place_of_one_of_the_texts_is_found_in_order_whatever_their_case() {
        assert_eq!(places(&["eval(", "ex"], b"eEVAL( exeval(x eva"), [1, 7, 9]);
        assert_eq!(places(&["aa"], b"aAaa"), [0, 1, 2]);
        let mut far = vec![b'v'; 200_000];
        far.extend_from_slice(b"eval(");
        assert_eq!(places(&["eval("], &far), [200_000]);
        assert_eq!(places(&["eval("], b"val("), Vec::<usize>::new());
        let long = "abcdefghijklmnopqrstuvwxyz012345";
        let but_its_last = long.replace('5', "6");
        assert_eq!(
            places(&[long], [&but_its_last, long].concat().as_bytes()),
            [32]
        );
    }

    #[test]
    fn the_rarest_byte_the_texts_hold_is_looked_for() {
        let one_of = [b"eval(".to_vec()];
        let finder = TextFinder::of(&one_of).unwrap();
        assert!(finder.looked_for_at > 0);
        assert_ne!(finder.looked_for, WantedBytes::Two(b'E', b'e'));
        assert!(TextFinder::of(&[]).is_none());
        assert!(TextFinder::of(&[Vec::new()]).is_none());
    }

    fn units_for_all_places(one_of: &[Vec<u8>], object: &[u8]) -> u64 {
        let finder = TextFinder::of(one_of).unwrap();
        let work = WorkMeter::unlimited();
        let searched = SearchedWork::charging(&work);
        let mut from = 0;
        while let Some(at) = without_turns(finder.next(object, from, &searched)).unwrap() {
            from = at.saturating_add(1);
        }
        work.spent()
    }

    #[test]
    fn bytes_passed_over_places_tried_and_texts_compared_are_each_charged() {
        let one = [b"#abcdefghijklmno".to_vec()];
        let passed_over = units_for_all_places(&one, &b" ".repeat(1 << 20));
        let far_apart = b"#               ".repeat(1 << 14);
        let tried = units_for_all_places(&one, &far_apart);
        let compared = units_for_all_places(&one, &b"#abcdefghijklmn#".repeat(1 << 14));
        let sixteen: Vec<Vec<u8>> = (b'a'..=b'p').map(|last| vec![b'#', last, b'!']).collect();
        let sixteen_tried = units_for_all_places(&sixteen, &far_apart);

        assert!((1_000..100_000).contains(&passed_over), "{passed_over}");
        assert!(tried > 3 << 14, "{tried}");
        assert!(compared > tried.saturating_add(3 << 14), "{compared}");
        assert!(sixteen_tried > tried.saturating_mul(3), "{sixteen_tried}");
    }

    #[test]
    fn texts_alike_in_a_file_that_nearly_holds_them_cost_little_for_a_byte() {
        let alike: Vec<Vec<u8>> = (b'g'..=b'v')
            .map(|last| [vec![b'a'; 31], vec![last]].concat())
            .collect();
        let object = [b"a".repeat(1 << 20), b"q".to_vec()].concat();

        assert_eq!(places_of(&alike, &object), [(1 << 20) - 31]);
        let units = units_for_all_places(&alike, &object);
        assert!(units < 1 << 19, "{units}");
    }

    #[test]
    fn texts_looked_for_together_are_found_where_each_alone_is() {
        let texts = ["aab", "ab", "abaaba", "b", "aabaaaa", "baaaaaaab"];
        let mut number = 7usize;
        for round in 0..600 {
            let object: Vec<u8> = (0..round * 20)
                .map(|_| {
                    number = (number * 75 + 74) % 65_537;
                    b"aaaaAB"[number / 11 % 6]
                })
                .collect();
            let one_of: Vec<Vec<u8>> = (0..texts.len())
                .filter(|text| (round + 1) >> text & 1 == 1)
                .map(|text| texts[text].as_bytes().to_vec())
                .collect();
            if one_of.is_empty() {
                continue;
            }
            let lowered = object.to_ascii_lowercase();
            let expected: Vec<usize> = (0..object.len())
                .filter(|at| one_of.iter().any(|text| lowered[*at..].starts_with(text)))
                .collect();
            assert_eq!(places_of(&one_of, &object), expected, "{one_of:?}");
        }
    }

    #[test]
    fn a_text_across_the_end_of_a_stretch_searched_together_is_found() {
        let one_of = [b"abcdefgh".to_vec()];
        let finder = TextFinder::of(&one_of).unwrap();
        let work = WorkMeter::unlimited();
        let searched = SearchedWork::charging(&work);
        let together = finder.all_together(&searched).unwrap().unwrap();
        for place in (4_080..4_100).chain(8_184..8_194) {
            let object = [b".".repeat(place), b"aBcDefgh".to_vec()].concat();
            let found = without_turns(finder.next_of_all_together(together, &object, 0, &searched));
            assert_eq!(found.unwrap(), Some(place));
        }
    }
}
